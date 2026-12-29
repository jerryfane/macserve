package deploy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/keyholder"
	"github.com/jerryfane/macserve/internal/maintenance"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/signer"
	"github.com/jerryfane/macserve/internal/workerclient"
)

type Options struct {
	EnvironmentPath, BinaryPath, SHA256, AssetsPath string
	// ControllerBinaryPath and ControllerSHA256 name the macserve-controller
	// release binary installed next to macserve.
	ControllerBinaryPath, ControllerSHA256 string
	Apply                                  bool
}

// Installed binary names under Prefix+"/bin".
const (
	BinaryName           = "macserve"
	ControllerBinaryName = "macserve-controller"
)

// Install has no test bypass, alternate prefix, or injected native executor.
func Install(o Options, stdout, stderr io.Writer) error {
	if o.Apply && (runtime.GOOS != "darwin" || os.Getuid() != 0 || os.Geteuid() != 0) {
		return errors.New("--apply requires Darwin and real/effective root; no inspection performed")
	}
	if !validDigest(o.SHA256) {
		return errors.New("--sha256 requires a lowercase SHA-256 digest")
	}
	if !validDigest(o.ControllerSHA256) {
		return errors.New("--controller-sha256 requires a lowercase SHA-256 digest")
	}
	for _, path := range []string{o.EnvironmentPath, o.BinaryPath, o.ControllerBinaryPath, o.AssetsPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("input paths must be clean absolute paths")
		}
	}
	if o.Apply {
		if err := nativeCommand(5*time.Second, stderr, "/bin/bash", "-c", "test -t 0"); err != nil {
			return errors.New("--apply requires an interactive terminal for the job password")
		}
		for _, path := range []string{o.EnvironmentPath, o.BinaryPath, o.ControllerBinaryPath} {
			if err := hostguard.CheckProtectedPath(path, false); err != nil {
				return err
			}
		}
		if err := hostguard.CheckProtectedPath(o.AssetsPath, true); err != nil {
			return err
		}
	}
	envData, err := readRegular(o.EnvironmentPath, MaxEnvironment)
	if err != nil {
		return err
	}
	e, err := ParseEnvironment(envData)
	if err != nil {
		return err
	}
	if !e.Keyholder() {
		return errors.New("deploy.env must name the keyholder's system IDs: KEYHOLDER_UID, KEYHOLDER_GID and KEYRPC_GID (docs/install.md)")
	}
	if err := verifyBinary(o.BinaryPath, o.SHA256, nil); err != nil {
		return err
	}
	if err := verifyBinary(o.ControllerBinaryPath, o.ControllerSHA256, nil); err != nil {
		return fmt.Errorf("controller binary: %w", err)
	}
	assets := map[string][]byte{}
	for _, name := range assetNames {
		path := filepath.Join(o.AssetsPath, name)
		if o.Apply {
			if err := hostguard.CheckProtectedPath(path, false); err != nil {
				return err
			}
		}
		data, err := readRegular(path, 1<<20)
		if err != nil {
			return err
		}
		assets[name] = data
	}
	rendered, err := renderAssets(e, assets)
	if err != nil {
		return err
	}
	if !o.Apply {
		_, err := fmt.Fprintf(stdout, "PLAN ONLY: verified binary SHA256 %s; verified controller binary SHA256 %s.\nController: %s uid=%d gid=%d\nJob GUI: %s uid=%d gid=%d real-name=%q\nOwner: %s uid=%d\nTLS listener: %s port=%d\nInformational probe ports: %v\nInformational host addresses: %v\nDeveloper directory: %s\nRepository numeric pins: %v\nWould preflight root-controlled inputs and absent targets, preserve read-only coexistence before any deployment mutation and after (including failures), run create-users --apply, install /Library/macserve, generate TLS/receipt keys and a hash-only API credential, and install the disabled launchd plists.\nProfiles remain empty; qualification/health absent; owner.pause set. Network isolation is not enforced in phase 1. No accounts, owner homes, services, PF, ACLs, passwords or GUI sessions inspected or changed. Apply requires an exclusive reviewed administration window.\n", o.SHA256, o.ControllerSHA256, e.ControllerUser, e.ControllerUID, e.ControllerGID, e.JobUser, e.JobUID, e.JobGID, e.JobRealName, e.OwnerUser, e.OwnerUID, e.TailnetIP, e.Port, e.ProtectedPorts, e.HostAddresses, e.DeveloperDir, e.Repositories)
		if err == nil {
			_, err = fmt.Fprintf(stdout, "Keyholder: %s uid=%d gid=%d; RPC group %s gid=%d (members %s and %s only).\nWould create the keyholder account, groups and directories, install %s, a worker seal key and a disabled %s. The receipt key is keyholder-owned 0600 in %s; the controller holds only its TLS key. The owner writes %s before release receipts are possible.\n", KeyholderAccount, e.KeyholderUID, e.KeyholderGID, KeyRPCGroup, e.KeyRPCGID, e.ControllerUser, KeyholderAccount, KeyholderConfigPath, KeyholderPlist, KeyholderSecretsDir, ReleaseScopePath)
		}
		if err == nil && e.Signer() {
			_, err = fmt.Fprintf(stdout, "Code signer: %s uid=%d gid=%d; RPC group %s gid=%d (members %s and %s only).\nWould create the signer account, groups and directories, install %s and a disabled %s, and run signer-init as %s; it prints the controller.json \"signer\" section. The owner writes %s and imports the Apple Distribution identity separately.\n", SignerAccount, e.SignerUID, e.SignerGID, SignRPCGroup, e.SignRPCGID, e.ControllerUser, SignerAccount, SignerConfigPath, SignerPlist, SignerAccount, SignerPolicyPath)
		}
		return err
	}
	return catchInterrupts(func(interrupts <-chan os.Signal) error {
		return apply(interrupts, o, e, envData, assets, rendered, stdout, stderr)
	})
}
func validDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}
func verifyBinary(path, expected string, destination io.Writer) error {
	if !validDigest(expected) {
		return errors.New("invalid binary digest")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 256<<20 {
		return errors.New("binary must be a bounded regular nonsymlink file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, actual) {
		return errors.New("binary changed while opening")
	}
	hash := sha256.New()
	var writer io.Writer = hash
	if destination != nil {
		writer = io.MultiWriter(hash, destination)
	}
	n, err := io.Copy(writer, io.LimitReader(f, (256<<20)+1))
	if err != nil {
		return err
	}
	if n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("binary SHA-256 mismatch or changed input")
	}
	return nil
}

func nativeEnv() []string {
	return []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "HOME=/private/var/root"}
}
func requireAbsent(paths []string) error {
	for _, path := range paths {
		_, err := os.Lstat(path)
		if err == nil {
			return fmt.Errorf("existing deployment target; no overwrite or retry: %s", path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// catchInterrupts runs run with Ctrl-C and hangups caught until it has
// returned, its deferred cleanups and reports included: a second Ctrl-C, or
// the hangup that follows when the terminal's session ends, must not cut them
// short. run learns of a caught signal only by asking interrupted.
func catchInterrupts(run func(interrupts <-chan os.Signal) error) error {
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGHUP)
	defer signal.Stop(interrupts)
	return run(interrupts)
}

func apply(interrupts <-chan os.Signal, o Options, e Environment, envData []byte, assets, rendered map[string][]byte, stdout, stderr io.Writer) (result error) {
	targets := []string{Prefix, "/Users/" + e.JobUser, "/Library/LaunchDaemons/org.macserve.controller.plist", "/Library/LaunchDaemons/org.macserve.worker.plist", "/Library/LaunchDaemons/org.macserve.maintenance.plist", KeyholderPlist}
	if e.Signer() {
		targets = append(targets, SignerPlist)
	}
	for _, dir := range []string{"/Library", "/Library/LaunchDaemons", "/Users", "/private/var/root"} {
		if err := hostguard.CheckProtectedPath(dir, true); err != nil {
			return err
		}
	}
	if err := requireAbsent(targets); err != nil {
		return err
	}
	for _, path := range []string{"/usr/bin/plutil", "/bin/bash"} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0111 == 0 {
			return fmt.Errorf("required native tool unavailable: %s", path)
		}
	}
	coexistenceConfig := maintenance.Config{CoexistingAnchors: e.CoexistingAnchors, CoexistingServices: e.CoexistingServices}
	before, err := maintenance.ObserveCoexistence(context.Background(), coexistenceConfig)
	if err != nil {
		return fmt.Errorf("pre-install coexistence: %w", err)
	}
	// This root-private journal survives success and partial failure. Preserve the
	// before-state durably before staging, account creation, or installed writes.
	evidenceDir, err := os.MkdirTemp("/private/var/root", ".macserve-install-evidence-")
	if err != nil {
		return err
	}
	finished := false
	finish := func() error {
		finished = true
		after, observeErr := maintenance.ObserveCoexistence(context.Background(), coexistenceConfig)
		checkErr := observeErr
		if checkErr == nil {
			checkErr = maintenance.SameCoexistence(before, after)
		}
		record := struct {
			maintenance.CoexistenceEvidence
			Error string `json:"error,omitempty"`
		}{CoexistenceEvidence: maintenance.CoexistenceEvidence{Before: before, After: after}}
		if checkErr != nil {
			record.Error = checkErr.Error()
		}
		saveErr := writeInstallEvidence(filepath.Join(evidenceDir, "coexistence.json"), record)
		return errors.Join(checkErr, saveErr)
	}
	defer func() {
		if !finished {
			result = errors.Join(result, finish())
		}
		if result != nil {
			result = fmt.Errorf("%w; read-only coexistence evidence: %s", result, evidenceDir)
		}
	}()
	if err := writeInstallEvidence(filepath.Join(evidenceDir, "before.json"), before); err != nil {
		return err
	}
	stage, err := os.MkdirTemp("/private/var/root", ".macserve-install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0700); err != nil {
		return err
	}
	stagedBinary := filepath.Join(stage, BinaryName)
	if err := stageBinary(o.BinaryPath, o.SHA256, stagedBinary); err != nil {
		return err
	}
	stagedController := filepath.Join(stage, ControllerBinaryName)
	if err := stageBinary(o.ControllerBinaryPath, o.ControllerSHA256, stagedController); err != nil {
		return fmt.Errorf("controller binary: %w", err)
	}
	m, err := makeMaterial(e, envData, rendered, time.Now().UTC())
	if err != nil {
		return err
	}
	// Validate actual staged configs using the consumers before any account changes.
	for _, item := range m.Files {
		path := filepath.Join(stage, filepath.Base(item.Path))
		if err := os.WriteFile(path, item.Data, 0600); err != nil {
			return err
		}
		switch filepath.Base(path) {
		case "controller.json":
			if _, err := controllerconfig.LoadConfig(path); err != nil {
				return err
			}
		case "worker.json":
			if _, err := workerclient.LoadConfig(path); err != nil {
				return err
			}
		case "maintenance.json":
			if _, err := maintenance.LoadConfig(path); err != nil {
				return err
			}
		case "signer.json":
			if _, err := signer.LoadConfig(path); err != nil {
				return err
			}
		case "keyholder.json":
			if _, err := keyholder.LoadConfig(path); err != nil {
				return err
			}
		case "profiles.json":
			if _, err := profiles.Load(path); err != nil {
				return err
			}
		}
		if strings.HasSuffix(path, ".plist") {
			if err := nativeCommand(30*time.Second, stderr, "/usr/bin/plutil", "-lint", path); err != nil {
				return err
			}
		}
	}
	script := filepath.Join(stage, "create-users.sh")
	if err := os.WriteFile(script, assets["create-users.sh"], 0600); err != nil {
		return err
	}
	// Recheck destinations immediately before crossing the irreversible boundary.
	if err := requireAbsent(targets); err != nil {
		return err
	}
	if err := interrupted(interrupts); err != nil {
		return fmt.Errorf("nothing was installed: %w", err)
	}
	defer func() {
		if result != nil {
			credential := "API token was not emitted"
			if errors.Is(result, errTokenDelivery) {
				credential = "one-time API token delivery failed; treat any partially delivered credential as sensitive and rotate it through reviewed configuration"
			}
			result = fmt.Errorf("PARTIAL FAILURE: %w; no rollback attempted; do not rerun. Keep services disabled and manually reconcile the named accounts, job home, /Library/macserve and the macserve launchd plists. %s", result, credential)
		}
	}()
	args := append([]string{script}, CreateUsersArgs(e)...)
	args = append(append(append(args, signerArgs(e)...), KeyholderArgs(e)...), "--apply")
	// No deadline: sysadminctl waits here for the administrator to type the job
	// password. Killing bash would orphan it with the account half created
	// (#17); Ctrl-C at the terminal ends both.
	if err := runInterruptible(interrupts, stderr, "/bin/bash", args...); err != nil {
		return err
	}
	if err := installBinary(BinaryName, stagedBinary, o.SHA256); err != nil {
		return err
	}
	if err := installBinary(ControllerBinaryName, stagedController, o.ControllerSHA256); err != nil {
		return err
	}
	if err := installFile(File{Prefix + "/bin/qualify.sh", assets["qualify.sh"], 0755, 0, 0}, e); err != nil {
		return err
	}
	for _, item := range m.Files {
		if err := installFile(item, e); err != nil {
			return err
		}
	}
	// signer-init needs the installed binary, signer.json and directories.
	var controllerSection []byte
	if e.Signer() {
		if controllerSection, err = runSignerInit(stderr, e); err != nil {
			return err
		}
	}
	if err := finish(); err != nil {
		return fmt.Errorf("post-install coexistence: %w", err)
	}
	return reportInstalled(interrupts, stdout, evidenceDir, controllerSection, m.Token)
}

var errTokenDelivery = errors.New("installation completed but one-time credential delivery failed; do not rerun; rotate the API credential through reviewed configuration")

// reportInstalled ends a complete installation: it prints what was installed
// and, last, the one-time API token. Whoever pressed Ctrl-C since the account
// step may no longer be there to receive the token, for example when setup
// itself ended with it (#463): then it prints nothing and returns an error.
func reportInstalled(interrupts <-chan os.Signal, stdout io.Writer, evidenceDir string, controllerSection []byte, token string) error {
	if err := interrupted(interrupts); err != nil {
		return fmt.Errorf("every file is installed, but the installation was stopped: %w", err)
	}
	if _, err := fmt.Fprintf(stdout, "Installed with every service disabled; no PF writes; network isolation not enforced in phase 1. Empty profiles and owner.pause require reviewed qualification. Read-only coexistence evidence: %s\nPublic verification pins: %s/config/deployment-pins.json\n", evidenceDir, Prefix); err != nil {
		return err
	}
	if controllerSection != nil {
		if _, err := fmt.Fprintf(stdout, "Signer initialised (empty keychain, receipt key). Add this section to %s/config/controller.json, write %s and import the Apple Distribution identity (docs/install.md) before enabling org.macserve.signer:\n%s\n", Prefix, SignerPolicyPath, controllerSection); err != nil {
			return err
		}
	}
	// This is the sole token emission. No persistent file ever contains it.
	if _, err := fmt.Fprintf(stdout, "API_BEARER_TOKEN=%s\n", token); err != nil {
		return errTokenDelivery
	}
	return nil
}

func writeInstallEvidence(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Persist the directory entry as well as its contents before proceeding.
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		if err := errors.Join(d.Sync(), d.Close()); err != nil {
			return err
		}
	}
	return nil
}
func nativeCommand(timeout time.Duration, output io.Writer, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return runNative(ctx, output, path, args...)
}

// runNative runs path with the installer's stdin and minimal environment until
// it ends or ctx does.
func runNative(ctx context.Context, output io.Writer, path string, args ...string) error {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = nativeEnv()
	cmd.Stdin = os.Stdin
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", path, err)
	}
	return nil
}

// runInterruptible is runNative without a deadline for a command the
// administrator may end at the terminal. Ctrl-C or a hangup there reaches the
// command itself; the caller catches both in interrupts, so this process
// outlives the command and returns an error.
func runInterruptible(interrupts <-chan os.Signal, output io.Writer, path string, args ...string) error {
	err := runNative(context.Background(), output, path, args...)
	if signalled := interrupted(interrupts); signalled != nil {
		return errors.Join(fmt.Errorf("%s: %w", path, signalled), err)
	}
	return err
}

// interrupted returns an error if a signal was caught since the last call.
func interrupted(interrupts <-chan os.Signal) error {
	select {
	case s := <-interrupts:
		return fmt.Errorf("interrupted: %v", s)
	default:
		return nil
	}
}

// stageBinary copies a verified binary into the root-private stage.
func stageBinary(source, sha, staged string) error {
	f, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	err = verifyBinary(source, sha, f)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// installBinary installs the staged binary as Prefix/bin/<name>, root:wheel 0755.
func installBinary(name, source, sha string) error {
	if err := hostguard.CheckProtectedPath(Prefix+"/bin", true); err != nil {
		return err
	}
	f, err := os.OpenFile(Prefix+"/bin/"+name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	err = verifyBinary(source, sha, f)
	if err == nil {
		err = f.Chown(0, 0)
	}
	if err == nil {
		err = f.Chmod(0755)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// ancestorOwner is the owner create-users.sh gives an installation
// directory: the controller below var/controller, the keyholder below
// var/keyholder, root elsewhere.
func ancestorOwner(dir string, e Environment) uint32 {
	within := func(root string) bool { return dir == root || strings.HasPrefix(dir, root+"/") }
	switch {
	case within(Prefix + "/var/controller"):
		return e.ControllerUID
	case within(KeyholderStateDir):
		return e.KeyholderUID
	}
	return 0
}
func installFile(item File, e Environment) error {
	// Traverse every ancestor without following links, including the private
	// controller- and keyholder-owned subtrees created by create-users. No
	// caller-provided roots.
	for current := filepath.Dir(item.Path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		uid := ancestorOwner(current, e)
		if !ok || !info.IsDir() || stat.Uid != uid || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe installation parent: %s", current)
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	f, err := os.OpenFile(item.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(item.Data)
	if err == nil {
		err = f.Chown(int(item.UID), int(item.GID))
	}
	if err == nil {
		err = f.Chmod(item.Mode)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
