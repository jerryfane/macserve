package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/maintenance"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/workerclient"
)

const reviewedEnvironment = `CONTROLLER_USER=buildcontroller
CONTROLLER_UID=610
CONTROLLER_GID=610
JOB_USER=buildjob
JOB_UID=611
JOB_GID=611
OWNER_USER=operatorowner
OWNER_UID=501
TAILNET_IP=100.64.0.10
PORT=9443
PROTECTED_PORTS=22,9443
HOST_ADDRESSES=127.0.0.1,::1,100.64.0.10,192.0.2.10
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
REPOSITORIES=example-org/example-app:12345
KEYHOLDER_UID=411
KEYHOLDER_GID=411
KEYRPC_GID=412
`

func fixture(t *testing.T) (Environment, map[string][]byte) {
	t.Helper()
	e, err := ParseEnvironment([]byte(reviewedEnvironment))
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string][]byte{}
	for _, name := range assetNames {
		b, err := os.ReadFile(filepath.Join("..", "..", "assets", name))
		if err != nil {
			t.Fatal(err)
		}
		assets[name] = b
	}
	return e, assets
}

// wantRefusal requires the refusal under test, not one from an earlier check.
func wantRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal %v, want %q", err, want)
	}
}

func TestEnvironmentRejectsAmbiguousAndExecutableData(t *testing.T) {
	const entry, pin = "invalid, duplicate or unknown environment entry", "invalid, aliased or repeated repository pin"
	for name, c := range map[string][3]string{
		"shell expansion":   {"buildcontroller", "$(touch /tmp/injected)", entry},
		"xml injection":     {"buildcontroller", "owner</string>", entry},
		"duplicate key":     {"PORT=9443", "PORT=9443\nPORT=9443", entry},
		"unknown key":       {"PORT=9443", "PORT=9443\nPATH=/bin", entry},
		"uid alias":         {"CONTROLLER_UID=610", "CONTROLLER_UID=0610", "invalid CONTROLLER_UID"},
		"uid collision":     {"JOB_UID=611", "JOB_UID=610", "identity IDs conflict"},
		"gid collision":     {"JOB_GID=611", "JOB_GID=610", "identity IDs conflict"},
		"account collision": {"JOB_USER=buildjob", "JOB_USER=buildcontroller", "identity names must differ"},
		"address alias":     {"TAILNET_IP=100.64.0.10", "TAILNET_IP=::ffff:100.64.0.10", "TAILNET_IP must be"},
		"public listener":   {"TAILNET_IP=100.64.0.10", "TAILNET_IP=192.0.2.10", "TAILNET_IP must be"},
		"unprotected API":   {"PROTECTED_PORTS=22,9443", "PROTECTED_PORTS=22", "PROTECTED_PORTS must include PORT"},
		"missing host":      {"HOST_ADDRESSES=127.0.0.1,::1,100.64.0.10,192.0.2.10", "HOST_ADDRESSES=127.0.0.1", "HOST_ADDRESSES must include TAILNET_IP"},
		"repo alias":        {"example-org/example-app:12345", "Example-Org/example-app:12345", pin},
		"repo ID collision": {"example-org/example-app:12345", "example-org/example-app:12345,example-org/another-app:12345", pin},
		"imprecise repo ID": {"example-org/example-app:12345", "example-org/example-app:9007199254740992", pin},
		"stale path marker": {"/Applications/Xcode.app/Contents/Developer", "/{{.DeveloperDir}}", entry},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseEnvironment([]byte(strings.Replace(reviewedEnvironment, c[0], c[1], 1)))
			wantRefusal(t, err, c[2])
		})
	}
	_, err := ParseEnvironment(bytes.Repeat([]byte("#"), MaxEnvironment+1))
	wantRefusal(t, err, "environment must be bounded")
	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte(reviewedEnvironment), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnvironment(path); err != nil {
		t.Fatal(err)
	}
	alias := path + "-link"
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	_, err = LoadEnvironment(alias)
	wantRefusal(t, err, "nonsymlink regular file")
}

func TestEnvironmentJobRealName(t *testing.T) {
	for _, tc := range []struct {
		name, entry, want string
	}{
		{"omitted", "", "macserve build"},
		{"explicit", "JOB_REAL_NAME=Studio Build User\n", "Studio Build User"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := ParseEnvironment([]byte(reviewedEnvironment + tc.entry))
			if err != nil {
				t.Fatal(err)
			}
			if e.JobRealName != tc.want {
				t.Fatalf("job real name = %q, want %q", e.JobRealName, tc.want)
			}
		})
	}
	for _, entry := range []string{
		"JOB_REAL_NAME=\n",
		"JOB_REAL_NAME=-admin\n",
		"JOB_REAL_NAME= Studio Build User\n",
		"JOB_REAL_NAME=Studio Build User \n",
		"JOB_REAL_NAME=\"Studio Build User\"\n",
		"JOB_REAL_NAME=$(id)\n",
		"JOB_REAL_NAME=Studio\x01Build\n",
		"JOB_REAL_NAME=Studio\x7fBuild\n",
		"JOB_REAL_NAME=First\nJOB_REAL_NAME=Second\n",
	} {
		if _, err := ParseEnvironment([]byte(reviewedEnvironment + entry)); err == nil {
			t.Fatalf("unsafe or ambiguous display name accepted: %q", entry)
		}
	}
}

func TestEnvironmentRetainsLinkLocalProbeTargets(t *testing.T) {
	base, _ := fixture(t)
	for _, hosts := range []string{
		"169.254.0.0,169.254.255.255",
		"fe80::1,febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"fe80::1%en0,fe80::1%en1,fe80::1%12",
		"fe80::1%bridge_test-0.1,fe80::2%" + strings.Repeat("a", 63),
	} {
		t.Run(hosts, func(t *testing.T) {
			data := strings.Replace(reviewedEnvironment, "192.0.2.10\n", "192.0.2.10,"+hosts+"\n", 1)
			e, err := ParseEnvironment([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			want := append(slices.Clone(base.HostAddresses), strings.Split(hosts, ",")...)
			if !slices.Equal(e.HostAddresses, want) {
				t.Fatalf("informational targets changed: got %v want %v", e.HostAddresses, want)
			}
		})
	}
}

func TestEnvironmentRejectsUnsafeHostScopes(t *testing.T) {
	for _, host := range []string{
		"fe80::1%", "fe80::1%en0%en1", "fe80::1%en 0", "fe80::1%en/0",
		"fe80::1%en:0", "fe80::1%é", "fe80::1%" + strings.Repeat("a", 64),
		"2001:db8::1%en0", "fd7a:115c:a1e0::1%en0", "::1%lo0",
		"169.254.1.1%en0", "::ffff:169.254.1.1", "FE80::1%en0",
		"fe80:0:0:0:0:0:0:1", "fe80::1/64", "fe80::1,fe80::1",
		"192.0.2.10", "not-an-address",
	} {
		t.Run(host, func(t *testing.T) {
			data := strings.Replace(reviewedEnvironment, "192.0.2.10\n", "192.0.2.10,"+host+"\n", 1)
			if _, err := ParseEnvironment([]byte(data)); err == nil {
				t.Fatal("accepted unsafe, noncanonical or repeated host")
			}
		})
	}
	for _, listener := range []string{"fe80::1", "fe80::1%en0", "169.254.1.1", "fd7a:115c:a1e0::1%en0"} {
		data := strings.Replace(reviewedEnvironment, "TAILNET_IP=100.64.0.10", "TAILNET_IP="+listener, 1)
		if _, err := ParseEnvironment([]byte(data)); err == nil {
			t.Fatalf("accepted unsafe tailnet listener %s", listener)
		}
	}
}

func TestEnvironmentCoexistenceTargets(t *testing.T) {
	options := "COEXISTING_ANCHORS=com.apple/guest-b,com.apple/guest-a\nCOEXISTING_SERVICES=com.example.router-b,com.example.router-a\n"
	e, err := ParseEnvironment([]byte(reviewedEnvironment + options))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.CoexistingAnchors, []string{"com.apple/guest-a", "com.apple/guest-b"}) ||
		!slices.Equal(e.CoexistingServices, []string{"com.example.router-a", "com.example.router-b"}) {
		t.Fatalf("noncanonical coexistence targets: %+v", e)
	}
	for _, suffix := range []string{
		"COEXISTING_ANCHORS=com.apple/*\n",
		"COEXISTING_ANCHORS=com.apple/peer,com.apple/peer\n",
		"COEXISTING_SERVICES=system/com.example.router\n",
		"COEXISTING_SERVICES=com.example.router,\n",
		"PF_ANCHOR=\n",
		"PF_ANCHOR=com.apple/macserve\n",
		"TOLERATED_TRANSLATION_ANCHORS=\n",
		"TOLERATED_TRANSLATION_ANCHORS=com.apple/guest-a\n",
		"APPROVED_GUEST_SUBNETS=\n",
		"APPROVED_GUEST_SUBNETS=172.20.40.128/25\n",
	} {
		if _, err := ParseEnvironment([]byte(reviewedEnvironment + suffix)); err == nil {
			t.Fatalf("unsafe or obsolete configuration accepted: %q", suffix)
		}
	}
}
func TestRenderRejectsStaleMarkersAndActivation(t *testing.T) {
	e, assets := fixture(t)
	rendered, err := renderAssets(e, assets)
	if err != nil {
		t.Fatal(err)
	}
	// Only the controller service runs macserve-controller; the others
	// keep macserve.
	for name, arg0 := range map[string]string{
		"launchd/org.macserve.controller.plist.tmpl":  "<key>ProgramArguments</key><array><string>/Library/macserve/bin/macserve-controller</string><string>--config</string><string>/Library/macserve/config/controller.json</string></array>",
		"launchd/org.macserve.worker.plist.tmpl":      "<key>ProgramArguments</key><array><string>/Library/macserve/bin/macserve</string><string>worker</string>",
		"launchd/org.macserve.maintenance.plist.tmpl": "<key>ProgramArguments</key><array><string>/Library/macserve/bin/macserve</string><string>maintenance</string>",
	} {
		if !bytes.Contains(rendered[name], []byte(arg0)) {
			t.Errorf("%s does not run %s", name, arg0)
		}
	}
	for _, source := range []string{"{{.StaleUID}}", "{{.JobUID}", "orphan }}", "{{.JobUID}}{{.Unknown}}"} {
		if _, err := Render([]byte(source), map[string]string{"{{.JobUID}}": "611"}); err == nil {
			t.Fatalf("accepted stale template: %q", source)
		}
	}
	name := "launchd/org.macserve.controller.plist.tmpl"
	assets[name] = bytes.Replace(assets[name], []byte("<key>Disabled</key><true/>"), []byte("<key>Disabled</key><false/>"), 1)
	_, err = renderAssets(e, assets)
	wantRefusal(t, err, "launchd must remain disabled")
}

func TestDisabledPlistRejectsNestedKeyMarkup(t *testing.T) {
	probe := "<plist><dict><key>Dis<key>Disabled</key>abled</key><true/><key>RunAtLoad</key><false/></dict></plist>"
	if err := disabledPlist([]byte(probe)); err == nil {
		t.Fatal("nested key markup accepted as activation authority")
	}
}

func TestDisabledPlistBindsActivationToRootDictionary(t *testing.T) {
	flags := "<key>Disabled</key><true/><key>RunAtLoad</key><false/>"
	for name, text := range map[string]string{
		"nested-only": "<plist><dict><key>EnvironmentVariables</key><dict>" + flags + "</dict></dict></plist>",
		"wrong-root":  "<dict>" + flags + "</dict>",
		"extra-root":  "<plist><dict>" + flags + "</dict></plist><plist><dict/></plist>",
		"true-text":   "<plist><dict><key>Disabled</key><true>not a boolean</true><key>RunAtLoad</key><false/></dict></plist>",
	} {
		t.Run(name, func(t *testing.T) {
			if err := disabledPlist([]byte(text)); err == nil {
				t.Fatal("accepted activation authority outside the root dictionary or malformed boolean")
			}
		})
	}
	// Nested fields are data, not competing activation flags.
	text := "<plist><dict>" + flags + "<key>EnvironmentVariables</key><dict><key>Disabled</key><string>false</string><key>RunAtLoad</key><string>true</string></dict></dict></plist>"
	if err := disabledPlist([]byte(text)); err != nil {
		t.Fatalf("nested data changed root activation authority: %v", err)
	}
}

func TestMaterialHasValidCryptoConsumerConfigsAndPrivateIntent(t *testing.T) {
	e, assets := fixture(t)
	rendered, err := renderAssets(e, assets)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	m, err := makeMaterial(e, []byte(reviewedEnvironment), rendered, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Token) != 64 {
		t.Fatal("token must encode 256 random bits")
	}
	files := map[string]File{}
	stage := t.TempDir()
	for _, f := range m.Files {
		if _, ok := files[f.Path]; ok {
			t.Fatal("duplicate installation target")
		}
		files[f.Path] = f
		if bytes.Contains(f.Data, []byte(m.Token)) {
			t.Fatalf("plaintext token persisted at %s", f.Path)
		}
		switch {
		case strings.HasPrefix(f.Path, Prefix+"/var/controller/secrets/"):
			if f.Mode != 0600 || f.UID != e.ControllerUID || f.GID != e.ControllerGID {
				t.Fatal("private key is not controller-private")
			}
		case strings.HasPrefix(f.Path, KeyholderSecretsDir+"/"):
			if f.Mode != 0600 || f.UID != e.KeyholderUID || f.GID != e.KeyholderGID {
				t.Fatal("private key is not keyholder-private")
			}
		case f.Path == SealKeyPath:
			if f.Mode != 0600 || f.UID != 0 || f.GID != 0 {
				t.Fatal("seal key is not root-private")
			}
		case f.UID != 0 || f.GID != 0 || f.Mode != 0644:
			t.Fatal("public config is not root-controlled")
		}
		if err := os.WriteFile(filepath.Join(stage, filepath.Base(f.Path)), f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := controllerconfig.LoadConfig(filepath.Join(stage, "controller.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHub != nil || c.Principals[0].TokenSHA256 != digest([]byte(m.Token)) || c.Receipt.Repositories["example-org/example-app"] != 12345 {
		t.Fatal("incorrect API staging policy")
	}
	// The owner admits every job kind, including an ios_archive release.
	if got := c.Principals[0].Scopes; !slices.Equal(got, []string{"jobs:submit", "jobs:read", "jobs:cancel", "service:admin", "release:archive"}) {
		t.Fatalf("owner scopes %v", got)
	}
	if _, err := workerclient.LoadConfig(filepath.Join(stage, "worker.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := profiles.Load(filepath.Join(stage, "profiles.json")); err != nil {
		t.Fatal(err)
	}
	// The native loader requires root-protected ancestors; this unprivileged
	// material test decodes the consumer type without claiming protected staging.
	var mc maintenance.Config
	decoder := json.NewDecoder(bytes.NewReader(files[Prefix+"/config/maintenance.json"].Data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&mc); err != nil {
		t.Fatal(err)
	}
	certData := files[Prefix+"/config/tls-cert.pem"].Data
	tlsData := files[c.TLSKey].Data
	pair, err := tls.X509KeyPair(certData, tlsData)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: e.TailnetIP, CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if digest(cert.Raw) != m.TLSFingerprint {
		t.Fatal("incorrect public TLS fingerprint")
	}
	block, _ := pem.Decode(files[c.Receipt.PrivateKeyFile].Data)
	if block == nil {
		t.Fatal("receipt key not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	receiptKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("receipt key not Ed25519")
	}
	pub, err := base64.StdEncoding.DecodeString(m.ReceiptPublicKey)
	if err != nil || !bytes.Equal(receiptKey.Public().(ed25519.PublicKey), pub) {
		t.Fatal("receipt public pin mismatch")
	}
	if bytes.Equal(receiptKey.Public().(ed25519.PublicKey), cert.PublicKey.(ed25519.PublicKey)) {
		t.Fatal("TLS and receipt share key")
	}
	if !ed25519.Verify(pub, []byte("receipt"), ed25519.Sign(receiptKey, []byte("receipt"))) {
		t.Fatal("receipt signature failed")
	}
	if _, ok := files[Prefix+"/config/owner.pause"]; !ok {
		t.Fatal("unqualified deployment is not paused")
	}
	if _, ok := files[mc.QualificationFile]; ok {
		t.Fatal("installer fabricated qualification")
	}
}
func TestBinaryDigestAndCollisionFailClosed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "binary")
	data := []byte("owned binary fixture")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var staged bytes.Buffer
	if err := verifyBinary(path, digest(data), &staged); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, staged.Bytes()) {
		t.Fatal("staged digest did not cover copied bytes")
	}
	wantRefusal(t, verifyBinary(path, strings.Repeat("0", 64), nil), "binary SHA-256 mismatch")
	wantRefusal(t, requireAbsent([]string{path}), "existing deployment target")
	link := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "missing"), link); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, requireAbsent([]string{link}), "existing deployment target")
}
func TestPlanDoesNotPersistCredentialsOrMutateInputs(t *testing.T) {
	root := t.TempDir()
	envPath := filepath.Join(root, "deploy.env")
	binary := filepath.Join(root, "macserve")
	if err := os.WriteFile(envPath, []byte(reviewedEnvironment), 0600); err != nil {
		t.Fatal(err)
	}
	data := []byte("binary plan fixture")
	if err := os.WriteFile(binary, data, 0600); err != nil {
		t.Fatal(err)
	}
	controller := filepath.Join(root, "macserve-controller")
	controllerData := []byte("controller binary plan fixture")
	if err := os.WriteFile(controller, controllerData, 0600); err != nil {
		t.Fatal(err)
	}
	assets, err := filepath.Abs(filepath.Join("..", "..", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	options := Options{EnvironmentPath: envPath, BinaryPath: binary, SHA256: digest(data), ControllerBinaryPath: controller, ControllerSHA256: digest(controllerData), AssetsPath: assets}
	if err := Install(options, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), digest(data)) || !strings.Contains(output.String(), digest(controllerData)) {
		t.Fatalf("plan does not name both verified digests:\n%s", output.String())
	}
	wrong := options
	wrong.ControllerSHA256 = digest(data)
	if err := Install(wrong, &output, &output); err == nil || !strings.Contains(err.Error(), "controller binary") {
		t.Fatalf("controller digest mismatch accepted: %v", err)
	}
	missing := options
	missing.ControllerSHA256 = ""
	if err := Install(missing, &output, &output); err == nil || !strings.Contains(err.Error(), "--controller-sha256") {
		t.Fatalf("missing controller digest accepted: %v", err)
	}
	if strings.Contains(output.String(), "API_BEARER_TOKEN=") {
		t.Fatal("plan emitted bearer credential")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatal("plan persisted deployment state")
	}
	if runtime.GOOS != "darwin" || os.Getuid() != 0 || os.Geteuid() != 0 {
		wantRefusal(t, Install(Options{Apply: true}, &output, &output), "--apply requires Darwin and real/effective root")
	}
}

// The installer outlives an interrupt that ends its account helper, and a
// second one during its deferred cleanup. If catchInterrupts did not catch
// them, they would end this test process.
func TestInterruptedCommandReturnsToTheInstaller(t *testing.T) {
	for _, name := range []string{"INT", "HUP"} {
		cleaned := false
		err := catchInterrupts(func(interrupts <-chan os.Signal) error {
			defer func() {
				if err := exec.Command("/bin/sh", "-c", "kill -"+name+" $PPID; sleep 0.2").Run(); err != nil {
					t.Error(err)
				}
				wantRefusal(t, interrupted(interrupts), "interrupted")
				cleaned = true
			}()
			return runInterruptible(interrupts, io.Discard, "/bin/sh", "-c", "kill -"+name+" $PPID; sleep 0.2; exit 7")
		})
		wantRefusal(t, err, "/bin/sh: interrupted")
		wantRefusal(t, err, "exit status 7")
		if !cleaned {
			t.Fatal("cleanup did not run")
		}
	}
	if err := catchInterrupts(func(interrupts <-chan os.Signal) error {
		return errors.Join(runInterruptible(interrupts, io.Discard, "/bin/sh", "-c", "exit 0"), interrupted(interrupts))
	}); err != nil {
		t.Fatalf("uninterrupted command: %v", err)
	}
}

// An interrupt caught since the account step withholds the token: whoever
// pressed Ctrl-C may no longer be there to receive it (#463).
func TestInterruptedInstallationWithholdsTheToken(t *testing.T) {
	interrupts := make(chan os.Signal, 1)
	var output bytes.Buffer
	interrupts <- os.Interrupt
	wantRefusal(t, reportInstalled(interrupts, &output, "/evidence", nil, "one-time"), "stopped: interrupted")
	if output.Len() != 0 {
		t.Fatalf("interrupted installation reported success: %s", output.String())
	}
	if err := reportInstalled(interrupts, &output, "/evidence", nil, "one-time"); err != nil || !strings.HasSuffix(output.String(), "\nAPI_BEARER_TOKEN=one-time\n") {
		t.Fatalf("%v: %s", err, output.String())
	}
}

// failingWriter fails every write that contains marker.
type failingWriter struct{ marker string }

func (w failingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.marker)) {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

// Only a failed token write is errTokenDelivery, on which apply tells the
// owner to treat the token as sensitive and rotate it. A failure before it
// leaves the token unprinted.
func TestFailedTokenWriteIsATokenDeliveryFailure(t *testing.T) {
	for marker, delivery := range map[string]bool{"API_BEARER_TOKEN=": true, "Installed with": false} {
		err := reportInstalled(make(chan os.Signal), failingWriter{marker}, "/evidence", nil, "one-time")
		if err == nil || errors.Is(err, errTokenDelivery) != delivery {
			t.Errorf("failed write of %q: %v", marker, err)
		}
	}
}

func TestBootstrapWrongDigestNeverExecutesBinary(t *testing.T) {
	if _, err := os.Stat("/usr/bin/shasum"); err != nil {
		t.Skip("bootstrap requires shasum")
	}
	if runtime.GOOS != "darwin" && os.Geteuid() == 0 {
		t.Skip("install.sh refuses root off Darwin before it reads the binary")
	}
	root := t.TempDir()
	binary := filepath.Join(root, "untrusted")
	marker := filepath.Join(root, "executed")
	if err := os.WriteFile(binary, []byte("#!/bin/bash\nprintf unsafe > '"+marker+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "assets", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/bash", script, "--env", filepath.Join(root, "unused.env"), "--binary", binary, "--sha256", strings.Repeat("0", 64), "--controller-binary", binary, "--controller-sha256", strings.Repeat("0", 64))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "macserve SHA-256 mismatch; binary not executed") {
		t.Fatalf("wrong digest bootstrap: %v: %s", err, out)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("unverified binary executed")
	}
}
