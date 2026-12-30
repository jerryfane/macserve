package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/signer"
)

// runSigner serves signing requests from the controller as _macserve_sign.
func runSigner(args []string, stdout, stderr io.Writer) int {
	path, done, status := parseConfigArgs("signer", args, stdout, stderr)
	if done {
		return status
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "macserve signer: %v\n", err)
		return 1
	}
	config, err := signer.LoadConfig(path)
	if err != nil {
		return fail(err)
	}
	if err := hostguard.Signer(path, signerIdentity(config)); err != nil {
		return fail(err)
	}
	if err := hostguard.RootConfig(config.PolicyFile); err != nil {
		return fail(fmt.Errorf("signer policy: %w", err))
	}
	policy, err := signer.LoadPolicy(config.PolicyFile)
	if err != nil {
		return fail(err)
	}
	key, err := signer.ReadKey(config.KeyFile)
	if err != nil {
		return fail(fmt.Errorf("signer receipt key: %w", err))
	}
	secret, err := signer.ReadSecret(config.KeychainSecretFile)
	if err != nil {
		return fail(err)
	}
	receiptKeys, err := config.ReceiptPublicKeys()
	if err != nil {
		return fail(err)
	}
	engine, err := signer.NewEngine(signer.Options{
		Config: config, Policy: policy, Tools: signer.ExecTools{Home: config.StateDir}, Mac: signer.ExecTools{Home: config.StateDir},
		PrivateKey: key, ReceiptKeys: receiptKeys, KeychainSecret: secret,
		CheckProfileFile: hostguard.RootConfig,
	})
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(stderr, "", log.LstdFlags)
	lock, err := engine.Start(logger)
	if err != nil {
		return fail(err)
	}
	defer lock.Close()
	ready, cancel := context.WithTimeout(ctx, time.Minute)
	err = engine.Ready(ready)
	cancel()
	if err != nil {
		return fail(err)
	}
	listener, err := signer.Listen(config.Socket, config.RPCGID)
	if err != nil {
		return fail(err)
	}
	server := &signer.Server{Engine: engine, ControllerUID: config.ControllerUID, Logger: logger}
	if err := server.Serve(ctx, listener); err != nil && !errors.Is(err, context.Canceled) {
		return fail(err)
	}
	return 0
}

// runSignerInit creates the signer receipt key, keychain secret and empty
// keychain where absent and prints the controller's signer key pin.
func runSignerInit(args []string, stdout, stderr io.Writer) int {
	path, done, status := parseConfigArgs("signer-init", args, stdout, stderr)
	if done {
		return status
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "macserve signer-init: %v\n", err)
		return 1
	}
	config, err := signer.LoadConfig(path)
	if err != nil {
		return fail(err)
	}
	if err := hostguard.Signer(path, signerIdentity(config)); err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := signer.Init(ctx, config, signer.ExecTools{Home: config.StateDir})
	if err != nil {
		return fail(err)
	}
	line, err := json.Marshal(result)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, string(line))
	return 0
}

// signerKeyCommand loads and guards the signer configuration for a command
// that runs as _macserve_sign, parsing --config and the command's own flags.
func signerKeyCommand(name, usage string, args []string, stdout, stderr io.Writer, define func(*flag.FlagSet)) (signer.Config, bool, int) {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintf(stdout, "Usage: macserve %s --config /absolute/path/to/signer.json %s\n", name, usage)
		return signer.Config{}, true, 0
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: macserve %s --config /absolute/path/to/signer.json %s\n", name, usage)
	}
	path := flags.String("config", "", "root-owned signer configuration")
	define(flags)
	if err := flags.Parse(args); err != nil {
		return signer.Config{}, true, 2
	}
	if *path == "" || flags.NArg() != 0 {
		flags.Usage()
		return signer.Config{}, true, 2
	}
	config, err := signer.LoadConfig(*path)
	if err == nil {
		err = hostguard.Signer(*path, signerIdentity(config))
	}
	if err != nil {
		fmt.Fprintf(stderr, "macserve %s: %v\n", name, err)
		return signer.Config{}, true, 1
	}
	return config, false, 0
}

// runSignerKeygen creates a team's signing key inside the signer keychain
// and prints its PEM certificate request on standard output.
func runSignerKeygen(args []string, stdout, stderr io.Writer) int {
	var opts signer.KeygenOptions
	var developerID bool
	config, done, status := signerKeyCommand("signer-keygen", "--team TEAMID [--developer-id] [--replace] [--common-name NAME] [--email ADDRESS] [--organization NAME]", args, stdout, stderr, func(flags *flag.FlagSet) {
		flags.StringVar(&opts.Team, "team", "", "10-character Apple team ID")
		flags.BoolVar(&developerID, "developer-id", false, "make a Developer ID Application key for macOS apps instead of an Apple Distribution key")
		flags.BoolVar(&opts.Replace, "replace", false, "make a new key although the team has a pending key or identity")
		flags.StringVar(&opts.CommonName, "common-name", "", "CSR common name (default \"macserve signer <team>\")")
		flags.StringVar(&opts.Email, "email", "", "CSR email address")
		flags.StringVar(&opts.Organization, "organization", "", "CSR organization")
	})
	if done {
		return status
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opts.Kind = certificateKind(developerID)
	csr, err := signer.GenerateKey(ctx, config, signer.ExecTools{Home: config.StateDir}, opts, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "macserve signer-keygen: %v\n", err)
		return 1
	}
	if _, err := stdout.Write(csr); err != nil {
		fmt.Fprintf(stderr, "macserve signer-keygen: %v\n", err)
		return 1
	}
	return 0
}

// runSignerImportCert imports an Apple-issued distribution certificate for
// the team's pending key and prints the identity for signer-policy.json.
func runSignerImportCert(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var team, certPath string
	var developerID bool
	config, done, status := signerKeyCommand("signer-import-cert", "--team TEAMID [--developer-id] --cert FILE|-", args, stdout, stderr, func(flags *flag.FlagSet) {
		flags.StringVar(&team, "team", "", "10-character Apple team ID")
		flags.BoolVar(&developerID, "developer-id", false, "import the certificate for the team's Developer ID Application key")
		flags.StringVar(&certPath, "cert", "", "Apple .cer file, DER or PEM; - reads standard input")
	})
	if done {
		return status
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "macserve signer-import-cert: %v\n", err)
		return 1
	}
	if certPath == "" {
		return fail(errors.New("--cert is required"))
	}
	reader := stdin
	if certPath != "-" {
		file, err := os.Open(certPath)
		if err != nil {
			return fail(err)
		}
		defer file.Close()
		reader = file
	}
	// One byte more than allowed, so ImportCertificate refuses a larger file.
	raw, err := io.ReadAll(io.LimitReader(reader, signer.MaxCertificateLen+1))
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := signer.ImportCertificate(ctx, config, signer.ExecTools{Home: config.StateDir}, team, certificateKind(developerID), raw, time.Now())
	if err != nil {
		return fail(err)
	}
	line, err := json.Marshal(result)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, string(line))
	return 0
}

func certificateKind(developerID bool) signer.CertificateKind {
	if developerID {
		return signer.DeveloperID
	}
	return signer.Distribution
}

func signerIdentity(c signer.Config) hostguard.SignerIdentity {
	return hostguard.SignerIdentity{SignerUID: c.SignerUID, SignerGID: c.SignerGID, RPCGID: c.RPCGID, JobUID: c.JobUID, JobGID: c.JobGID, ControllerUID: c.ControllerUID, StateDir: c.StateDir, SocketDir: filepath.Dir(c.Socket)}
}
