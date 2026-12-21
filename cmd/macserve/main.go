package main

import (
	"fmt"
	"io"
	"os"

	"github.com/jerryfane/macserve/internal/worker"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "_legacy-login-count":
		if len(args) != 1 {
			return 2
		}
		count, err := worker.LegacyLoginItemCount()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, count)
		return 0
	case "_job-exec", "_job-signal", "_job-qos", "_job-login-items":
		var err error
		switch args[0] {
		case "_job-exec":
			err = worker.PrivateJobExec(args[1:])
		case "_job-login-items":
			err = worker.PrivateJobLoginItems(args[1:])
		case "_job-qos":
			err = worker.PrivateJobQoS(args[1:])
		default:
			err = worker.PrivateJobSignal(args[1:])
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "_qualify-job-probe", "_qualify-job-probe-child", "_qualify-tool-evidence":
		return runQualifyPrivate(args[0], args[1:], stdout, stderr)
	case "worker-reset":
		return runWorkerReset(args[1:], stdout, stderr)
	case "worker-persistence":
		return runWorkerPersistence(args[1:], stdout, stderr)
	case "worker-quiescent":
		return runWorkerQuiescent(args[1:], stdout, stderr)
	case "-h", "--help":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "macserve: help does not accept arguments")
			return 2
		}
		usage(stdout)
		return 0
	case "worker":
		return runWorker(args[1:], stdout, stderr)
	case "keyholder":
		return runKeyholder(args[1:], stdout, stderr)
	case "signer":
		return runSigner(args[1:], stdout, stderr)
	case "signer-init":
		return runSignerInit(args[1:], stdout, stderr)
	case "signer-keygen":
		return runSignerKeygen(args[1:], stdout, stderr)
	case "signer-import-cert":
		return runSignerImportCert(args[1:], os.Stdin, stdout, stderr)
	case "maintenance":
		return runMaintenance(args[1:], stdout, stderr, false)
	case "maintenance-observe":
		return runMaintenance(args[1:], stdout, stderr, true)
	case "deploy-install":
		return runDeployInstall(args[1:], stdout, stderr)
	case "qualify":
		return runQualify(args[1:], stdout, stderr)
	case "wait":
		return runWait(args[1:], stdout, stderr)
	case "testflight-upload":
		return runTestflightUpload(args[1:], stdout, stderr)
	default:
		// Onboarding commands are listed in onboarding.go only, so adding
		// or changing one never edits this dispatch again.
		if command, ok := onboardingCommand(args[0]); ok {
			return command(args[1:], stdout, stderr)
		}
		fmt.Fprintf(stderr, "macserve: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: macserve <command>

Commands:
  worker      Protected root execution broker via the private controller socket
  keyholder   Hold the receipt and GitHub App keys for the controller as _macserve_key
  signer      Sign succeeded ios_archive jobs for the controller as _macserve_sign
  signer-init Create the signer receipt key, keychain secret and empty keychain
  signer-keygen Create a team's signing key in the signer keychain and print its CSR
  signer-import-cert Import a team's Apple Distribution certificate and print its identity SHA-1
  worker-reset  Reset job-user persistence and record audited GUI baseline PIDs
  worker-persistence Inspect private registration candidates or accept an exact reviewed digest
  worker-quiescent Read-only: fail on any job process outside the audited GUI baseline
  wait        Request exact-head GitHub evidence and verify pinned receipts
  testflight-upload Verify a signed ios_archive job's App.ipa and upload it to App Store Connect
  maintenance Observe qualified host boundaries and publish fail-closed health
  maintenance-observe Collect live qualification inputs without approving them
  deploy-install Plan or install reviewed disabled deployment assets
  qualify     Collect, inspect and explicitly approve boundary evidence
`)
	writeOnboardingUsage(w)
	fmt.Fprint(w, `
Use macserve <command> --help for command help.
`)
}
