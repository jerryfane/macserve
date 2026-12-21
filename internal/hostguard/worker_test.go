package hostguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDedicatedJobIdentityExcludesRootOwnerAndController(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		uid, gid, controller, owner uint32
	}{
		{"root", 0, 502, 503, 501},
		{"system-account", 499, 502, 503, 501},
		{"owner", 501, 502, 503, 501},
		{"controller", 503, 502, 503, 501},
		{"root-group", 502, 0, 503, 501},
		{"root-controller", 502, 502, 0, 501},
		{"missing-owner", 502, 502, 503, 0},
		{"owner-controller", 502, 502, 501, 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := DistinctJobIdentity(tc.uid, tc.gid, tc.controller, tc.owner); err == nil {
				t.Fatal("unsafe job identity accepted")
			}
		})
	}
	if err := DistinctJobIdentity(502, 20, 503, 501); err != nil {
		t.Fatalf("dedicated standard account rejected: %v", err)
	}
}

func TestUnprivilegedConfigAndSymlinksCannotAuthorizeBroker(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "worker.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := RootConfig(path); err == nil {
			t.Fatal("owner-writable config trusted as root-managed")
		}
		if err := Worker(path); err == nil {
			t.Fatal("same-UID production worker remains enabled")
		}
	}
	link := filepath.Join(dir, "config-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := RootConfig(link); err == nil {
		t.Fatal("symlink config trusted")
	}
	if err := RootDirectory(link); err == nil {
		t.Fatal("symlink protected root trusted")
	}
}

// #215: under job load (Studio 2026-12-21 04:16:49Z) the maintenance probe's
// `launchctl print gui/<uid>` was killed at its deadline and reported as
// "dedicated job GUI session unavailable", a finding that published
// isolation_unavailable and cancelled running jobs; the next probe found the
// session. A check cut short observed nothing: it is a deadline, which
// maintenance counts as a probe without evidence. A check that ended on its
// own is still judged on its status.
func TestJobGUISessionKilledCheckIsADeadline(t *testing.T) {
	dir := t.TempDir()
	write := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	blocking := write("launchctl-blocks", "#!/bin/sh\n: > \"${0%/*}/blocked\"\nexec /bin/sleep 5\n")
	missing := write("launchctl-missing", "#!/bin/sh\necho 'Could not find domain for user gui: 502' >&2\nexit 113\n")
	present := write("launchctl-present", "#!/bin/sh\n[ \"$1 $2\" = 'print gui/502' ] || exit 64\necho 'gui/502 = {'\n")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := jobGUISession(ctx, "502", nil, blocking)
	if _, statErr := os.Stat(filepath.Join(dir, "blocked")); statErr != nil {
		t.Fatalf("the check never reached its blocking phase: %v", statErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("killed check: %v, want a deadline", err)
	}

	err = jobGUISession(context.Background(), "502", nil, missing)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "GUI session unavailable") {
		t.Fatalf("missing domain: %v, want a finding that is not a deadline", err)
	}
	if err := jobGUISession(context.Background(), "502", nil, present); err != nil {
		t.Fatalf("present domain: %v", err)
	}
}
