package worker

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

// stderrSink collects the job log's stderr stream.
type stderrSink struct {
	mu   sync.Mutex
	text strings.Builder
}

func (s *stderrSink) Log(stream, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream == "stderr" {
		s.text.WriteString(text)
	}
	return nil
}

func (s *stderrSink) Stage(model.State) error { return nil }

// A trimmed UI-test job writes the disabled-service list for its new device
// before the first boot and reports the services that loaded anyway; a
// failed service listing does not fail the job. A job without the opt-in
// runs none of these commands.
func TestTrimmedSimulatorDisablesServicesBeforeBoot(t *testing.T) {
	for _, tc := range []struct {
		name, members, listing, want string
		exit                         int
	}{
		{name: "stock"},
		{name: "trimmed", members: `"trim_simulator":true`, listing: "PID\tStatus\tLabel\n-\t0\tcom.apple.gamed\n", want: "21 of 21 services off; still loaded: []"},
		{name: "list ignored", members: `"trim_simulator":true`, listing: "PID\tStatus\tLabel\n41\t0\tcom.apple.searchd\n-\t0\tcom.apple.searchd.other\n", want: `20 of 21 services off; still loaded: ["com.apple.searchd"]`},
		{name: "listing fails", members: `"trim_simulator":true`, exit: 1, want: "services not checked"},
		{name: "listing empty", members: `"trim_simulator":true`, want: "services not checked: the listing names no service"},
		{name: "listing without services", members: `"trim_simulator":true`, listing: "PID\tStatus\tLabel\ncom.apple.searchd\n", want: "services not checked: the listing names no service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{tests: retryReport(t, "herdrup-uitests.json")}
			runner.hook = func(_ context.Context, c Command, out, _ io.Writer) (bool, ProcessResult, error) {
				if len(c.Args) > 1 && c.Args[0] == "simctl" && c.Args[1] == "spawn" {
					io.WriteString(out, tc.listing)
					return true, ProcessResult{ExitCode: tc.exit, CleanupOK: true}, nil
				}
				return false, ProcessResult{}, nil
			}
			engine := engineFixture(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
			sink := &stderrSink{}
			result, err := engine.Execute(context.Background(), parallelUITestJob(t, tc.members), source, bytes.NewReader(data), nil, sink)
			if err != nil || result.State != model.Succeeded || !result.CleanupOK {
				t.Fatalf("job: %+v %v", result, err)
			}
			dir := "/private/var/tmp/com.apple.CoreSimulator.SimDevice." + ownedUDID
			var steps []string
			for _, c := range runner.commands {
				switch {
				case c.Executable == "/bin/mkdir" && slices.Equal(c.Args, []string{"-m", "700", dir}):
					steps = append(steps, "mkdir")
				case c.Executable == "/usr/libexec/PlistBuddy":
					if c.Args[len(c.Args)-1] != dir+"/disabled.plist" || !slices.Contains(c.Args, "Add :com.apple.searchd bool true") {
						t.Fatalf("service list: %q", c.Args)
					}
					steps = append(steps, "list")
				case len(c.Args) > 1 && c.Args[0] == "simctl" && slices.Contains([]string{"create", "boot", "bootstatus", "spawn"}, c.Args[1]):
					steps = append(steps, c.Args[1])
				}
			}
			want := []string{"create", "boot", "bootstatus"}
			if tc.members != "" {
				want = []string{"create", "mkdir", "list", "boot", "bootstatus", "spawn"}
			}
			if !slices.Equal(steps, want) {
				t.Fatalf("steps %q, want %q", steps, want)
			}
			if log := sink.text.String(); !strings.Contains(log, tc.want) || tc.want == "" && strings.Contains(log, "trimmed simulator") {
				t.Fatalf("job log, want %q: %s", tc.want, log)
			}
		})
	}
}
