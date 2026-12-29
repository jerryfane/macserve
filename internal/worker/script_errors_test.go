package worker

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

// A failed script job's reason names the errors its script printed, on
// either stream, split across writes and without a final newline; a script
// that exits 0 adds none.
func TestFailedScriptJobReasonNamesItsErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit int
		want []string
	}{
		{name: "failed", exit: 1, want: []string{"command failed: exit 1", "\nscript error: DuoShots first run failed", "\nscript error: boot failed", "\nscript error: last line"}},
		{name: "succeeded", exit: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var script Command
			play := scriptHook(t, map[string]string{"shot.png": "png"}, &script)
			runner := &fakeRunner{}
			runner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
				handled, result, err := play(ctx, c, out, stderr)
				if !handled {
					return handled, result, err
				}
				for _, part := range []string{"building\n::err", "or::DuoShots first run ", "failed\necho ::error::quoted\n::errors::other\n::error::\n", "::error::last line"} {
					if _, err := io.WriteString(out, part); err != nil {
						return true, result, err
					}
				}
				if _, err := io.WriteString(stderr, "::error file=a.sh,line=3::boot failed\r\n"); err != nil {
					return true, result, err
				}
				result.ExitCode = tc.exit
				return true, result, nil
			}
			_, _, result, _ := runScriptJob(t, runner, scriptCheckout)
			if (result.State == model.Failed) != (tc.exit != 0) || !result.CleanupOK {
				t.Fatalf("script job: %+v", result)
			}
			for _, want := range tc.want {
				if !strings.Contains(result.Reason, want) {
					t.Errorf("reason lacks %q: %q", want, result.Reason)
				}
			}
			if got, want := strings.Count(result.Reason, "script error: "), max(0, len(tc.want)-1); got != want {
				t.Errorf("reason names %d errors, want %d: %q", got, want, result.Reason)
			}
		})
	}
}

// What a script prints cannot push a reason past its bound.
func TestScriptErrorsAreBounded(t *testing.T) {
	var collected scriptErrors
	w := collected.wrap(io.Discard)
	for range 8 {
		if _, err := io.WriteString(w, "::error::"+strings.Repeat("é", 5000)+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	reason := collected.appendTo("command failed")
	if len(reason) > 2000 || strings.Count(reason, "script error: ") != maxScriptErrors || !strings.HasSuffix(reason, "and 3 more script error(s), see the log") || strings.Contains(reason, "\uFFFD") {
		t.Fatalf("bounded reason (%d bytes): %q", len(reason), reason)
	}
	long := strings.Repeat("x", maxScriptReasonBytes)
	if got := collected.appendTo(long); got != long {
		t.Fatalf("a full reason grew to %d bytes", len(got))
	}
}
