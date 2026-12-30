package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

// A shard runs only after its warm-up test was executed and passed.
// xcodebuild's exit status alone does not say so: it can be 0 when
// -only-testing matched nothing.
func TestWarmUpMustRunItsTest(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "evidence", "testdata", "herdrup-uitests.json"))
	if err != nil {
		t.Fatal(err)
	}
	shard := strings.ReplaceAll(strings.ReplaceAll(string(report), `"HerdrUITests"`, `"HerdrTests"`), "TerminalControlTests", "CoreTests")
	const config = `{"version":1,"work_dir":".","project":"Herdr.xcodeproj","scheme":"Herdr","unit_test":{"shards":{"core":["HerdrTests/CoreTests"]},"warm_up":{"core":"HerdrTests/CoreTests/loads()"}}}`
	const ran = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"Test Plan","name":"Herdr","result":"Passed","children":[` +
		`{"nodeType":"Unit test bundle","name":"HerdrTests","result":"Passed","children":[{"nodeType":"Test Suite","name":"CoreTests","result":"Passed","children":[` +
		`{"nodeType":"Test Case","name":"loads()","nodeIdentifier":"CoreTests/loads()","result":"Passed","durationInSeconds":0.25}]}]}]}]}`
	for name, tc := range map[string]struct {
		warmUp  string
		toolErr error
		ok      bool
	}{
		"ran": {warmUp: ran, ok: true},
		// What Xcode 27.1 reports, with exit 0, for a name that matches nothing.
		"no test":      {warmUp: `{"testPlanConfigurations":[{"configurationId":"1","configurationName":"Test Scheme Action"}],"devices":[],"testNodes":[{"name":"Herdr","nodeType":"Test Plan","result":"unknown"}]}`},
		"another test": {warmUp: strings.ReplaceAll(ran, "loads()", "other()")},
		"skipped":      {warmUp: strings.ReplaceAll(ran, "Passed", "Skipped")},
		"failed":       {warmUp: strings.ReplaceAll(ran, "Passed", "Failed")},
		"no result":    {toolErr: errors.New("exit status 1")},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &fakeRunner{tests: shard}
			runner.hook = func(_ context.Context, c Command, out, _ io.Writer) (bool, ProcessResult, error) {
				if filepath.Base(c.Executable) != "xcresulttool" || !strings.HasSuffix(argValue(c.Args, "--path"), "/warm-up.xcresult") {
					return false, ProcessResult{}, nil
				}
				if tc.toolErr != nil {
					return true, ProcessResult{ExitCode: 1, CleanupOK: true}, tc.toolErr
				}
				_, err := io.WriteString(out, tc.warmUp)
				return true, ProcessResult{CleanupOK: true}, err
			}
			engine := engineFixture(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": config})
			result, err := engine.Execute(context.Background(), testTemplateJob(t, model.UnitTest, "core"), source, bytes.NewReader(data), nil, nil)
			commands := checkoutCommands(runner)
			if len(commands) < 2 || !slices.Contains(commands[1].Args, "-only-testing:HerdrTests/CoreTests/loads()") {
				t.Fatalf("no warm-up: %+v", commands)
			}
			if bundle := argValue(commands[1].Args, "-resultBundlePath"); bundle != filepath.Join(filepath.Dir(commands[1].Dir), "warm-up.xcresult") {
				t.Fatalf("warm-up result bundle %q", bundle)
			}
			if tc.ok {
				if err != nil || result.State != model.Succeeded || len(commands) != 3 {
					t.Fatalf("%d commands, %+v %v", len(commands), result, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "warm_up test HerdrTests/CoreTests/loads()") || result.State == model.Succeeded || !result.CleanupOK || len(commands) != 2 {
				t.Fatalf("%d commands, %+v %v", len(commands), result, err)
			}
		})
	}
}
