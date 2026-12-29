package worker

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// While an adoption runs, the watch stays registered but runs no pass, even
// when a refresh asks for one: the manifest has one writer (#436).
func TestScriptWatchRunsNoPassDuringTheAdoption(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{devices: []string{baselineUDID, scriptUDID}, names: map[string]string{scriptUDID: "ipad-job-1"}}
	listings, release := make(chan struct{}, 8), make(chan struct{})
	var released sync.Once
	finish := func() { released.Do(func() { close(release) }) }
	runner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if strings.Join(c.Args, " ") == "simctl list devices --json" {
			listings <- struct{}{}
			<-release
		}
		return set.hook(ctx, c, out, stderr)
	}
	engine := engineFixture(t, runner)
	t.Cleanup(finish)
	engine.pause = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	m := manifest{
		JobID:                "job-1",
		DeveloperDir:         "/Applications/Xcode.app/Contents/Developer",
		ScriptDevicesPending: true,
		ScriptDevicesBefore:  []string{baselineUDID},
	}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	stop := engine.watchScriptDevices(context.Background(), &m)
	adopted := make(chan error, 1)
	go func() {
		watchErr, err := engine.adoptScriptDevices(context.Background(), &m)
		adopted <- errors.Join(watchErr, err)
	}()
	<-listings
	if engine.registeredWatch("job-1") == nil {
		t.Fatal("the watch ended before the adoption")
	}
	refreshed := make(chan struct{})
	go func() {
		defer close(refreshed)
		engine.refreshDevices(context.Background())
	}()
	select {
	case <-listings:
		t.Fatal("the watch lists devices during the adoption")
	case <-refreshed:
		t.Fatal("the refresh did not wait for the adoption")
	case <-time.After(200 * time.Millisecond):
	}
	finish()
	if err := <-adopted; err != nil {
		t.Fatal(err)
	}
	<-refreshed
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.ScriptDevices, scriptUDID) || engine.registeredWatch("job-1") != nil {
		t.Fatalf("after the adoption: %+v", m)
	}
}

// A finalization whose budget ends while its script's device watch still
// lists must return and leave deviceMu free for other jobs' simulator
// creations; the watch is then stopped without it (#226).
func TestScriptWatchHandoffDoesNotHoldDeviceMuForAPassInFlight(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{devices: []string{baselineUDID, scriptUDID}, names: map[string]string{scriptUDID: "ipad-job-1"}}
	listing, release := make(chan struct{}), make(chan struct{})
	var first, released sync.Once
	finish := func() { released.Do(func() { close(release) }) }
	runner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if strings.Join(c.Args, " ") == "simctl list devices --json" {
			first.Do(func() {
				close(listing)
				<-release
			})
		}
		return set.hook(ctx, c, out, stderr)
	}
	engine := engineFixture(t, runner)
	t.Cleanup(finish)
	// No periodic passes: only the refresh below starts one.
	engine.pause = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	m := manifest{
		JobID:                "job-1",
		DeveloperDir:         "/Applications/Xcode.app/Contents/Developer",
		ScriptDevicesPending: true,
		ScriptDevicesBefore:  []string{baselineUDID},
	}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	stop := engine.watchScriptDevices(context.Background(), &m)
	go engine.refreshDevices(context.Background())
	<-listing

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- engine.stopWriters(ctx, &m, "job-1") }()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stopWriters = %v, want its deadline", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the finalization waits for the watch's pass past its deadline")
	}
	if !engine.deviceMu.TryLock() {
		t.Fatal("deviceMu is still held")
	}
	engine.deviceMu.Unlock()

	finish()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	// The pass in flight completed and claimed the device; a later cleanup
	// still finds the script pending and deletes it.
	if !slices.Contains(m.ScriptDevices, scriptUDID) || !m.ScriptDevicesPending {
		t.Fatalf("after the watch ended: %+v", m)
	}
	if err := engine.stopWriters(context.Background(), &m, "job-1"); err != nil {
		t.Fatal(err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) || m.ScriptDevicesPending {
		t.Fatalf("devices %v, pending %v", got, m.ScriptDevicesPending)
	}
}
