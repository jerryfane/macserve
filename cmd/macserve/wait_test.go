package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

// A pinned field left out of the expectation is never compared with the
// receipt, so a receipt for another request would pass (#307).
func TestWaitPinsReachEveryExpectation(t *testing.T) {
	var pins waitPins
	if err := json.Unmarshal([]byte(`{
		"repository_id": 7,
		"app_id": 9,
		"request": {
			"repo": "example-org/example-app",
			"kind": "simulator_test",
			"profile": "example-test-v1",
			"xcode": {"version": "16.0", "build": "16A242d"},
			"simulator": {"runtime": "runtime", "device_type": "device"},
			"release": {},
			"build_for_testing": true,
			"products": {"producer_job_id": "job-1"},
			"only": ["AppTests/LoginTests"]
		},
		"profile_digest": "digest",
		"required_tests": ["AppTests/LoginTests/testLogin"],
		"retry_iterations": 2
	}`), &pins); err != nil {
		t.Fatal(err)
	}
	expected := pins.expected("head")
	fields := reflect.ValueOf(expected)
	for i := range fields.NumField() {
		if fields.Field(i).IsZero() {
			t.Errorf("pinned %s does not reach the expectation", fields.Type().Field(i).Name)
		}
	}
	if expected.SHA != "head" || !slices.Equal(expected.Only, []string{"AppTests/LoginTests"}) {
		t.Errorf("expectation: %+v", expected)
	}
}
