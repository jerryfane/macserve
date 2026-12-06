// Package evidence normalizes test reports and seals bounded artifact files.
package evidence

import "time"

type TestCase struct {
	ID    string `json:"id"`
	Suite string `json:"suite"`
	// Scope is the case's suite before per-device, configuration or argument
	// labels extended it into Suite; omitted when Suite has no such labels.
	// Bundle-relative required selectors match it (see RequiredMatch).
	Scope           string   `json:"scope,omitempty"`
	Name            string   `json:"name"`
	Outcome         string   `json:"outcome"`
	DurationSeconds float64  `json:"duration_seconds"`
	Failures        []string `json:"failures,omitempty"`
	Attempt         int      `json:"attempt"`
	// Container marks a failed container diagnostic, not an executed test.
	Container bool `json:"container,omitempty"`
	// RollupMessage, when non-empty on a Container record, is the synthetic
	// roll-up headline the parser prepended to Failures; omitted from JSON so
	// serialized evidence and receipts are unchanged.
	RollupMessage string `json:"-"`
	// Repetition is, in a retry job, an attempt's xcodebuild retry label
	// (First Run, Retry 1, ...) when the parser found it in a retry sequence
	// under one parent node with an unambiguous identity; MarkRetries groups
	// only labelled attempts. Omitted otherwise.
	Repetition string `json:"repetition,omitempty"`
	// Retried marks, in a retry job (see MarkRetries), the passing or
	// expected-failure last attempt of a case whose FailedAttempts earlier
	// attempts failed: the case passed on retry.
	Retried        bool `json:"retried,omitempty"`
	FailedAttempts int  `json:"failed_attempts,omitempty"`
	// Superseded marks a failed attempt of a case that passed on retry: it
	// keeps its failed outcome and messages but does not fail the job.
	Superseded bool `json:"superseded,omitempty"`
	// CaseFailures are, in a retry job, the case's own failure messages
	// (outside its attempts, a teardown for example) on its last attempt,
	// also in Failures. They keep that attempt failed, so the case cannot
	// pass on retry.
	CaseFailures []string `json:"case_failures,omitempty"`
}

type Summary struct {
	SchemaVersion    int    `json:"schema_version"`
	ParserVersion    string `json:"parser_version"`
	ParseStatus      string `json:"parse_status"`
	Tests            int    `json:"tests"`
	Passed           int    `json:"passed"`
	Failed           int    `json:"failed"`
	Skipped          int    `json:"skipped"`
	ExpectedFailures int    `json:"expected_failures"`
	// Retried counts the cases that passed on retry and Superseded their
	// failed attempts, which Failed does not count: Tests is Passed +
	// Failed + Skipped + ExpectedFailures + Superseded. Both are zero, and
	// omitted, outside a retry job.
	Retried         int        `json:"retried,omitempty"`
	Superseded      int        `json:"superseded,omitempty"`
	DurationSeconds float64    `json:"duration_seconds"`
	Cases           []TestCase `json:"cases"`
	RequiredTests   []string   `json:"required_tests"`
	XCResultSHA256  string     `json:"xcresult_sha256,omitempty"`
}

type Artifact struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	MediaType string    `json:"media_type"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Limits struct {
	MaxTotalBytes int64
	MaxFileBytes  int64
	MaxEntries    int
}
