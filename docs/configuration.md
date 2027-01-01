# Controller configuration and control

This page was split out of the [README](../README.md); text is unchanged unless noted. Installed values are listed in [install.md](install.md#2-supply-matching-protected-configurations).

`macserve-controller --config /absolute/path/to/controller.json` (the separate controller binary; `macserve` has
no `controller` subcommand) requires a root-controlled configuration and
a dedicated non-login, non-admin controller account distinct from the owner and job account. Configuration fields:
`root`, `socket`, `job_uid`, `owner_uid`, `profiles_file`, `listen`, `tls_certificate`, `tls_key`,
`principals`, `health_file`, `receipt`, `keyholder`, and optional `allowed_networks`, `pause_file`, `github`.
`github.policies` entries are either repository-form (a pinned `repository`/`repository_id`) or owner-form
(`owner`/`owner_id`, covering every repository the owner's App installation lists); a policy setting both is
refused. Each owner-form owner must also be in `receipt.owners`, and each repository-form repository in
`receipt.repositories` with its numeric ID. A repository-form policy may add a `matrix` of simulator test and
script template jobs (each entry a `profile`, `shard`, `simulator` and optional `tier` `fast`/`full`,
`timeout_seconds` and `skip_paths`, checked as `mac-evidence/<profile>/<shard>`, or `mac-evidence/<tier>/<shard>`
when tiered) and the `matrix_skip_drafts`, `matrix_full_label`, `matrix_skip_paths` and `profile_skip_paths`
options; owner-form policies refuse all five. See
[receipts and GitHub](receipts-and-github.md#owner-policies) for the fields, threat model and migration, and
[policy matrices](receipts-and-github.md#policy-matrices) for the matrix.
Profiles and the public TLS certificate are root-controlled. The TLS private key is a controller-private file; the
receipt and App private keys are the [keyholder](#keyholder)'s, and `receipt.private_key_file` and
`github.private_key_file` name them only for the keyholder (exactly
`/Library/macserve/var/keyholder/secrets/receipt-key.pem` and `.../github-app.pem`; the controller never opens
them). No secret is supplied through command arguments or a worker lease.
`job_uid` identifies the unprivileged execution account. The private executor socket always
authenticates peer UID `0` in production, independently of `job_uid`.

The TLS 1.3 listener requires a literal assigned tailnet address and port. Allowed networks default to
`100.64.0.0/10` and `fd7a:115c:a1e0::/48`; configuration can narrow these ranges, not enable LAN/public,
wildcard or loopback listeners. Client authorization is independent of network membership.
Each principal has `id`, `token_sha256`, `repositories`, `scopes`, and optional `revoked`. Scopes are
`jobs:submit`, `jobs:read`, `jobs:cancel`, `release:archive`, `release:sign`, `release:sign-mac`, `service:admin`. Only SHA-256 digests are persisted; plaintext
high-entropy bearer credentials belong in the caller's private credential storage.
`keyholder` connects the controller to the [keyholder](#keyholder); the controller refuses to start without it.
Optional `signer` connects the controller to the [code signer](#code-signer).

- `POST /v1/jobs` requires `Idempotency-Key` and a profile-matching exact-SHA request.
- Queued jobs are claimed in fair order, into as many lanes as [`max_concurrent_jobs`](#concurrent-jobs-max_concurrent_jobs) allows. The next claim takes the oldest queued job of the repository
  that has waited longest since its last claim (its newest retained job's start); a repository with no retained
  started job goes first, and ties keep submission order. A burst from one repository therefore delays another
  repository's job by at most one claim per other repository with queued jobs, and each repository's own jobs
  keep submission order, except that a tiered GitHub policy's fast entries and builds are claimed before its
  full-tier shards, with a bound on how often a full shard is passed (see
  [fast and full tiers](receipts-and-github.md#fast-and-full-tiers)). The claim order is this fair order with
  those tiers applied.
- `GET /v1/capabilities` and `/v1/jobs` expose authorized profiles and jobs without controller recipes or paths.
  Capabilities' `service_version` is the controller binary's build version: the release tag for a release build
  (as `macserve-controller version --json` reports it). Capabilities' `lanes_busy` (jobs holding a lane) and
  `queued` (queued jobs) count every repository's jobs, beside `max_concurrent_jobs`; they name none.
  Capabilities' `features` lists optional behaviours a client must see before relying on them:
  `admin_pause_if_generation` (v0.1.79) means `PUT`/`DELETE /v1/admin/pause` honor `if_generation` (below).
  `job_only` means `POST /v1/jobs` takes a test job's [`only` list](#test-lists).
- `GET /v1/jobs` lists the jobs of every repository the principal may read: its exact repositories and every
  repository of an owner it holds an `owner/*` grant for (before #164 an `owner/*` grant listed none without
  `repo=`). `repo=` narrows to one. Jobs are **newest first** by default
  (`order=newest`; `order=oldest` is submission order, the only order before #161). `state=` is a comma list of
  job states (`queued`, `preparing`, `running`, `finalizing`, `cancelling`, `succeeded`, `failed`, `timed_out`,
  `cancelled`, `interrupted`, `expired`) and the aliases `active` (`preparing`, `running`, `finalizing`,
  `cancelling`) and `terminal` (the six final states), e.g. `GET /v1/jobs?state=queued,active`. `limit` is 1..1000
  (default 50); `next_cursor`, when set, continues the same query: pass it as `cursor=` with the same `state=` and
  `repo=`. A cursor keeps its order (`order=` may be omitted on later pages); it is a durable position, so jobs
  added or pruned meanwhile never shift it. An unknown or empty state, an unknown order, a repeated `state=` or
  `order=`, or a cursor with the other order is `400 invalid_request`.
- A `queued` job's view (`GET /v1/jobs/{id}` and the list) carries `blocked_by` (the service and host blockers) and
  `waiting`, why the scheduler has not claimed it yet:
  `{"reason": "all lanes busy", "lanes_busy": 6, "lanes": 6, "position_in_repository": 2, "queued_ahead_overall": 5}`.
  `lanes_busy` counts jobs holding a lane, `lanes` the lanes claims fill (`max_concurrent_jobs`, capped by the
  worker's), `position_in_repository` is the job's place among its repository's queued jobs in the claim order
  (1 is that repository's next), and `queued_ahead_overall` counts the queued jobs of every repository that the
  claim order claims first. Neither names another job. `reason` is the first of these that holds, checked in the
  scheduler's order: `service unavailable` (the controller status could not be read), `service quarantined`,
  `service paused`, `worker unavailable` (no live worker asking for work), `worker idle check` (a completion waits for
  the worker's idle check, which holds every start), `host not ready` (see `blocked_by`), `all lanes busy`,
  `an exclusive job is running`, `concurrent script limit
  reached` (for a concurrent `simulator_script` job when two are already active, which waits without holding the jobs
  behind it), `an exclusive
  job is next`, `simulator start stagger` (the next job uses a simulator while another simulator job is starting),
  `memory budget` (the next job would exceed the 192 GiB concurrent cap), `disk budget` (the summed per-kind disk
  reserves of the active jobs and the next job do not fit the free-space floor or accounted disk budget), `next in
  line` (this job is claimed on the worker's next request), or `jobs ahead are starting` (a lane is free and the job
  ahead of it is claimed first).
  The last six describe the claim order's head, which holds the jobs behind it too, except that a build passing a head
  held by the start stagger is `next in line`. `waiting` is advisory and
  approximate: it is read from the queue, service state, readiness gate and controller state without claiming, a
  claim may land a moment later, and the claim order of jobs behind the head shifts each time a repository's job
  is claimed. A job no longer queued has none.
- `/v1/jobs/{id}` provides status, `/logs`, `/logs/stream`, `/results`, `/results/junit`, `/artifacts`,
  `/artifacts/{artifact_id}`, `/receipt`, `/receipt/manifest?sha256=DIGEST`, and `POST /cancel`.
  Missing signed receipts return `409`, not success. Non-executed cancellation/expiry or interrupted jobs with
  no collected completion have no execution receipt; GitHub reports non-success, never invented evidence.
- A job whose cancellation was requested carries `cancel_reason` in `GET /v1/jobs/{id}`, the `GET /v1/jobs` list and
  the cancel response: `source` (`client`, `admin_pause`, `deadline`, `host_readiness`, `gate_error`, `log_limit`,
  `controller_shutdown`, `github`, `worker_admission` or `stalled`), `at` (when the request was recorded), `principal` for
  `client` and `admin_pause`, `blockers` (the readiness gate's, e.g. `isolation_unavailable`,
  `host_memory_pressure`) for `host_readiness`, and an optional `detail` of at most 512 bytes (the client or pause
  reason, the gate error, the gate's free and accounted bytes and, apart, the products pool's (`products_bytes`), the
  worker's refusal reason). A `client` detail ends
  with who sent the cancel as the controller sees it, `[via remote=<peer> ua="…"]` plus `xff="…"` and
  `forwarded="…"` when those headers are present; caller-supplied values are sanitized (non-printable runes become
  `?`, `"` becomes `'`, `\` becomes `/`) and bounded (128 bytes for the User-Agent, 96 for each forwarding header),
  and a long reason is cut to keep them. The controller records
  `worker_admission` when the worker reports that it refused the job before it ran for a cause of the service's
  own (`admission_refused` in its completion; `acl_census_unavailable`: an admission inspection, such as an ACL
  census or a membership check, cut short by its deadline on a loaded host; `relaunch_unverified`: an admission
  that could not verify an exited audited GUI process's launchd relaunch, beside running jobs for 3 s) with a failed
  result and `cleanup_ok`;
  the job then ends `cancelled`. A refusal `worker_draining` (the worker drains for another job's unverified cleanup
  and refused the job before it started, #214) is not a cancellation: the job returns to the queue untouched. It
  records `stalled` when the worker reports that it ended the job itself because
  the run command's output stopped for the template's stall limit (`stalled` in its completion; see
  `stall_seconds` below); the job then ends `cancelled` with that reason (`stalled: no job output for …`), not
  `cancellation requested`, or `failed` if its cleanup was not confirmed. Only the first request is
  recorded and it survives the job's finish, whose
  `reason` says only `cancellation requested` (a `stalled` job's names its cause). Receipts never carry it and are byte-identical with or without it;
  jobs never cancelled, or cancelled before this field existed (store schema version 6), have none.
- A `failed`, `timed_out`, `interrupted` or `expired` job carries `failure_category` (its state) and, when a reason
  was recorded, `failure_reason` in `GET /v1/jobs/{id}` and `GET /v1/jobs`, for example the keyholder's reason for
  refusing a receipt.
- A failed job whose completion recorded a retryable infrastructure hint carries read-only `infra_retry` in
  `GET /v1/jobs/{id}` and `GET /v1/jobs` (currently `runner_launch_refused`, persisted in the same lease-bound
  completion transaction as the terminal failure; store schema version 10). The job keeps its real `failed` state,
  exit code, error/reason, logs, test evidence and signed failure receipt unchanged; receipts never carry
  `infra_retry`. Pull mode uses the hint to start at most one automatic rerun (see
  [receipts-and-github.md](receipts-and-github.md)).
- A finished job whose worker recorded workspace usage carries read-only `peak_workspace_bytes` in
  `GET /v1/jobs/{id}` and `GET /v1/jobs` (the maximum charged bytes observed across the job's workspace during
  prepare checks, monitor samples and the final deferred check, persisted in the same lease-bound completion
  transaction; store schema version 11). Jobs before schema version 11, or not yet executed, omit it; receipts
  never carry `peak_workspace_bytes` and are byte-identical with or without it.
- `PUT /v1/admin/pause` accepts `{"reason":"benchmark-20261229-a1","mode":"drain"}` or `cancel_active`. Use a reason
  no other pause has: a later pause with the same reason cannot be told from yours.
  Poll `GET /v1/admin/state` until `quiescent=true` before benchmarking; acceptance of pause is not quiescence.
  `DELETE /v1/admin/pause` clears only manual pause. An optional owner-controlled pause marker also blocks dispatch.
- With GitHub pull mode, `GET /v1/admin/state` also reports `github_poll`, kept in memory since the controller
  started: `running_since` while a poll cycle runs; `last`, the last finished cycle (`started_at`, `ended_at`,
  `failures`, `next_at`, and `wait_reason`: `poll_interval`, or `rate_limit` when GitHub asked for a longer wait);
  and `last_rate_limit` (`at`, `http_status`, `retry_at`), which stays after later cycles succeed.
- Optimistic precondition (v0.1.79, feature `admin_pause_if_generation`): `PUT /v1/admin/pause` takes an optional
  `"if_generation": N` in its body and `DELETE /v1/admin/pause` an optional `?if_generation=N`. N is the service
  `generation` the caller read (`GET /v1/admin/state` `service.generation`, or the `generation` of a pause
  response). The controller applies the pause or the resume only if the current generation still equals N,
  checked and written in one transaction; otherwise it changes nothing and answers `409` with code
  `pause_precondition_failed` and the current state as `service`. A value that is not canonical decimal digits
  from 0 to 2^63-1 (sign, leading zero, fraction, exponent, string, `null`), a repeated query value, or a DELETE
  query that does not parse is `400 invalid_request`. Without `if_generation` both routes behave as before.
  Not only pauses bump `generation`: so do a quarantine, a new worker's registration, a quiescence
  acknowledgement, and each job's controller source-cleanup intent being recorded and confirmed (at dispatch and
  after it ends). So a `409` can be spurious, especially while jobs run or a drain completes: re-read
  `GET /v1/admin/state`, check that the pause is still the one you mean (`pause_reason`), and retry with the new
  generation. A resume of a service that is not paused, at the current generation, succeeds and changes nothing.
  Check `features` in `GET /v1/capabilities` first (it needs the scope `jobs:read`; `service:admin` alone gets
  `403`): a controller without it refuses the PUT field (`400`, unknown field) but ignores the
  DELETE query parameter, so its resume would be unconditional.
- Per-job admin QoS (v0.1.87, feature `admin_job_qos`): `POST /v1/admin/jobs/{id}/qos` (scope `service:admin`)
  with strict JSON body `{"mode":"background"|"normal"}` adjusts Darwin background QoS (`PRIO_DARWIN_BG`) on a
  running (delivered) job's labelled process set, including simulator descendants that left the process group.
  `background` is re-applied on each worker heartbeat (5 s) so newly spawned simulator processes are demoted too,
  and auto-reverts to `normal` 30 minutes after the last `background` request. `normal` stops re-applying and
  clears that setting on the job's processes, one pass per heartbeat until a pass sees no new process; on a build
  that keeps starting processes that can be the end of the job. The job command tree's `taskpolicy -c utility` clamp
  stays, and so does a background setting that a process chose itself. Allowed for any job kind; does not extend
  deadlines. Every request is audit-logged with caller provenance.
- Per-job admin pause/resume (v0.1.87, feature `admin_job_pause`): `POST /v1/admin/jobs/{id}/pause` and
  `POST /v1/admin/jobs/{id}/resume` (scope `service:admin`, empty body or `{}`) pause and resume a running plain
  `build` job (`kind == "build"`, `build_for_testing == false`) with at least 10 minutes of deadline remaining.
  Simulator kinds, `build_for_testing`, `ios_archive`, non-running jobs, and jobs with less than 10 minutes
  remaining are refused (`422`/`409`). The worker signals `SIGSTOP`/`SIGCONT` to the job's labelled process set.
  While paused, the job deadline and stall watchdog clocks are frozen; on resume (manual or automatic after
  30 minutes), the deadline is extended atomically by the paused duration and the pause interval is recorded in
  the completion record and signed receipt. Cancellation or cleanup always sends `SIGCONT` before `SIGTERM`.
  Every request is audit-logged with caller provenance.
- `POST /v1/jobs/{id}/sign` (scope `release:sign`; the job's own principal or `service:admin`) signs a succeeded
  `ios_archive` job through the code signer: `202` while signing, `200` once signed, a failed signing is retried.
  `GET /v1/jobs/{id}/signing` reports the signing sub-status. The agent then uploads the signed `App.ipa` with
  `macserve testflight-upload` ([TestFlight](testflight.md)); macserve never uploads an app to App Store Connect.
  A succeeded `mac_app` job is signed the same way with scope `release:sign-mac` instead, which `release:sign` does not
  include: the signer signs the app with the team's Developer ID identity, has Apple notarize it and returns
  `App-signed.zip`, `App.dmg` and `signer-receipt.json`. It refuses an app whose bundle ID and repository are not in
  `mac_apps` of `signer-policy.json` or whose version is not the release's.

### Example: submit a job with curl

(Moved from the README.) From another machine, use the API directly. It listens only on the Mac's tailnet address, over TLS 1.3 with the
installer-generated certificate. The request must carry the template's exact Xcode pins, which
`GET /v1/capabilities` reports:

```sh
MACSERVE=https://100.64.0.10:8443          # your controller's tailnet address and port
CURL=(curl -fsS --cacert tls-cert.pem -H "Authorization: Bearer $MACSERVE_TOKEN")

XCODE=$("${CURL[@]}" "$MACSERVE/v1/capabilities" |
  jq -c '.templates[] | select(.id == "org-ios-sim-build-v1") | .xcode')

JOB=$(jq -n --arg sha "$(git rev-parse HEAD)" --argjson xcode "$XCODE" \
  '{repo: "your-org/your-app", sha: $sha, kind: "build", profile: "org-ios-sim-build-v1", xcode: $xcode}' |
  "${CURL[@]}" -X POST "$MACSERVE/v1/jobs" \
    -H "Content-Type: application/json" -H "Idempotency-Key: $(uuidgen)" --data-binary @- |
  jq -r .id)

"${CURL[@]}" "$MACSERVE/v1/jobs/$JOB"          # status
"${CURL[@]}" "$MACSERVE/v1/jobs/$JOB/logs"     # paged logs (or /logs/stream for SSE)
"${CURL[@]}" "$MACSERVE/v1/jobs/$JOB/results"  # xcresult summary (or /results/junit)
"${CURL[@]}" "$MACSERVE/v1/jobs/$JOB/receipt"  # signed receipt; 409 until one exists
```

`tls-cert.pem` is the controller certificate installed at `/Library/macserve/config/tls-cert.pem`. The token needs
the `jobs:submit` and `jobs:read` scopes for that repository (or an `owner/*` entry). Resending the identical
request with the same `Idempotency-Key` returns the existing job; a different request under that key is refused.

Job kinds are `build`, `unit_test`, `simulator_ui_test`, `simulator_script`, `ios_archive` and `mac_app`; the last
three run only from an org template. A `simulator_script` request names a `shard` of the repository's `.macserve.json` `script` section,
`{"script": {"shards": {"duo-screenshots": {"run": "Tools/ci/duo-screenshots.sh"}}}}`, where `run` is a relative path
(no absolute path, `..`, empty or `.` component) resolved against `work_dir` and the optional boolean
`prebuild` (default `true`) controls the build below; an omitted simulator is the
template's first pin. The worker builds the scheme for that simulator
(`xcrun xcodebuild … -destination id=${SIMULATOR_ID} -derivedDataPath ${DERIVED_DATA} build`), skipped when the shard sets `"prebuild": false`, and then runs
`/bin/bash <work_dir>/<run>` in `work_dir` (the script must be a regular checkout file reached without a
symlink, checked just before launch) with `PATH` unchanged and exactly these additions:

| Variable | Value |
| --- | --- |
| `MACSERVE_APP_DIR` | `${DERIVED_DATA}/Build/Products/Debug-iphonesimulator` |
| `MACSERVE_SIMULATOR_ID` | UDID of the job's booted simulator |
| `MACSERVE_OUTPUT` | `<workspace>/output`, created job-writable before the run |
| `MACSERVE_JOB_ID` | the job ID |

Exit 0 is success. The `MACSERVE_OUTPUT` directory is the job's required artifact: `/artifacts` lists it as
`output.tar.gz`, downloaded from `/artifacts/{artifact_id}`, within the usual artifact count and size budgets; a
symlink or special file under it fails the job. Script jobs have no `/results` test evidence.
When the script exits non-zero, the first 5 GitHub error annotations it printed (lines starting with `::error::` or
`::error …::`, each cut at 300 bytes) are added to the job's `failure_reason`; the receipt and the GitHub check show
them, so never print a secret in one. The request's
`timeout_seconds` is admitted against the template cap (default 3600 seconds, maximum 7200); a GitHub policy
matrix job gets the maximum ([policy matrices](receipts-and-github.md#policy-matrices)). There are no
per-shard timeouts. Preparation has a 30-minute budget. The full
`.macserve.json` rules are in [install.md](install.md#onboarding-a-repository).

A script job runs alone (see [Concurrent jobs](#concurrent-jobs-max_concurrent_jobs)) unless its template sets `"concurrent": true`, which only a
`simulator_script` template may set (any other kind refuses to load). The field is part of the template digest only when
set: a template without it keeps its digest, and adding it requires requalification like any template edit. Such a job
runs beside other jobs in the one job account, so its script must keep to this contract:

- touch only `MACSERVE_SIMULATOR_ID` and the simulators it creates itself with `xcrun simctl create` (in the default
  device set), name every simulator it creates with `$MACSERVE_JOB_ID`, and delete those it creates before it exits;
- never act on all simulators or on CoreSimulator itself: no `simctl shutdown all`, `simctl erase all`,
  `simctl delete all|unavailable`, killing or restarting `CoreSimulatorService`, `simdiskimaged` or `launchd_sim`, and
  no `simctl runtime` changes; no `pkill`/`killall` by name;
- keep `xcodebuild` test runs on its own devices (`-destination id=…`), with `-parallel-testing-enabled NO` or clones
  only in XCTest's own clone set.

The worker enforces what it can attribute. Just before the script starts it records the simulator inventory in the
job's manifest and watches for new devices whose name contains `MACSERVE_JOB_ID`: their UDIDs are attached to the job
so their processes (`launchd_sim` and children) count against its memory budget and are attributed to it even while two
concurrent scripts run (when only one script runs, unnamed devices are still attributed to it). At the end, before its
own simulator, every device owned by the job (named with its job ID, never naming another job's ID; an unnamed leftover
only when no other concurrent script is active) is shut down and deleted with the job's own simulator, and again for
any device created before the job's processes were stopped, once they are; one that survives deletion is contamination
(quarantine). A worker restart recovers them from the manifest the same way. Up to two concurrent script jobs may run
at once. The worker cannot see a script act on another job's simulator or on CoreSimulator: such a violation
shows up only as the other job's failure, and the residue rules of *Concurrent jobs in one job account* in
[architecture.md](architecture.md) still apply to anything it leaves.

A `simulator_ui_test` template may set `"trim_simulator": true` (any other kind, and a template with
`parallel_testing`, refuses to load). Its jobs boot their simulator without 21 background services that UI tests rarely
need: widgets, wallpaper and Live Activities, Spotlight, Screen Time and Family, photo analysis, contact posters and
Siri. Do not set it for tests that use one of these. The job log says how many of them stayed off. Like
`retry_failed_tests`, it is part of the template digest only when set.

A `simulator_ui_test` template may set `"retry_failed_tests": {"iterations": 2}` (2 is the only count; any other kind,
member or count refuses to load). Like `parallel_testing`, it is part of the template digest only when set, so adding
it requires requalification and a template without it keeps its digest. Its jobs' test runs add
`-retry-tests-on-failure -test-iterations 2`: xcodebuild reruns a failed test once. A test whose last attempt passed
passes on retry; one that failed on both attempts fails the job. A retry pass satisfies `required_tests`, and a test
whose retry is an expected failure (`XCTExpectFailure`) counts as an expected failure, unless the test case has a
failure of its own outside its attempts (a teardown, for example): that keeps it failed. The success rules are unchanged:
the test command must exit 0 (xcodebuild does when every test's last attempt passed), and no other non-zero exit
(build failure, runner crash, timeout) succeeds. `macserve wait` pins for such a template carry
`"retry_iterations": 2`. Unit-test templates cannot retry. See [install.md](install.md) and
[receipts-and-github.md](receipts-and-github.md) for what the evidence records.

**Stall limit.** A job of a `simulator_script` template is ended as `stalled` when its run command (the shard's
script) writes no byte to stdout or stderr for 10 minutes. The worker then SIGKILLs the command's process group and
every descendant that left it (a hung `simctl ui` or `simctl status_bar` under a wrapper such as `timeout`, which
puts its child in a group of its own), and the job's normal finalization shuts down and deletes its simulators and
takes its census within the usual cleanup budgets, so the lane is freed with cleanup confirmed. Prepare (source,
simulator, build), the evidence steps and the cleanup are never watched. A template may set `"stall_seconds": N`
(60 to 3600) to change the limit. A `unit_test` or `simulator_ui_test` template has no limit unless it sets
`stall_seconds`: a test run can be legitimately quiet for longer (one long test case, xcodebuild's result-bundle
processing on a loaded host, parallel-testing clone boots), and a UI-test run already gets xcodebuild's own test
timeouts and `retry_failed_tests`. `build` and `ios_archive` templates cannot set it. The field is part of the
template digest only when set. A stalled pull-mode attempt gets one automatic rerun (see
[receipts-and-github.md](receipts-and-github.md)); an API job is not rerun.

A Flutter template (one with a `flutter` pin: `version`, `sdk_sha256`, `ruby_sha256`, `cocoapods_version`,
`gems_sha256`) runs `build`, `unit_test`, `simulator_ui_test` or `ios_archive` jobs for repositories whose `.macserve.json` has a
`flutter` section, `{"app_dir": "apps/mobile", "prepare_ruby": ["scripts/add_call_directory_target.rb"]}` (at most 8
checkout-relative `.rb` scripts), with `work_dir` `<app_dir>/ios`, `workspace` `Runner.xcworkspace`, `scheme`
`Runner` (Flutter flavors and custom schemes are not supported), no `project`, `xcodegen` or `resolve_packages`;
other templates refuse such a file and a Flutter template refuses any other. Its
requests must name the pinned version exactly, `"flutter": {"version": "3.41.9"}`, and requests for any other recipe
must not name one. `<app_dir>/pubspec.lock` and `<app_dir>/ios/Podfile.lock` must be committed regular files (the
latter naming the pinned `COCOAPODS:` version); both are tracked, and a lockfile created during a Flutter job fails it.
The worker clones the root-owned SDK (`/Library/macserve/tools/flutter/<version>/flutter`) into
`${WORKSPACE}/flutter-sdk`, runs `flutter pub get --enforce-lockfile`, `flutter build ios --config-only --simulator
--debug`, each script with Ruby (`/Library/macserve/tools/ruby/<ruby_sha256[:12]>/bin/ruby`, gems from
`/Library/macserve/tools/cocoapods/<cocoapods_version>/gems`), then the simulator build `xcrun xcodebuild -workspace
ios/Runner.xcworkspace -scheme Runner -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS
Simulator' ... CODE_SIGNING_ALLOWED=NO ARCHS=arm64 build` (not `flutter build ios --simulator`: its universal-arch
`lipo -verify_arch arm64 x86_64` check fails with Xcode 27.1's lipo) or the usual test steps on
`ios/Runner.xcworkspace`, all in `app_dir` with `FLUTTER_ROOT`,
`PUB_CACHE`, `CP_HOME_DIR`, `GEM_HOME`/`GEM_PATH`, `FLUTTER_SUPPRESS_ANALYTICS=true`, `CI=true` and the Flutter, Ruby
and gem `bin` directories first on `PATH`. Preparation has a 30-minute budget; the observed Flutter, Dart, Ruby and
CocoaPods versions are in the job observation and the receipt's `observation.flutter`. Xcode 27.1 rejects the
Flutter pod's default deployment target 13.0: the repository's `ios/Podfile` must raise every pod's
`IPHONEOS_DEPLOYMENT_TARGET` to at least 15.0 in `post_install`.

An `ios_archive` template (native, or Flutter with a `flutter` pin) builds an unsigned App Store release archive of
the repository's scheme. It pins no simulator; its timeout defaults to 3600 seconds (maximum 5400) and its
preparation has a 30-minute budget. The request needs both `jobs:submit` and `release:archive` and a `release`:

```json
{"kind": "ios_archive", "release": {"build_name": "1.4.0", "build_number": "42",
 "dart_defines": {"REVENUECAT_PUBLIC_KEY": "appl_xxx"}}}
```

`build_name` is one to three dot-separated numbers of one to four digits; `build_number` is one to nine digits
without a leading zero. `dart_defines` is for Flutter templates only (other archive templates refuse it): at most 32
entries, keys matching `^[A-Z][A-Z0-9_]{0,63}$`, values of at most 1024 printable ASCII characters without `$`, at
most 4096 bytes in all, counting keys plus values as JSON encodes them (`<`, `>` and `&` count six bytes, `"` and `\`
two). Dart defines are non-secret app configuration: they are stored in the job
record and the signed receipt. Only `ios_archive` and `mac_app` accept `release`, and configured profiles can be
neither.

Admission binds the archive to the repository's default branch: the controller's GitHub App reads the numeric
repository ID, the default branch and that branch's head commit (`GET /repos/<repo>` and
`GET /repos/<repo>/git/ref/heads/<branch>`, which must name exactly `refs/heads/<branch>` and a commit), and the
request `sha` must equal that head. A token without `release:archive` gets `403` (also on idempotent replay), a
controller without a GitHub App `422`, a commit other than the head `409` naming both SHAs and the branch, and a
failed lookup `503`. The resolved facts are stored with the job and signed in the receipt's `release_provenance`;
a later push does not affect a job already admitted, except that its receipt is refused once the commit has not been
the head for more than 24 hours or was removed from the branch ([receipts-and-github.md](receipts-and-github.md)),
and an idempotent replay returns the admitted job without a
new lookup. Pull-mode GitHub policies cannot select `ios_archive` templates, `macserve build` never chooses one
and `macserve wait` refuses the kind.

The native run is `xcrun xcodebuild (-project P | -workspace W) -scheme S -configuration Release -sdk iphoneos
-destination generic/platform=iOS -archivePath ${WORKSPACE}/App.xcarchive -derivedDataPath ${DERIVED_DATA}
CODE_SIGNING_ALLOWED=NO MARKETING_VERSION=<build_name> CURRENT_PROJECT_VERSION=<build_number> archive` (with the
worker's `-jobs 4 CODE_SIGNING_ALLOWED=NO`), after the optional XcodeGen and package steps. A Flutter archive
writes the iOS configuration with `flutter build ios --config-only --release --no-codesign --build-name <build_name>
--build-number <build_number> [--dart-define KEY=VALUE ...]` (one `--dart-define` per key, sorted) instead of the
simulator debug configuration, then runs the same archive on `ios/Runner.xcworkspace`. `--no-codesign` keeps Flutter
from looking for a signing identity: nothing in this kind signs.

After the run, once every job process has stopped, the worker (as root, never as the job user) reads the archive
descriptor-relative and refuses symlinks, hard links, special files and mount crossings. It builds the signing
manifest: exactly one `Products/Applications/*.app`, and below each listed bundle every `PlugIns`/`Extensions`
`.appex`, `Frameworks` `.framework` and `Watch` `.app`, each with its `Info.plist` bundle identifier, executable,
package type and version (decoded with `/usr/bin/plutil`), and the entitlements the build requested with where they
came from (`entitlements_source`): the bundle's `.xcent` in derived data (`xcent`, used only when no other bundle
of the archive has the same name), or else the `CODE_SIGN_ENTITLEMENTS` file of the target producing it
(`build_settings`; `none_declared`, `{}`, when the target sets none). The worker queries
`xcodebuild -showBuildSettings` for the archive's scheme and for every target of its projects; a target produces a
bundle when its `FULL_PRODUCT_NAME` is the bundle's name and its `PRODUCT_BUNDLE_IDENTIFIER` is the bundle's
identifier (or, when none has it, a target of that name without one whose `INFOPLIST_FILE`, checked in or generated
into the job's derived data, has a `CFBundleIdentifier` that, expanded against its settings, is the bundle's), the
scheme's targets first. A bundle no
target produces, whose producing targets disagree, whose entitlements file is missing from the checkout, or whose
entitlements file holds a reference the worker cannot expand exactly (an operator such as
`:rfc1034identifier`, an undefined or nested setting) is recorded `unresolved` with an `unresolved_reason` and no
entitlements; the archive still succeeds. The signer refuses an unresolved app or app extension; an unresolved
framework is signed without entitlements. A settings query that exits non-zero cleanly lists nothing (the bundles
only it would have listed are unresolved, the reason naming the failed query); a cancelled, timed-out, contaminated
or oversized query, an entitlements or `INFOPLIST_FILE` file in the checkout reached through a symlink or mount point
or that is a hard link, a plist decoder that fails or times out, or an expansion over 64 KiB fails the job. An
entitlements file outside the checkout or an `INFOPLIST_FILE` file outside the checkout and the job's derived data
(never read), an `INFOPLIST_FILE` file in derived data that cannot be opened or is linked, and either file when it is
unreadable, not a regular file, over 1 MiB or malformed prove nothing: such a file identifies no target, and a bundle
whose entitlements file it is stays `unresolved`. Apps and app extensions must carry `build_name` and
`build_number` (frameworks are exempt); a duplicate bundle identifier, a Mach-O file under `Products` that is not
a listed executable or a `Frameworks` `.dylib`, or a missing executable fails the job. It then seals the archive as
a deterministic tar (sorted entries, owner 0, mtime 0, directories 0755, files 0755 if executable else 0644, every
0755 path listed in the manifest). The two required artifacts, `App.xcarchive.tar` and `signing-manifest.json`, are
written to the protected evidence directory and exported from there, never from the job-writable workspace.
Sealing and export have their own 15-minute bound, and the controller's finalizing window grows by it for this
kind; the request's `timeout_seconds` must still leave room for them. Signing and upload are not part of this kind.

A `mac_app` template builds an unsigned macOS app with one script of the repository. It pins no simulator and no
Flutter; its timeout defaults to 3600 seconds (maximum 5400). The request names a `shard` and a `release` without
`dart_defines` (`build_number` must not be 0), needs the same two scopes and is bound to the default branch in the
same way as an `ios_archive` job:

```json
{"kind": "mac_app", "shard": "mac-build", "release": {"build_name": "0.4.0", "build_number": "7"}}
```

The shard must set `"prebuild": false`: nothing is built before the script. The script gets `MACSERVE_OUTPUT` and
`MACSERVE_JOB_ID` as above plus `MACSERVE_BUILD_NAME` and `MACSERVE_BUILD_NUMBER`, the version the app must carry. It
leaves exactly one non-empty `.zip` anywhere below `MACSERVE_OUTPUT`. Once every job process has stopped, the worker
(as root) copies that file as the job's only build artifact `App.zip`; no ZIP or a second one, a symlink or a hard
link fails the job. The output directory may hold at
most 999 other files and directories, and no two names that differ only in case.

The worker does not open the ZIP, so the job's receipt records the requested version, not the app's. Nothing in this
kind signs. The code signer signs a succeeded job on request (`POST /v1/jobs/{id}/sign`) and refuses an app whose
version is not the requested one.

The signer also refuses an app that does not have this form, although the build itself succeeds:

- One `.app` in the ZIP, everything in it below `Contents`, no links.
- Every program holds exactly arm64 and x86_64. Dynamic libraries are refused.
- No nested bundles: a directory with an extension is refused, except `.lproj`, `.nib` and `.storyboardc`.
- `Info.plist` is XML.

**Build-for-testing producers.** A `build` request of a build template without a Flutter pin may set `"build_for_testing": true` (any other recipe,
an explicit profile or a Flutter template refuses it; the field is omitted when false, so other requests keep
their digest). The job keeps its profile, so a GitHub check named after it keeps its name; its run is
`xcrun xcodebuild (-project P | -workspace W) -scheme S -configuration Debug -sdk iphonesimulator -destination
'generic/platform=iOS Simulator' -derivedDataPath ${DERIVED_DATA} CODE_SIGNING_ALLOWED=NO ARCHS=arm64
build-for-testing` (no `-only-testing`), after the optional XcodeGen and package steps. After the run, once every
job process has stopped, the worker (as root) opens `derived-data/Build/Products` descriptor-relative and scans
`Debug-iphonesimulator/**` and the top-level `*.xctestrun` (nothing else there is exported). It refuses symlinks,
hard links, special files, mount crossings, unsafe names, more than 100 000 entries and more than 4 GiB, and
requires the platform directory and exactly one regular `.xctestrun`. It writes the deterministic tar (sorted
entries, owner 0, mtime 0, directories 0755, files 0755 if executable else 0644; paths relative to
`Build/Products`, the `.xctestrun`'s `__TESTROOT__`) as the one required artifact `test-products.tar`, into the
protected evidence directory, never from the workspace. A failure fails the job with a reason starting `test
products: `. Sealing and export share the 15-minute archive evidence bound, and the finalizing window grows by
it. The worker's build seal names the tar's SHA-256 (`products_sha256`) and the `.xctestrun`'s name
(`xctestrun`, also in the result observation); the keyholder refuses a producer's success receipt whose seal
lacks them or differs from the result's artifact, and any other job's seal that names products. The receipt's
request carries `build_for_testing`, and validation requires the expected flag. GitHub pull mode admits a
build profile as a producer when a policy matrix entry names it as its `build`, and admits that entry's shards
from its products ([Build once](receipts-and-github.md#build-once-shards-run-from-their-builds-test-products)).

**Check at submission.** With a GitHub App configured, submitting an org template job reads the `.macserve.json` of
its commit and refuses a job it cannot serve with `422 repo_config_mismatch`: the file is missing or invalid, or has
no such shard (the message names the shards it has). When GitHub does not answer within 10 seconds, or the controller
has no GitHub App, the job is admitted and the worker makes the same check before the first command.

<a id="test-lists"></a>
**Test lists.** A `unit_test` or `simulator_ui_test` template request may carry `"only": ["HerdrUITests/ChatTests",
"HerdrUITests/PairingLinkTests/testX"]`, run in place of its shard's selectors (any other recipe refuses it; without
it the request, its digest and its idempotency are as before). `shard` stays required and must exist in
`.macserve.json`. Submission refuses as `400 invalid_request` a list that a shard could not hold: empty, more than 32
selectors, a malformed or repeated selector, or one inside another; also one of more than 8192 bytes in all. A
selector that names a test target no shard of the section uses is refused by the check at submission above, or
fails the job before the build. The listed selectors
are the job's required tests, so a run in which any of them executed no test fails. The list is in the job's
`requested`, and in the signed receipt's `request`;
receipt validation refuses a list's receipt where the shard's is expected, and the reverse. The `profile_digest` is
the template's, so it does **not** tell the two apart. GitHub policy matrix jobs never carry a list. It combines with
`products` below.

**Test-products consumers.** A `unit_test` or `simulator_ui_test` template request without a Flutter pin may
name a producer's sealed products: `"products": {"producer_job_id": J, "sha256": D, "xctestrun": N}` (any other
recipe refuses it, as does `build_for_testing`; it is omitted when absent). Admission requires J to be a succeeded
build-for-testing job of the same repository and commit whose `test-products.tar` is D with `.xctestrun` N, and
the products pool to still hold D; otherwise the request is refused with `409 products_unavailable` (unknown,
unfinished or evicted) or as invalid (another commit, digest or name). The derived recipe has **no prepare** (no
XcodeGen, package resolution or build) except the shard's `warm_up` test, if it names one
([install.md](install.md)); its run is `xcrun xcodebuild test-without-building -xctestrun
${PRODUCTS}/macserve.xctestrun -destination id=${SIMULATOR_ID} -resultBundlePath ${RESULT_BUNDLE}
-only-testing:…` with the shard's selectors as required tests. Before the source is extracted or any job command
runs, the worker (as root) downloads `GET /v1/jobs/{job}/products`, hashes the stream into a root-owned staging
file and refuses the job unless its SHA-256 is D; it then extracts only the platform tree and the one `.xctestrun`
N into `${WORKSPACE}/products` (renamed `macserve.xctestrun`), with the export's entry rules, after checking that
the plist is XML, every bundle path (`TestHostPath`, `TestBundlePath`, `UITargetAppPath`, `DependentProductPaths`,
`ProductPaths`, `XCInjectBundleInto` unless `unused`) is `__TESTROOT__`/`__TESTHOST__`-relative, and every
component of every path list (the path-valued dyld variables `DYLD_INSERT_LIBRARIES`, `DYLD_[FALLBACK_|VERSIONED_]LIBRARY_PATH`,
`DYLD_[FALLBACK_|VERSIONED_]FRAMEWORK_PATH`, `DYLD_ROOT_PATH`, `DYLD_SHARED_CACHE_DIR`, `DYLD_PRINT_TO_FILE`, also
as `__XPC_DYLD_*`, and any other `*_PATH(S)`/`*Path(s)` key, in any dictionary) is
`__TESTROOT__`/`__TESTHOST__`/`__PLATFORMS__`/`__SHAREDFRAMEWORKS__`/`__DEVELOPERUSRLIB__`-relative or a clean path
under the runtime's `/usr/lib/` or `/System/Library/` (Xcode injects `/usr/lib/libRPAC.dylib`); a relative,
escaping, empty or unknown-placeholder component is refused. Any other dyld variable must be a known flag
(`DYLD_PRINT_*`, `DYLD_BIND_AT_LAUNCH`, ...; a short alphanumeric value), `DYLD_SHARED_REGION`
(`avoid`/`use`/`private`) or `DYLD_IMAGE_SUFFIX` (a 1–32 character `[A-Za-z0-9_-]` suffix); an unknown dyld
variable is refused. Other strings (arguments, ordinary environment values) are not paths and are not checked. Missing,
evicted or mismatched products fail the job (`test products: …`, cleanup_ok, no quarantine); a consumer
prepared after its bytes were evicted fails with `test products unavailable` before anything is leased. The
worker seal names the imported digest (`imported_products_sha256`). The keyholder signs a consumer's success
only against its **own** record of the producer's signed success (written when it signs the producer, keyed by
job ID and seal digest): same repository, commit, worker-computed source tree and Xcode, same products and
`.xctestrun`. The receipt then carries `products: {producer_job_id, producer_seal_sha256, producer_recipe_digest,
source_tree, products_sha256, xctestrun, selectors_source: "repo_config"}` (`"request"` with an `only` list), and
validation requires it exactly when the request names products, equal to the request's reference and with
`source_tree` equal to the receipt's `source.tree`.

The controller requires schema-3 root-owned health attestation bound to job UID and qualified profile
digests, not interface inventory or PF policy/rules. VM bridge/address churn does not invalidate health
or cancel work. Health expires within 45 seconds; missing, stale or changed non-network host/tool
qualification stops admission and cancels active work. Schema-1/2 records require fresh qualification,
not migration. Merely creating a profile does not qualify it. Installation and actual non-network
boundary qualification remain separate provisioning work.

A maintenance probe that *failed without evidence* is not a finding
([#53](https://github.com/jerryfane/macserve/issues/53), [#194](https://github.com/jerryfane/macserve/issues/194)):
it blocks admission at once and never cancels active work for up to the **probe outage bound** after the last valid
health was checked: `probe_outage_seconds` in the maintenance config, **600 (10 minutes) by default**, from 40 to
3600. Maintenance counts these probes since the last valid health and, within the bound, publishes for each the last
valid health's facts unchanged (boundary, accounting, memory pressure, persistence, profiles) under its own
`checked_at` and a fresh lifetime (40 s, ending no later than the end of the bound), with `probe_failures` set to the
count and `last_valid_at` the check of those facts; the gate then reports `maintenance_probe_failed`, which blocks
admission only. A probe failing after the bound publishes invalid health (which cancels) with the count. On
2026-11-18 three heavy jobs (load 53 on 36 cores) made five probes in a row time out; v0.1.69 published invalid
health once the last valid health expired 40 s after its check and the controller cancelled all three jobs, whose
cleanup then failed under the same load. Earlier, two lanes booting simulators made three probes in a row time out
([#108](https://github.com/jerryfane/macserve/issues/108)). A valid probe resets the count; a finding resets it too
and forgets the last valid health, so it cancels at once and no later failure can carry that health. Failures
without evidence are a closed list, and anything else is a finding: the probe's deadline or a deadline inside it
(`context deadline exceeded`, including a protected-input ACL inspection killed at its deadline, which reads `cannot
inspect protected input ACL: signal: killed: context deadline exceeded`, and a GUI-baseline check with no
observation completed in time, `GUI baseline: none completed conclusively within 45s`), the accepted CoreDevice
`devicefs` changing during the census, a configured coexisting service between two launchd runs, and an inspection
subprocess that exited but whose output did not close within its wait delay (`exec: WaitDelay expired before I/O
complete`). Findings include a changed GUI baseline or boot, a nested or crossed mount, a special file or permission
error in the census, a protected input that changed or is not root-protected, a persistence attestation that is
invalid, needs review or changed during its read, a coexisting service that is not verifiably running, any
qualification or evidence mismatch, and the daemon's own shutdown. A measured breach in the carried facts (service
disk over budget, a changed profile) still cancels while they are carried. The count never refreshes facts: an
active job never runs more than the bound past the check of the last valid health while probes fail without
evidence, and never more than 40 s past the last publication if the daemon stops publishing (plus the controller's
1 s readiness check; 45 s acceptance window). The controller refuses a record whose `last_valid_at` is set without
failed probes, is after its `checked_at` or is more than an hour old. Invalid health carries no measurement
(`accounted_bytes:-1` and `memory_pressure:true` are fail-closed placeholders), so its blockers are
`isolation_unavailable` and, as known, `maintenance_probe_failed`, `persistence_attestation_unavailable` and
`worker_admission_inconclusive`; console, disk, memory and toolchain blockers are named only from a validated record.
`console_not_admissible` (`console_refused:true`) means that an account other than the owner or the login window holds
the screen: no new job is admitted until it is switched back, and running jobs finish.

Every stderr line of the controller, worker and maintenance daemons
(`/Library/macserve/var/controller/log/controller.err.log`, `/Library/macserve/var/broker/log/worker.err.log` and
`maintenance.err.log`) starts with its RFC 3339 UTC time in milliseconds, e.g. `2026-11-07T03:16:26.412Z`, so a
cancellation can be placed against its cause. The controller logs `controller readiness: ready=… cancel_active=…
blockers=… [probe_failures=N] [host_check=…] active_job=<id>[,<id>…]` at its first readiness evaluation and whenever the outcome
changes, and `controller job cancellation requested: job=… source=… blockers=… detail=…` for each cancellation it
requests itself (deadline, readiness, gate error, log limit, shutdown), naming the cause recorded as the job's
`cancel_reason`; a readiness cancellation for failed probes adds `probe_failures=N` to its detail, one with
`isolation_unavailable` adds `host_check=…`: the probe step that failed (`identity`, `gui_baseline`,
`persistence`, `worker_admission`, `memory`, `census`, `coexistence`, `approval`, `configuration`, `other`), `starting` or `stopping` for the
maintenance daemon itself, or `record_expired`, `record_unreadable` or `record_refused` for the health record. The
error itself is only in the maintenance log, because it can name files of another repository's job. For every client
`POST /v1/jobs/{id}/cancel`, recorded or refused, it logs `controller client cancel: job=… principal="…" remote=…
ua="…" xff="…" forwarded="…" keyring="…" reason="…" request_id=… result="state=…"` (or `result="error=…"`): the TCP
peer, the caller's headers sanitized and bounded to 256 bytes each, `keyring` the names (never the values) of any
`X-Keyring-*` headers, and the request ID the response carries in `X-Request-ID`. Agents sharing a token through the
keyring are one principal here: the keyring relay and server forward the caller's own headers (User-Agent included;
newer keyring servers drop `X-Forwarded-For`) but add no role header, and for such calls the controller's peer is the
keyring server, so the line's time, job path and User-Agent are what match it to a role in the keyring's audit log. Maintenance
logs `probe failed: <error>` for every failed probe, then `published invalid health checked_at=… last_valid_until=…
probe_failures=… blockers=… cancels_active_job=…: <cause>` for every invalid record it publishes, including at its
own start and stop, or `republished last valid health checked_at=… last_valid_at=… expires_at=… probe_failures=…
blockers=… cancels_active_job=…: <cause>` when a probe failed without evidence within the outage bound;
`last_valid_until` is the end of the probe outage bound of the last valid health, and `none` means no valid health
was held. A valid record is logged as `published health … blockers=…` when its blockers (for example
`host_memory_pressure`, `service_disk_budget_exceeded`) differ from the previous record's. Toolchain
qualification is the controller's own comparison and appears only in its lines.

Disk admission preserves 120 GiB free (below 100 GiB free active work is cancelled). For the first lane, the
readiness gate reserves a flat 30 GiB (requiring at least 150 GiB free and at most budget − 30 GiB accounted). For
each lane beyond the first, the controller checks per-kind disk reserves against the active jobs and the next job:
`build` (including `build_for_testing` producers), `ios_archive` and `mac_app` reserve 30 GiB, `simulator_script` 20 GiB,
`unit_test` and `simulator_ui_test` 15 GiB, and test-kind consumers (`products` set) 10 GiB. A job is claimed
beside running ones only with at least `120 + sum(reserve(running)) + reserve(next)` GiB free and at most
`budget − (sum(reserve(running)) + reserve(next))` GiB accounted. The total accounted mutable-data budget remains
50 + 30·`max_concurrent_jobs` GiB; maintenance, `doctor` and the controller read `max_concurrent_jobs` from
`controller.json` (lowered by `lanes.json`). The products pool (below) is
not part of that accounted figure: it is bounded by its own 16 GiB cap, eviction and pinning, so a full pool never
takes a lane's reservation (#204). Its bytes still count against free space, for admission and for the 100 GiB
cancel. Maintenance's census reports them apart in health (`products_bytes`, the part of `accounted_bytes` under
`var/controller/products`); the gate, `doctor` and the budget blockers judge `accounted_bytes` − `products_bytes`,
the gate's `used_bytes`, and `doctor` names the pool's bytes beside it. That subtraction fails closed: without a
`products_bytes` the census measured (absent, negative, or more than `accounted_bytes`) every accounted byte
counts, and pool bytes beyond 16 GiB count too. Worst-case (all `build`, 30 GiB each), claiming the last lane
beside `max_concurrent_jobs` − 1 running jobs needs:

| lanes | accounted budget | free disk to claim the last lane (all 30 GiB builds) | accounted (without the products pool) to claim the last lane (all 30 GiB builds) |
| ----- | ---------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------- |
| 1     | 80 GiB           | 150 GiB                                              | at most 50 GiB                                                                   |
| 2     | 110 GiB          | 180 GiB                                              | at most 50 GiB                                                                   |
| 3     | 140 GiB          | 210 GiB                                              | at most 50 GiB                                                                   |
| 4     | 170 GiB          | 240 GiB                                              | at most 50 GiB                                                                   |
| 5     | 200 GiB          | 270 GiB                                              | at most 50 GiB                                                                   |
| 6     | 230 GiB          | 300 GiB                                              | at most 50 GiB                                                                   |

With lighter kinds (for example a 10 GiB consumer beside a 30 GiB build), both the free-space floor and the
accounted-budget headroom scale down by the smaller reserve sum (160 GiB free and up to 70 GiB accounted on 2 lanes).
With a full 16 GiB pool, the worst-case last lane is claimable with up to 66 GiB of `accounted_bytes`.

The retained evidence pool reserves 1 GiB for store log
rows and 14 GiB for artifacts, with seven-day expiry/oldest-terminal eviction. Producers' `test-products.tar`
files live in a separate 16 GiB products pool (`var/controller/products/<sha256>.tar`, content-addressed, so a
rebuild of identical bytes is stored once), never in the evidence pool: bytes unused for seven days are evicted,
then the least recently used until the pool fits, never pinned ones: those of a producer still running, those an
unfinished (queued or active) consumer job names, and those of each succeeded producer that is the current attempt
of a current eligible GitHub run, whose shards wait for, run from or may later rerun from them (a draft head's
shards included). A superseded or closed head's products are unpinned once its consumers end. Each eviction
rechecks the digest's pins in the store transaction that records it, before the bytes are removed, so a consumer
admitted meanwhile either keeps them or is refused. When pinned products leave no room for a producer's
`test-products.tar`, the upload is still answered (the worker stays up) but nothing is stored, and the producer
fails with reason `test products: the products pool has no room …`; its shards are blocked until a rerun of the
build fits. The store's
`products` table (schema version 9) records each retained digest and, for each eviction, its proof (digest,
bytes, evicted_at), kept as long as job metadata. Metadata persists for 90 days;
expired downloads, log pages and newly opened log streams return `410`.
These are monitored application budgets, not filesystem quotas. Controller test parsing uses sealed JSON
exported by the pinned worker tool; it does not execute repository-provided parsers.
The census accounts `/Library/macserve/var`, the job account's home directory, and the job account's
`DARWIN_USER_TEMP_DIR` (resolved once via `/usr/bin/getconf DARWIN_USER_TEMP_DIR` as the job UID, cached per
process, and re-verified on each probe as a real job-owned directory under `/private/var/folders` with no
symlinks, re-resolving only if validation fails; failing closed if unresolved), and what the job account owns
directly in `/private/var/tmp`, each entry with all it holds (other accounts' entries there are neither opened
nor counted), with hardlinks counted once across all roots. It refuses nested mounts except the job user's own CoreDevice `devicefs` (Xcode) and Xcode's read-only
Metal toolchain image in a job workspace (unmounted by workspace cleanup), and on SIP hosts
needs Full Disk Access for `/Library/macserve/bin/macserve`; see the installation guide.
The maintenance daemon runs the census in the background with its own 120 s budget instead of inside each 8 s
probe: under heavy builds a full census outlasted the probe for minutes, health expired, and the controller
cancelled the running job (`isolation_unavailable`) although nothing was wrong. The GUI-baseline process check
runs the same way with a 30 s budget ([#108](https://github.com/jerryfane/macserve/issues/108)): it verifies the
launchd records of the job GUI session's processes with some 250-280 `launchctl` runs, which took 2-3 s on the
Studio, but 6.5 s to more than 7.5 s of the 8 s probe in every probe for over 40 s while simulators booted. A
probe waits for each running observation until 4 s before its own deadline (keeping time for its remaining
checks); if it is still running, the probe uses the last completed clean one if it finished at most 150 s
(census) or 45 s (GUI baseline) ago, otherwise it is inconclusive as before and its error names the observation
(`mutable census: …`, `GUI baseline: …`). So the accounted bytes and the census's mount and special-file checks
in published health can be up to 150 s old, and the boot identity, audited-process and launchd-environment
checks and the exited audited processes up to 45 s (from a process table read at most 75 s earlier). An
observation that finds something is reported by every probe until a newer one completes, an observation of
other baseline or persistence records is never reused, and every other health fact is still observed by each
probe. The free-disk floors above are checked by the controller itself every second and do not depend on it.

Job commands run clamped to the utility class (`taskpolicy -c utility`, scheduling priority 20), below
default-priority work (31) such as the simulators they boot (one iOS simulator boot sampled on the Studio used about
13 cores at once). Until #317 they ran in the background band (`taskpolicy -b`, priority 4), where three builds at
once took 5.7 times as long on an otherwise idle Studio. An administrator can still push one running job down to
that band with the per-job QoS call.

The maintenance daemon runs at launchd `ProcessType=Standard` (with `Nice=10`), not `Background`. At
`ProcessType=Background` the observer shared the band the jobs then ran in and ran only when the scheduler kept that band from starving: with four to six
jobs, several of them simulator jobs, a probe's persistence-status read (about 29 `ls -lde` forks) ran past its
5 s bound, `launchctl print` of a coexisting service past its 2 s bound and the GUI-baseline check past its 30 s
budget; every probe for over 40 s failed without evidence, health expired and the controller cancelled every
running job (Studio, 2026-11-13). A probe forks some 60 short inspection commands and a GUI-baseline check some
500 (`launchctl print` and `plutil` for each launchd-started job agent), so their time is that of their forks.
At `Standard` the observer's CPU stays bounded by `GOMAXPROCS=2` plus those short-lived children.

The controller, worker and keyholder run at `ProcessType=Standard` with `Nice=10` too, for the same reason. At
`Background` they shared the jobs' band, and at five or six jobs the controller answered worker requests slowly:
on 2026-11-16 heartbeats timed out at 10:30Z (#167), and at 19:50Z worker `/logs` POSTs took 7.8–10.9 s and two
hit the worker's 10 s request bound (#174). Each time the worker cancelled the jobs, could not prove their cleanup
and quarantined itself until an owner restart; source exports took up to 1m22s the same day. The keyholder seals
every completion receipt inside the worker's bounded completion request and mints the tokens source exports use,
so it moves with them. `Nice=10` keeps each daemon below default-priority work such as the simulators. Since #317 job
commands run at the same scheduling priority as these daemons (20), no longer below them. The signer stays at
`Background`: it runs only on an owner's signing request, outside any job's completion. launchd applies a new
`ProcessType` only when it bootstraps the label, so an installed host takes it through the release-install that
publishes the new plists.

Offered/running workers retain the ordinary 30-second heartbeat-loss fence. Cancellation, deadline or finalizing
starts a fixed cleanup/delivery grace (the worker's finalization bound of 210 seconds, two minutes of delivery,
plus heartbeat tolerance: 360 seconds); repeated heartbeats cannot
extend it. Source streaming instead receives the ten-minute preparation budget plus heartbeat tolerance.
The worker ends a job only once no heartbeat has succeeded for that 30-second window, and the controller answers heartbeats even while slow
store work holds its single database connection (#167): a heartbeat waits at most 500 ms for the job's record,
then answers from the lease's in-memory claim (its token, epoch and deadline) and the cancellation the store
published when it committed it (a client's cancel, an administrator's `cancel_active` pause, a GitHub run
blocked or superseded, a log limit or the controller's own), so a cancel committed before the store went slow is
still delivered. A worker request slower
than 5 s is logged with its route. A log-limit rejection requests the job's cancellation in the same transaction,
so a concurrent completion cannot record success over truncated logs.
The worker retries a heartbeat, `/logs` or `/stage` request that timed out, lost its connection or got a 5xx or
429 answer, with a backoff from 250 ms up to 2 s, each request still bounded by its 10 s timeout (#174). It ends the
job only when a request still fails once the controller would expire the lease (30 s after the send time of the
last heartbeat it answered, never later than the controller's own fence), or at once on a refusal (410 lease gone,
409, 413 log limit). Job output waits in memory meanwhile, in order, up to 4 MiB; a job that outruns that ends as
if its output could not be delivered. The `running` stage is sent behind the output. The job's cleanup never waits on the
controller: the `running` stage, which gates the job's recipe, is waited for only until the job is cancelled, and
the `finalizing` stage is queued without waiting, even once the job has been cancelled (by the controller, a lost
heartbeat or its own output backlog), ahead of the queued output: the controller learns at once that the worker owns
the job's cleanup and gives it the finalizing window, instead of expiring the lease once the heartbeat, which ends
with the job, stops. The completion is delivered only after the queued output, waiting
at most 30 s for it after the job ended (undelivered output then cancels the job). Each `/logs` chunk carries `seq`,
numbered from 1 per lease: the store records the last seq accepted per
job and lease (`jobs.worker_log_seq`, store schema version 8), answers a resent seq it already recorded as accepted
without appending it again, and refuses a gap with 409, so a request whose answer was lost is never recorded twice.
A chunk without `seq` (a worker from before it) is appended unconditionally. The worker and controller of this
change ship together in a full release.
Controller source-cleanup debt is durable and independent of worker cleanup: registration cannot erase it,
and only successful protected source removal clears it. Retention may relieve disk-only pressure, but never
runs through manual/owner pause or unqualified security readiness.

Existing idempotent submissions replay read-only even when admission is unavailable. Once pruned, the key is
a new submission and must pass current readiness and profiles. JSON field names are case-exact.
Private API callers must independently approve repository-history membership of a SHA: exact-object fetch
proves identity, not reachability from the allowlisted repository's own heads or tags.

## Keyholder

The keyholder (`macserve keyholder --config /Library/macserve/config/keyholder.json`, account `_macserve_key`) holds
the receipt and GitHub App keys; see [install.md](install.md#keyholder). `deploy-install` (or the `macserve upgrade`
migration) writes `keyholder.json`, root:wheel `0644`, unknown fields rejected:

| Key | Value |
| --- | --- |
| `keyholder_uid`, `keyholder_gid` | the `_macserve_key` UID (`KEYHOLDER_UID`) and its dedicated primary GID (`KEYHOLDER_GID`) |
| `rpc_gid` | the `_macserve_keyrpc` GID (`KEYRPC_GID`; members: controller and keyholder only) |
| `controller_uid` | the only peer UID the keyholder socket serves |
| `job_uid`, `job_gid` | the job account, which must never share a keyholder group |
| `state_dir` | `/Library/macserve/var/keyholder`: `secrets/` (`receipt-key.pem`, `github-app.pem`), `receipts/` (full receipt manifests), `release/` (verified release provenance) |
| `socket` | `/Library/macserve/var/keyholder-run/keyholder.sock` |
| `controller_config` | `/Library/macserve/config/controller.json`: the receipt and github sections, service identity and repository policy (including each owner-form pull policy's pinned `owner_id`, which owner listings and token mints require) |
| `release_scope_file` | `/Library/macserve/config/release-scope.json` |
| `seal_keys` | `{"macserve-worker-<host_id>": "<base64 Ed25519 public key>"}`: the root worker's build seal keys |

Controller `keyholder` section: `{"keyholder":{"socket":"/Library/macserve/var/keyholder-run/keyholder.sock","uid":<KEYHOLDER_UID>}}`.
The controller checks the socket peer is `uid` on every connection.

`worker.json` names, for the lease path, `profiles_file` (`/Library/macserve/config/profiles.json`),
`qualification_file` (`/Library/macserve/config/qualification.json`), `seal_key_file`
(`/Library/macserve/var/broker/seal-key.pem`, root:wheel `0600` Ed25519 PKCS#8 PEM) and `seal_key_id`
(`macserve-worker-<host_id>`, the `seal_keys` entry). The broker refuses to run without them; older files still
load for the root tools that do not lease.

### Release scope

`/Library/macserve/config/release-scope.json` is written by the owner, root:wheel `0644`, unknown fields rejected,
and is anchored configuration (changing it needs a new approval, except for one added release app; see
[architecture](architecture.md#two-binaries-and-class-k)). Absent, the keyholder refuses every release receipt.
It lists, per repository, every input that changes an Apple-signed build's output except its version labels:

```json
{
  "schema": "macserve-release-scope/1",
  "repositories": {
    "example-org/example-app": {
      "repository_id": 12345,
      "profile_id": "example-app-archive-v1",
      "profile_version": 1,
      "profile_digest": "<64 lowercase hex: the profile's digest in profiles.json>",
      "xcode": {"version": "16.2", "build": "16C5032a"},
      "flutter": {"version": "3.27.1", "sdk_sha256": "<64 hex>", "ruby_sha256": "<64 hex>", "cocoapods_version": "1.16.2", "gems_sha256": "<64 hex>"},
      "dart_defines": {"FLAVOR": "prod"}
    }
  }
}
```

| Key | Value |
| --- | --- |
| `schema` | exactly `macserve-release-scope/1` |
| `repositories` | keyed by the lowercase `owner/name` a release job requests |
| `repository_id` | the numeric GitHub repository ID (also pinned in `receipt.repositories`) |
| `profile_id`, `profile_version`, `profile_digest` | the exact profile or template identity the release must run |
| `xcode` | `{"version","build"}` the release must use |
| `flutter` | the Flutter pin of a Flutter release, in the profile's pin format; omitted for a non-Flutter release |
| `dart_defines` | the exact map of Dart defines; omitted or empty for none |

A release job's only free inputs are its version labels: build name `^[0-9]+(\.[0-9]+){0,2}$` and build
number `^[0-9]{1,9}$`.

## Code signer

The optional code signer (`macserve signer --config /Library/macserve/config/signer.json`, account `_macserve_sign`)
signs `ios_archive` results; see [install.md](install.md#code-signer-optional-signed-testflight). Its configuration,
the admin policy and the controller section are root-owned `0644` files with unknown fields rejected.

`signer.json` (written by `deploy-install` when `deploy.env` sets `SIGNER_UID`, `SIGNER_GID` and `SIGNRPC_GID`):

| Key | Value |
| --- | --- |
| `signer_uid`, `signer_gid` | the `_macserve_sign` UID and its dedicated primary GID |
| `rpc_gid` | the `_macserve_signrpc` GID (members: controller and signer only) |
| `controller_uid` | the only peer UID the signer socket serves |
| `job_uid`, `job_gid` | the job account, which must never share a signer group |
| `state_dir` | `/Library/macserve/var/signer` |
| `socket` | `/Library/macserve/var/signer-run/signer.sock` |
| `inbox` | `/Library/macserve/var/signer-inbox` |
| `keychain` | `/Library/macserve/var/signer/keychain/signing.keychain-db` |
| `keychain_secret_file` | `/Library/macserve/var/signer/keychain/keychain.secret` |
| `key_file` | `/Library/macserve/var/signer/key/signer-receipt.key` (Ed25519 seed PEM, created by `signer-init`) |
| `key_id` | signer receipt key ID, `macserve-signer-<host_id>` |
| `receipt_keys` | `{"<controller receipt key_id>": "<base64 Ed25519 public key>"}`: the controller job receipt keys whose receipts the signer accepts |
| `policy_file` | `/Library/macserve/config/signer-policy.json` |

`signer-policy.json` (written by the owner):

| Key | Value |
| --- | --- |
| `identities` | object mapping each Apple team ID (10 characters) to the SHA-1 of that team's Apple Distribution identity in the signer keychain (40 hex digits, either case; no two teams share one). The signer starts only if every listed identity is in its keychain. `signer-import-cert` prints the `{"team_id","identity_sha1"}` pair to add (see [install](install.md#adding-an-apple-distribution-identity-per-team)) |
| `apps` | object keyed by the bundle ID of the app and of each app extension it embeds |
| `apps.<bundle_id>.profile_path` | absolute path of the App Store provisioning profile, kept in `/Library/macserve/signer-profiles/` |
| `apps.<bundle_id>.team_id` | the 10-character Apple team ID the profile must match; it must be a key of `identities`, whose identity signs the archive, and every bundle of one archive must name the same team |
| `apps.<bundle_id>.required_entitlements` | entitlement keys the profile must grant, for example `aps-environment` |
| `developer_id_identities` | optional; object mapping an Apple team ID to the SHA-1 of that team's Developer ID Application identity, used only for `mac_apps`. An identity may not also be listed in `identities`, and the signer starts only if it is in its keychain |
| `mac_apps` | optional; object keyed by the bundle ID of a macOS app distributed outside the App Store. A bundle ID may not also be in `apps` |
| `mac_apps.<bundle_id>.repository` | the only repository, as lowercase `owner/name`, whose builds may carry this bundle ID |
| `mac_apps.<bundle_id>.team_id` | the 10-character Apple team ID; it must be a key of `developer_id_identities` and `notary_keys` |
| `notary_keys` | optional; object keyed by team ID: `key_path` (absolute path of an App Store Connect API private key only the signer account can read), `key_id` and `issuer_id`, used only by `notarytool` |

Controller `signer` section (printed by `deploy-install` from `signer-init`'s `{"key_id","public_key"}` line):
`{"signer":{"socket":"/Library/macserve/var/signer-run/signer.sock","uid":<signer UID>,"rpc_gid":<_macserve_signrpc GID>,"inbox":"/Library/macserve/var/signer-inbox","key_id":"<signer key_id>","public_key":"<base64>"}}`.
The controller checks the socket peer is `uid` on every connection and pins the signer receipt key. Without the
section, `POST /v1/jobs/{id}/sign` reports signing unavailable.

## Concurrent jobs (`max_concurrent_jobs`)

`controller.json` and `worker.json` each take `max_concurrent_jobs` (1–6; omitted means 1). The controller leases at
most the smaller of its own value and the `lanes` the worker registers; with 1 the service runs one job at a time
exactly as before. Each claimed job gets a `lane` (1-based, shown in the job view; a unique index forbids two active
jobs in one lane, store schema version 7). The fair per-repository order still chooses the next job. `simulator_script`,
`ios_archive` and `mac_app` run alone: such a job at the head of the queue waits for every running job to finish, and nothing
starts beside it. A `simulator_script` job of a template with `"concurrent": true` (see the script contract above) is
the exception: it is claimed like a test job, beside other jobs and they beside it, up to two such jobs at once; while
two run, the next waits without holding up the jobs behind it, which are claimed in the fair order. A lane beyond the
first is claimed only when the summed per-kind disk reserves of the active jobs and the next one fit the free-space
floor and accounted budget above, and
only while the summed `memory_limit_mib` of the active jobs and the next one stays within 192 GiB (a job alone is never
refused by this cap; six default 32 GiB budgets fit, and the `host_memory_pressure` blocker remains the runtime guard).
`GET /v1/capabilities` reports `max_concurrent_jobs` and the service-wide `lanes_busy` and `queued` counts; `GET
/v1/admin/state` reports `active_jobs`; a queued job's `waiting` names the condition above that holds it (see the
job API at the top of this page).

Simulator jobs (`unit_test`, `simulator_ui_test`, `simulator_script`) start one at a time. A simulator job is starting
from its claim until it reports `running` (after its source extraction, toolchain observation, simulator boot and
prepare commands, such as a template's build-for-testing) or until one minute after its lease was delivered, whichever
comes first; one whose source is still being prepared, or that waits for the worker to ask for it, is starting
however long that takes. While one is starting, a simulator job at the head of the queue waits; a `build` at the head
is claimed beside it as usual. The first `build` behind a waiting head passes it when the head would still fit beside
that build (a free lane, the memory cap and the disk reserves), no job that runs alone is ahead of it, and no build
has passed that head before. Nothing else behind the head is claimed, and a passed head stays the head until it is
claimed, also ahead of other repositories' jobs. Six queued simulator jobs fill six lanes over
about five minutes instead of in one burst: on the Studio
four simulator jobs claimed within 8 s (2026-11-13) slowed every maintenance probe past its deadline for about 50 s,
until the last valid health expired and readiness cancelled them, while jobs started one at a time did not; booting
simulators kept the GUI-baseline check near the probe deadline for over 40 s (see above). The waiting head is claimed
at most one minute after the starting job's delivery, when a lane is free. The one-minute bound is a controller
constant, not a setting.

Readiness cancellation distinguishes host facts from capacity: a trust blocker (`isolation_unavailable`, which
includes invalid health once probes have failed without evidence past the probe outage bound,
`toolchain_validation_unavailable`, `owner_pause_unavailable`, `disk_accounting_unavailable`) or a gate error cancels
every active job; when only capacity blockers cancel (`disk_emergency`, `service_disk_budget_exceeded`) the controller
cancels the newest active job and re-evaluates after 30 s. A client, deadline or log-limit cancel touches its own job.
A completion with `cleanup_ok=false`, or a lost heartbeat, fences the worker epoch: running siblings finish on their
own leases, a prepared lease not yet delivered is interrupted, and nothing is claimed until the worker registers a new
epoch after its idle check. A worker that registers a new epoch (after a drain or a restart) likewise fences the earlier
one, permanently, before it ends any of its leases: the earlier epoch can no longer register or receive a lease. A lease of the
earlier epoch never delivered is interrupted (`worker epoch fenced before lease delivery`) and its source removed, and
the registration is accepted; one still preparing is cancelled and the registration answers 503 until it has ended. A
lease the earlier epoch received keeps its heartbeat and cleanup windows, and the registration answers 409 until they
end it.
When an unattributed job-account process appears beside running jobs the worker stops starting new lanes until it is
idle, but keeps its epoch (nothing was fenced), and stops asking the controller for work. Its log line (`worker draining
until idle: ...`, once per drain) names each such process by PID, kernel parent, start, executable and arguments, and
each audited GUI-session process that is gone without a verified relaunch by PID, start, launchd label and executable.
An audited agent that exited on its own, with nothing unattributed beside it, does not drain: the idle admission accepts
that state too. Nor does the macOS crash dialog (`Problem Reporter`) or its `SetStoreUpdateService` and
`SpeechSynthesisServerXPC` XPC services while a running job that began before they started has yet to run its lane
cleanup, which terminates them, nor Spotlight's `mdworker`, the Lighthouse SELF ingestor extensions (`GMSSELFIngestor`
and its four siblings) or WebKit's GPU, WebContent and Networking XPC services started while jobs have run without a
break (v0.1.61, #155): they may serve any running job, so they stay until the next idle full quiesce stops them
(docs/architecture.md, Cleanup). When these agents, or other SIP-protected Apple helpers under
`/System/Library/PrivateFrameworks/`, `/Library/Apple/System/Library/PrivateFrameworks/` or
`/System/Library/ExtensionKit/Extensions/` (#340), start while no job runs (and launchd, by kernel lineage, started
them) and the idle admission refuses them as an unverified relaunch, the idle check terminates them alone, never a
tolerated launch, and checks admission again; anything else unattributed in any of its snapshots keeps the refusal and
is never signalled (#227). A lease the controller prepared for the next lane and could not deliver because the worker stopped
asking returns to the queue after one minute without a work request (beside a delivered lease of the same epoch): its
source is removed, its lane, lease and deadline are released, its reason reads `returned to queue: the worker stopped
asking for another lane before delivery`, and it keeps its place in the fair order. It waits as `queued`, at no cost to
its timeout, and is claimed again, with a new deadline, when the worker asks after its idle check. A lease with no
delivered sibling is never returned: it waits for the worker's idle check however long that takes. A registration the
controller refuses with 409 because it still holds a lease of the earlier epoch is retried each poll; the worker does
not exit.

### Lowering concurrency without a sitting: `lanes.json`

`/Library/macserve/config/lanes.json` (root-owned, mode 0644, not group- or other-writable) holds
`{"max_concurrent_jobs": N}` with N in 1..6 and nothing else. The activation anchor does not hash it, so an
administrator can lower concurrency, for example to 1 as a rollback, without requalification. The controller, the worker
and maintenance read it at start; restart the controller and worker services after changing it. The effective value is
the minimum of `controller.json`, `worker.json` and `lanes.json`: the file only lowers. An absent file is no override; a
value above the configured maximum is ignored and logged; a malformed file, an out-of-range value, or unsafe ownership or
mode fails closed to one lane. `doctor` applies the same rule when it sizes the disk budget.

