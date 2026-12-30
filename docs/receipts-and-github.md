# Signed receipts and GitHub pull mode

This page was split out of the [README](../README.md); text is unchanged unless noted.

The required `receipt` configuration contains `key_id`, `private_key_file`, opaque `service_id` and `host_id`,
`repositories` (canonical lowercase `owner/repo` to numeric repository ID), and optional `verification_keys`
(key ID to base64 Ed25519 public key). Every profile repository needs a pinned ID. The running executable's
actual SHA-256 and build identity are recorded. Use a controller-only Ed25519 PKCS#8 PEM key, raw seed/private
key, or base64 seed/private key. Pin public keys out of band; retain old verification keys during rotation and
remove revoked keys deliberately. A key fetched beside an untrusted receipt is not a trust anchor.

Receipts bind the admitted request digest, repository/commit/tree/export, recipe, observed toolchain/runtime,
actual argv/timing/exit, cleanup, test outcomes and artifact hashes. `complete` describes evidence completeness;
it is not a success verdict. Verification must also require successful state and the exact expected policy.
Container failures cannot count as executed tests. Build receipts explicitly say tests were not run.
A `simulator_script` receipt also says tests were not run (`tests_not_run`, no required tests, no xcresult):
it proves the derived script exited 0 on the pinned, observed simulator, and its `output.tar.gz` is a required,
hashed artifact. A script receipt without its simulator pin or with test evidence is refused.
A UI-test job of a template with `retry_failed_tests` records every attempt of each case (`attempt` 1, 2), with
xcodebuild's retry label (`repetition`: `First Run`, `Retry 1`) when the parser found the attempts under one parent
with an unambiguous identity. A labelled group whose last attempt passed (or was an expected failure) after a failed
one passed on retry: that attempt has `retried: true` and `failed_attempts`, the failed attempt keeps its outcome
and messages with `superseded: true`, and `tests` gains `retry_iterations`, `retried`, `superseded` (counted in
`tests` beside passed, failed, skipped and expected failures) and `retried_tests`, the first 8 retried case IDs.
Attempts without labels, or whose ID and suite another attempt group shares (two devices with one display name),
are never a retry, and a suite's own failure stays a failure. A test case's own failure (a teardown outside its
attempts) is recorded as `case_failures` on its last attempt, which stays failed, so the case does not pass on retry,
even when an expected issue (`XCTExpectFailure`) of the attempts has the same text;
validation refuses `case_failures` on a passing, expected-failure or superseded attempt. Validation recomputes those marks from the recorded
attempts and accepts them only when the signed template snapshot sets `retry_failed_tests` and the expected policy
names the same `retry_iterations`: a retry claim without a failing earlier attempt and a passing last one, a forged
label, count or mark, or one on a template without the field is refused. A receipt without retries omits all of them and keeps
its bytes, so the schema is unchanged. A verified success check summary names the retried tests (at most 8, then a
count). A failed job's check summary shows the reason its published receipt states.
An org-template job's admitted snapshot carries no recipe; its success is checked against the recipe derived
from the reported `.macserve.json`, which must equal the reported recipe and whose executable must have exited 0.
A Flutter template job's receipt has `request.flutter.version` equal to the template's pin and
`observation.flutter` with the `framework_version` and `dart_sdk_version` the job's SDK clone reported
(`flutter --version --machine`), the first line of `ruby -v` (`ruby`) and `pod --version` (`cocoapods`). Success
requires `framework_version` and `cocoapods` to equal the pin and the other two to be non-empty. Receipts of other
jobs have no `flutter` key, and a receipt for a non-Flutter recipe with a Flutter request or observation is refused.
An `ios_archive` receipt says tests were not run and carries three fields no other receipt has: `release` (the
admitted `build_name`, `build_number` and `dart_defines`, equal to `request.release`), `release_provenance`
(`repository_id`, `default_branch`, `head_sha`, `resolved_at` and `source`, resolved by the keyholder's own
GitHub App check before it signs; receipts from before the keyholder carry the admission-time resolution) and
`signing_manifest_sha256`, the SHA-256 of the `signing-manifest.json` artifact. Success
requires `source` `github_app`, `repository_id` equal to the receipt's repository, `head_sha` equal to the request
and source commit, a `resolved_at` not after sealing, `superseded_by` and `superseded_at` either both absent (the
commit still was the head) or naming the head that replaced it and when, at most 24 hours before `resolved_at`,
both required artifacts `App.xcarchive.tar` and
`signing-manifest.json`, and the manifest digest equal to that artifact's. A `mac_app` receipt carries `release` and
`release_provenance` under the same rules and, instead of the manifest digest, `app_sha256`, the SHA-256 of its
required `App.zip` artifact. A receipt of any other kind with one of
these fields is refused; their absence keeps other receipts' bytes unchanged. The receipt proves an unsigned
archive of a commit that is the default-branch head or was within the last 24 hours; it does not sign or upload
anything.

Receipts are signed by the keyholder (`org.macserve.keyholder`, account `_macserve_key`), which alone holds the
receipt key; the controller asks for each one and never reads the key. The keyholder first verifies the root
worker's build seal over the job and its result (docs/architecture.md, K threat model). It signs an `ios_archive`
or `mac_app` success receipt only when the seal matches the repository's entry in the root-owned
`/Library/macserve/config/release-scope.json` (profile id, version and digest, Xcode and Flutter pins, the exact
`dart_defines` map; `build_name` `^[0-9]+(\.[0-9]+){0,2}$`, `build_number` `^[0-9]{1,9}$`) and its own GitHub check
finds the scoped repository ID, the commit at the default-branch head and that commit's tree equal to the tree the
worker computed from the bytes it built; the controller's admission-time provenance is ignored. When the branch moved
on while the archive waited or was built, the keyholder reads GitHub's own record of the branch's newest 100 updates
(`GET /repos/<repo>/activity`) and still signs if the commit stopped being the head at most 24 hours ago and the
current head contains it (`GET /repos/<repo>/compare/<sha>...<head>`). A commit that never was the head, one replaced
earlier and one a force push removed are refused. Without a release
scope entry no release receipt is signed. A refusal is definitive: the controller records the job as `failed` with
the refusal as its reason, keeping the worker's cleanup proof, and asks for that failure receipt instead; signed
receipt and manifest bytes cross the keyholder socket as opaque byte strings, never re-encoded. `service.binary_sha256` is the SHA-256 of the root `macserve` binary
that runs the keyholder.
The controller logs a refused or failed worker request with its method, route and job ID; a receipt refusal
returns HTTP 422.
Submodules and Git LFS are unsupported and rejected, not silently omitted.

Every public receipt is a compact signed core, regardless of size, with a full-manifest SHA-256, size and
authenticated URL. Full recipes and command manifests are never included in GitHub check output.
Canonical compact bytes remain unchanged through SQLite, HTTP and GitHub. The manifest route serves only
the digest committed by the terminal receipt, never an uncommitted cancellation-race candidate.
Full manifests remain immutable; cancellation during sealing produces a distinct candidate.
Legacy committed full receipts remain private and require an explicit rerun before public evidence publication.
This cutover does not erase check output already published by an older version.
Normal evidence maintenance removes manifests only after their 90-day job metadata expires. It may relieve
disk-only pressure, but does not run through manual/owner pause or security-readiness uncertainty.
Raw logs/artifacts still have their shorter seven-day retention.

Optional `github` configuration contains `app_id`, `installation_id`, RSA PEM `private_key_file`, `policies`,
and `poll_seconds` (30–60; default 45). Install the App only on approved repositories, with metadata/contents/
pull-request read and checks write permissions. The App must cover configured receipt repositories used
for source fetch; each token is scoped to one numeric repository ID and kept in memory. No App secret or Mac
API token belongs in Actions. Without App configuration, the private API can fetch public Git repositories;
numeric receipt repository identities then come from administrator configuration, not a fresh App lookup.

Each policy names exactly one repository or one owner; a policy that sets both forms (or neither) is refused at
configuration load and controller start. A repository-form policy supplies `repository_id`, `repository`,
`author_ids`, `base_branches`, `profiles`, `policy_revision`, and optional `actions_bot_id`, `actions_app_id`,
`matrix`, `matrix_skip_drafts`, `matrix_skip_paths` and `profile_skip_paths` ([policy matrices](#policy-matrices)).
Numeric author and repository identity, not display names or commit author text, control admission. Repository
writers must all be trusted: allowlisting a PR author does not authenticate everyone who can push to their branch.

Polling automatically enrolls each observed eligible open same-repository head; no comment or Linux workflow
is required. Forks, unlisted authors, disallowed bases and disabled profiles never execute. A current head is
eventually reconciled; transient heads overwritten between polls may not be observed. Immediately before source
preparation, head/policy is rechecked. Permanent rejection cancels without executing; transient transport,
server or rate-limit failures retry within the bounded preparation deadline. Active polling revalidates once
per poll rather than blocking on that retry loop. Removing GitHub configuration does not turn previously
enrolled jobs into private-API work.

Every job a repository's pull mode admits counts against one principal, `github:<repository id>`, so the
controller's limit of 30 unfinished (queued or running) jobs per principal, 100 in total, bounds a repository's
jobs across all of its heads and runs (six heads of a five-run matrix such as herdrup's). A run admitted while the
queue is at a limit is recorded waiting: no job, and a `queued` check titled "Waiting to start", which is not
evidence. Each later poll retries it, open pull requests in least-recently-updated order, so a slot freed by an
ended job goes to the first waiting run in that order, and its check becomes that job's. If the head is superseded, or
its pull request closes or is no longer eligible first, the check is completed as `action_required` (one attempt). A
comment request or rerun
refused for queue space records nothing. The controller logs every failure of a poll cycle, one line each
(`GitHub poll: GitHub repository <owner/name>: pull=<n> head=<sha> check=<name>: queue full` for a waiting run on
each poll); a failure that ends a repository's poll names the head it stopped at.

Require `mac-evidence/<profile>` (and `mac-evidence/<profile>/<shard>` for each [matrix](#policy-matrices) entry,
or each `mac-evidence/full/<shard>` of a [tiered](#fast-and-full-tiers) matrix)
**from the configured App**. Checks target the PR head, never the synthetic
merge commit. Only the current attempt may update the stable check; publication retry/restart reconciles
`external_id=job-id` rather than rerunning work. Failure, timeout, cancellation, missing evidence and policy
rejection cannot publish success; policy rejection uses `action_required`, not passing `neutral`/`skipped`.
This does not implement merge-queue `merge_group` evidence.

Periodic repair considers only current eligible heads, including their terminal results, not historical or
currently ineligible fork heads: every full pull request list (every 15 minutes) makes each current eligible run's
check publication work again. A repaired result without a job (skipped or blocked) keeps the check's
`completed_at`, the time it was first published with that reason. Each publication pass handles at most ten entries under one minute of network
deadline. Fresh work goes first: a new run (including a run waiting for queue space), a new attempt (a poll's
admission, an owner rerun) and a job that changed state since its run's pending work was due. Repairs and
retries follow, oldest first, and among equals a run that never got a check precedes one that has. Jobless
rejection checks go last and are best-effort once; a missing required check remains nonpassing. Earlier controllers
took repairs and fresh work in run-key order alone, so in a repository with more current runs than
passes could publish between full lists the same repairs won every pass, and runs whose keys sorted late never
got a check: not while waiting, not for a later attempt, not when it ended (#159). Obsolete blocked rows retire
when no publisher lease is held. Obsolete terminal publication retries drain for at most 24 hours;
job-linked provenance/correlations remain until jobs are pruned.

Each poll also heals up to ten runs that should have a check but have none and no pending publication: a run of a
pull request, not blocked, with no recorded check, that is current and eligible or has an unfinished job. Its
check is created for its current state, a terminal job's from its stored result and signed receipt, so runs left
without a check by an earlier controller publish after an upgrade without a rerun. Each healed run is logged
(`GitHub publication healed: run=<key> has no check; publishing it`) and costs one check list and one create; a
run with a check, or whose publication is pending or retrying, is never healed, so the pass costs nothing once
every such run has its check. A publication the controller skips without creating or updating a check (no
configured policy for the repository, another policy revision, a repository name the owner listing no longer
has, a profile or shard the policy no longer admits, or a run the policy now admits under another key) logs one
line `GitHub publication skipped: repository=<owner/name> head=<sha> check=<name> run=<key> job=<id>
check_id=<id>: <reason>`.

Machine comments have exactly this grammar:

```text
/mac-evidence sha=<40-lowercase-hex> profile=<approved-id> request=actions:<run-id>:<attempt> mode=ensure
```

Only the configured numeric Actions bot is accepted; when an App identity is present it must match the pinned
Actions App. Edited comments are rejected. `ensure` joins the same logical run, including terminal results.
Explicit `mode=rerun` starts a new attempt only after termination, at most twice per head/profile per hour;
active attempts are joined. Correlations are durable and capped at 128 per attempt.

Pull mode also reruns heads the service ended (#119). When an `ensure` admission (every poll of an eligible
head, owner-form or repository-form, and `mode=ensure` comments) finds the run's latest attempt `cancelled` or
`interrupted` with a recorded cancel reason of `host_readiness`, `gate_error`, `controller_shutdown`,
`admin_pause` (an administrator's `cancel_active` pause), `worker_admission` (the worker refused the job before it
ran for a cause of the service's own, such as an ACL census cut short on a loaded host), `stalled` (the worker ended
the job because its run command's output stopped for the template's stall limit, #201; see `stall_seconds` in
[configuration.md](configuration.md)) or `client`
by a principal other than the job's own
(an operator's `POST /v1/jobs/<id>/cancel`; a GitHub attempt's principal is `github:<repository id>`, so every
API cancel of one is an operator's), it starts one new attempt in the same logical run, published to the same
`mac-evidence/<profile>` check. It also starts one automatic rerun when a `simulator_ui_test` attempt ends `failed`
with confirmed cleanup and `infra_retry: "runner_launch_refused"` (the simulator refused the XCTest runner launch
with a `"prevent launch"` assertion, crashed SpringBoard or started no process, with no other failure, #237), unless that attempt was
itself an automatic rerun: the job's `failed` state, exit code, reason, logs and signed receipt are never rewritten.
The result of any attempt an automatic rerun replaces is not published while that rerun is still due, so its check
goes from `in_progress` to `queued` in place without turning red. The wait is bounded: without a rerun after 10
minutes (for example because the queue stayed full; for an attempt that ended before the controller's first pass over
the repositories was over, 10 minutes after that pass) the plain result is published, and once a replacement is admitted
it updates the check as usual. When no rerun of a hinted failure is possible (automatic
attempt already, hourly bound reached, draft holdback, or run closed/superseded), the retry decision is declined
durably, plain `failure` is published, and no later poll reruns it. It never reruns an attempt cancelled by GitHub
intake (`github`: supersession or
ineligibility), by its deadline or log limit, an attempt interrupted without a cancel request (lost or fenced
worker), a plain failed, timed-out or succeeded attempt (a stalled or hinted attempt whose cleanup was not
confirmed fails without rerun), nor an operator-cancelled, stalled or hinted attempt that was itself an automatic
rerun: a rerun that stalls keeps the head cancelled, and a rerun that fails with `infra_retry` stands as failed. API
jobs are never rerun. Automatic reruns are bounded at two per head/profile per hour, separately from requested
reruns. While the run's publication is in flight, the current attempt stays current and a later poll retries.
Over the hourly bound, the current attempt stays current: for a hinted failure, quota refusal is final and no
later poll reruns it; only legacy service cancellations retry after the one-hour window ages out.

A job a draining worker refused before it started (`admission_refused: worker_draining`, #214) does not end its
attempt: the controller returns it to the queue as the same job, so the same check run goes from `in_progress` back
to `queued` and completes when the job runs; no rerun is recorded and no new check is created.

An owner (scope `service:admin`) can request a rerun without a comment:
`POST /v1/admin/github/rerun {"repository_id": <id>, "repo": "<owner/name>", "sha": "<40 hex>", "profile": "<id>"}`
(either or both of `repository_id` and `repo`; add `"shard": "<name>"` for a matrix entry's run, which the
response then echoes). It follows `mode=rerun`: the head must still be an open, eligible
pull request head whose current admission is that run, the latest attempt must be terminal, and requested
reruns are bounded at two per head/profile per hour. Responses: 202 with the new `job_id`/`attempt_id` and
`check_name`; 200 with `"rerun": false` while the latest attempt is queued or active; 404 for an unknown run;
409 `not_eligible`; 409 `no_test_products` for a shard whose build has no retained test products to run from
(rerun the build instead); 429 `rerun_limit`; 422 without GitHub pull mode.

Initial comment intake starts 24 hours before startup with two minutes of overlap, never at repository creation.
One page of at most 100 comments is processed per poll; page position and scan-start watermark survive restart.
The watermark advances after the complete scan; transactional admission/storage errors retain their page.
An individual comment's PR lookup failure is logged with repository/comment/PR identifiers and skipped,
so later comments and pages still progress. No failed lookup authorizes work. This also applies to transient
lookup failures: overlap may revisit them, but there is no guaranteed retry queue for skipped comments.
Existing cursors are not reset after long downtime. Requests older than the initial window are not enrolled.
GitHub offset pagination is not a snapshot: historical edits/deletions during a prolonged scan can shift offsets;
the overlap mitigates recent churn but does not guarantee replay under adversarial historical mutation.

### Owner policies

An owner-form policy builds pull requests in every repository of one GitHub account with no per-repository setup:

```json
{"owner": "themartianapp", "owner_id": <numeric account ID>, "author_ids": [38183696],
 "default_branch": true, "base_branches": [], "profiles": ["org-ios-sim-build-v1"], "policy_revision": 1}
```

`owner` is the lowercase account login and `owner_id` its numeric ID (`GET /users/<login>` `id`), pinned when the
policy is written. The owner must be in `receipt.owners` and in each named template's `owners`; at most one policy
per owner. `base_branches` lists allowed bases and `default_branch: true` adds each repository's current default
branch; at least one is required. `profiles` name org build templates only (no `ios_archive` or `mac_app`, no simulator test or
script template, no explicit profile); for each eligible head the controller reads its root `.macserve.json` at
the head commit and runs the first listed template that file admits (the same derivation the worker repeats), and
nothing when the file is missing or admits none. The parsed file is cached per repository ID and head commit;
the template is chosen against the policy governing the repository at that moment, so a transfer to an owner
with other templates re-evaluates the head. `actions_bot_id`/`actions_app_id` are refused: owner policies
are pull mode only and read no `/mac-evidence` comments.

Each poll cycle the keyholder lists the App installation's repositories for every owner-form owner (at most 500 per
owner, paginated; a larger installation is refused whole, never truncated) with an installation-wide token that has
only metadata read permission and never leaves the keyholder. The poller keeps a listed repository only when its
owner login is the policy `owner` **and** its owner account ID is `owner_id`; repository reads, pull lists and the
listing itself are conditional (ETag) where GitHub allows, and a rate-limit reply ends the cycle. A listed
repository without an open pull request whose last push is over an hour old is polled once every 10 minutes instead
of every cycle, each at a time of its own, so a pull request opened there from an older branch may wait that long for
its first build. Checks are published about every 30 seconds while the repositories are polled and once at the end of
the cycle. A repository a repository-form policy pins (by ID or name) is governed by that policy alone. The
keyholder mints a token for an owner-form owner's repository only when GitHub reports that owner account ID, and still
refuses every repository outside `receipt.repositories` and `receipt.owners`; release receipts are unchanged and still
need an explicit release scope entry.

Who can trigger a build: only a pull request opened by a listed `author_ids` account from a branch of the same
repository (head repository ID equals base repository ID) into an allowed base. Fork pull requests, other authors
and other bases never execute and, for owner policies, get no run and no check at all (repository-form policies
keep their `action_required` rejection check, except for matrix entries held back from a draft). An eligible head of an owner policy whose `.macserve.json` exists but
is invalid gets no job and one `action_required` check, under the first of the policy's `profiles` the repository may
use, whose summary says what is wrong with the file. Anyone who can push to an allowed author's head branch can change
what runs, so every writer of every repository the installation lists must be trusted; limit the installation to
the repositories that qualify. A login rename or re-registration does not move trust: a repository whose owner
account ID differs from `owner_id` is never listed, minted for or dispatched, and its unfinished jobs are
cancelled.

Runs are keyed by numeric repository ID, the policy revision and, for owner policies, the owner login, owner ID
and current repository name. A repository renamed within, or transferred between, owner-policy owners keeps
building under its new name (its new head runs are new runs; unfinished jobs admitted under the old name are
cancelled and their checks are no longer updated). A repository transferred to an unlisted owner, uninstalled or
deleted leaves the listing: its unfinished jobs are cancelled once a cycle completes every listing. Departures
are reconciled from the stored runs, so a controller restart in between does not forget them. Job principals
remain `github:<repository_id>` and receipt approvals `repository:<id>/policy:<revision>/run:<key>`.

Migration from repository policies: add one owner-form policy per owner (pin `owner_id`, list the author IDs and
templates, set `default_branch` or `base_branches`) and remove the repository-form policies it replaces, together
with their `receipt.repositories` pins if nothing else needs them. A repository-form policy left in place keeps
governing its repository exactly as before. Runs admitted under a removed repository policy are no longer
dispatched or published; the owner policy admits the same heads as new runs (new run keys, new checks).

### Policy matrices

A repository-form policy runs simulator test and script templates (`simulator_ui_test`, `unit_test`,
`simulator_script`) through a `matrix`: one job per entry for every eligible head, each with its own check.

```json
{"repository": "themartianapp/herdrup", "repository_id": 1318951363, "author_ids": [38183696],
 "base_branches": ["main"], "policy_revision": 1, "matrix_skip_drafts": true,
 "profiles": ["org-ios-sim-build-v1", "org-ios-sim-uitest-v1"],
 "matrix": [
  {"profile": "org-ios-sim-uitest-v1", "shard": "chat", "simulator": {
    "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-27-0", "runtime_build": "24A434",
    "device_type": "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"}}]}
```

Each entry names a `profile` of the policy's `profiles`, a `shard` (`^[a-z0-9][a-z0-9-]{0,31}$`) and a
`simulator` (`runtime`, `runtime_build`, `device_type`) that the template pins exactly; a `(profile, shard)` pair
appears once. Every simulator test or script template in `profiles` needs at least one entry and runs only through
its entries; build profiles in `profiles` keep running exactly as before, one job per head. A policy that breaks
these rules is refused at configuration load (shape) or controller start (templates and simulators). Owner-form
policies refuse `matrix`, `matrix_skip_drafts`, `matrix_full_label`, `matrix_skip_paths` and `profile_skip_paths`.

Checks: a matrix entry publishes `mac-evidence/<profile>/<shard>` (for example
`mac-evidence/org-ios-sim-uitest-v1/chat`); other profiles keep `mac-evidence/<profile>`. Require every one of them
in branch protection, from the configured App. Before admitting an entry the controller reads the head's root
`.macserve.json` and requires the entry's shard in the section of the template's kind (`ui_test.shards`,
`unit_test.shards` or `script.shards`) and a recipe the worker can derive from it; a head that lacks it gets an
`action_required` check for that entry and no job, never success. If the file is invalid, too large or not a regular
file, every template check of the head that skip paths do not skip, a build template's included, is `action_required`
without a job, its summary says what is wrong with the file, and the owner rerun API answers 409 `not_eligible`. Fork,
author and base rules, supersession (a new
head cancels every unfinished job of the old head, matrix jobs included), automatic reruns of service-ended
attempts and the owner rerun API apply per entry. `/mac-evidence` comments cannot name a matrix template: their
grammar has no shard.

Timeout: a matrix entry's job gets its template's `max_timeout_seconds`, the owner-approved bound (a UI test
template that omits it: 3600; a script template: the kind cap, 7200), not `default_timeout_seconds`: one shard
of UI tests or a script runs far longer than a build. Build profiles keep their default; private-API jobs keep
the timeout they request. The timeout is part of the entry's run: a matrix job admitted with another timeout
(for example by a controller from before this rule, which used the template default) is superseded like an old
head's: its job is cancelled (`github`, never rerun automatically) and the entry is admitted afresh with a new
job and a new check of the same name. A run that was waiting for queue space is replaced the same way.

An entry may set `timeout_seconds` (a positive integer, at most its template's `max_timeout_seconds`) to give its
job a shorter timeout than the template maximum; a larger value refuses the policy at controller start
(`entry <profile> shard <shard> timeout_seconds <n> exceeds template <profile> max_timeout_seconds <max>`). Like
the template maximum it is part of the entry's run: setting, changing or removing it supersedes that entry's
unfinished job and admits the entry afresh, while entries without it keep their runs.

`matrix_skip_drafts: true` (default false; requires a matrix) holds matrix entries back while the pull request is a
draft: a draft head admits only the policy's other profiles and publishes no matrix check, except for entries that
`matrix_skip_paths` or their own `skip_paths` skip: those need no job, so their `neutral` check is published on
the draft too and is there when the pull request becomes ready. If the draft's base changes so that an entry is no
longer skipped, its check turns `action_required` until the entry runs. A draft into a base that is not allowed gets no
rejection check for a held-back entry either. A failed comparison changes none of a
draft's checks and is asked again on the next poll, and a draft never changes a run it shares with a pull request that is not held back. Marking it ready for
review admits the matrix for the current head on the next poll. Converting it back to a draft withdraws, on the next
poll, the head's matrix jobs that are still queued: each is cancelled (`github`), its check stays `queued` as "Waiting to
start", and it starts afresh once the pull request is ready. The skip rules apply to a withdrawn entry again: if
they skip it, its check turns `neutral`, and an owner rerun of it must be requested again. A matrix job that has started finishes,
and no new matrix attempt starts while it is a draft,
including through the owner rerun API (409 `not_eligible` for a matrix run of a draft; builds are not gated).

`matrix_skip_paths` (requires a matrix) skips the matrix for a change that only touches files the owner judged
unable to affect it, such as documentation:

```json
"matrix_skip_paths": {"include": ["docs/**", "LICENSE", "**/*.md"], "exclude": ["App/**"]}
```

A path is selected when an `include` glob matches it and no `exclude` glob does (exclude wins). Globs are matched
against the full repository path, segment by segment, with Go `path.Match` syntax inside a segment (`*`, `?`,
`[...]` never cross `/`) and a whole `**` segment matching zero or more segments; matching is case-sensitive.
`include` takes 1–32 globs and `exclude` at most 32, each relative, at most 96 bytes, with no empty, `.` or `..`
segment and at most two `**`. The rule lives only in the controller configuration: macserve never reads it
from, or runs, the repository's own scope logic.

For each eligible head the poller asks GitHub for the head's changed files against its base commit
(`GET /repos/<repo>/compare/<base sha>...<head sha>`, cached per head and base). When every listed file is
selected, each matrix entry publishes a completed `neutral` check, "Not run: docs/version-only change", whose
summary gives the file count and the include globs that matched, and admits no job; `neutral` satisfies branch
protection without claiming evidence. An `added`, `modified` or `removed` file is selected by its path; a
`renamed` file only when both its `previous_filename` and its new `filename` are selected, so a rename into or
out of a selected path runs the matrix. Build profiles run too, unless the policy sets `profile_skip_paths: true`
(default false; requires `matrix_skip_paths`), which skips them by the same decision, with the same check and
no job. A `/mac-evidence` request comment for a skipped build profile still starts its job (`mode=ensure`
included): the workflow that wrote it waits for that evidence. A repository whose workflow requests every push
therefore saves nothing with `profile_skip_paths` unless the workflow skips those pushes too. A controller older
than the field refuses a configuration that has it (unknown fields are refused), so remove it before a rollback to
such a release. Anything doubtful runs the matrix: a failed
comparison, a list of 300 or more files (GitHub's compare limit, so possibly truncated), no changed file, no base
commit, a `renamed` file without a `previous_filename`, or any `copied`, mode-changed (`changed`), `unchanged` or
unknown-status file. The decision is per head: a later push that touches anything else runs the matrix for the
new head. A skipped run keeps its pull request, so the owner rerun API (with its `shard`) can still start its
first attempt; a matrix run that already has a job (admitted before the skip, or started by such a rerun) keeps
it. Content rules, such as a version-only edit of a project file, cannot be expressed; such changes run the
matrix.

A matrix entry may carry its own `skip_paths`, of the same shape and limits as `matrix_skip_paths`, to skip only
that entry:

```json
{"profile": "org-ios-sim-uitest-v1", "shard": "chat", "simulator": {...},
 "skip_paths": {"include": ["App/Terminal/**", "HerdrUITests/Terminal*"]}}
```

It is decided from the same comparison (one per head, shared by every entry), by the same per-file rules: when
`matrix_skip_paths` selects every changed file every entry is skipped as above; otherwise an entry whose own
`skip_paths` selects every changed file publishes the same `neutral` check, whose summary names the entry's
`skip_paths` and the include globs that matched, and admits no job, while the other entries run. Anything
doubtful, including a failed comparison, runs the entry; the decision is per head, and a skipped entry run
reruns and keeps an existing job as above.

A repository-form policy replaces the owner-form policy for its repository: the owner policy's build no longer
runs there, so list the build template (e.g. `org-ios-sim-build-v1`) in the repository policy's `profiles` to keep
`mac-evidence/<build profile>`. The repository also needs a `receipt.repositories` pin
(`"themartianapp/herdrup": 1318951363`). Its runs are new runs (new run keys), so checks the owner policy already
published for open heads stop updating, and each head's build check is published again, under the same name, by
the repository policy's run.

#### Fast and full tiers

A matrix entry may name a `tier`, `"fast"` or `"full"`. Either every entry of a policy names one or none does: a
policy without tiers behaves, and names its checks, exactly as above. A tiered entry publishes
`mac-evidence/<tier>/<shard>` instead of `mac-evidence/<profile>/<shard>` (build profiles keep
`mac-evidence/<profile>`), so two tiered entries with the same tier and shard are refused at configuration load.
The tier is part of the entry's run: moving an entry to the other tier admits a new run under the new name.

```json
"policy_revision": 2, "matrix_skip_drafts": true, "matrix_full_label": "ready-to-merge",
"matrix": [
 {"profile": "org-ios-sim-uitest-v1", "shard": "smoke", "tier": "fast", "simulator": {…iPhone-18-Pro}},
 {"profile": "org-ios-sim-uitest-v1", "shard": "iphone-terminal", "tier": "full", "simulator": {…iPhone-18-Pro}},
 {"profile": "org-ios-sim-uitest-v1", "shard": "iphone-app", "tier": "full", "simulator": {…iPhone-18-Pro}},
 {"profile": "org-ios-sim-uitest-v1", "shard": "ipad", "tier": "full", "simulator": {…iPad-Pro-13-M5}},
 {"profile": "org-ios-sim-script-v1", "shard": "ipad-script", "tier": "full", "simulator": {…iPhone-18-Pro}}]
```

With `matrix_skip_drafts`, fast entries run on draft heads too; full entries (like untiered ones) are held back
while the pull request is a draft. `matrix_full_label` (optional; requires `matrix_skip_drafts` and a full
entry; a GitHub label name of at most 50 characters) is a second trigger: a draft whose labels include it (compared
case-insensitively) admits the full entries on the next poll. The full tier is admitted when the head is eligible
and the pull request is ready for review or carries the label. The label only adds work: publication, receipts
and the keyholder never read it, and a check's conclusion still comes only from a verified signed receipt.
Removing the label, or converting the pull request back to a draft, withdraws full jobs that are still queued: full
jobs that have started finish, and no new full attempt starts (the owner rerun API answers 409 `not_eligible`)
until a trigger holds again. Anyone who can label the pull request (triage access or higher, or an Actions token
or App with issue or pull request write access) can start the full tier; the cost stays bounded by the per-principal
limit on unfinished jobs.

Checks attach to the exact head. A new push gets new runs: fast entries are admitted at once, but the new head has
**no** full check until it is ready for review or labelled, and a missing required check blocks the merge, so the
gate fails closed.

Claims take fast work first (#193): among one repository's queued jobs, the GitHub jobs of a tiered policy's
fast entries and builds (build-for-testing producers included) are claimed before its full-tier shards, each kept
in submission order, so a draft push's smoke shard does not wait behind other pull requests' full matrices. The
[fair order](configuration.md) across repositories is unchanged, and API jobs and jobs of untiered policies keep
their place relative to every job: no job is moved past them. A repository's full shards are passed at most 3 times
(`store.MaxTierPasses`) before its oldest one is claimed in the fair order. The
[start stagger](configuration.md) can add passes: a simulator job a build has passed while it was held is claimed next,
whatever its tier, and a held full shard can itself be passed by one build more; each held job is passed only once. A
claim of one of its full shards starts its count afresh, and other repositories' claims never touch it. A job view's `waiting` reports this claim order.

Branch protection for herdrup's tiered policy (GitHub requires exact names, no wildcards), each pinned to the
configured App:

- `mac-evidence/org-ios-sim-build-v1`
- `mac-evidence/full/iphone-terminal`
- `mac-evidence/full/iphone-app`
- `mac-evidence/full/ipad`
- `mac-evidence/full/ipad-script`

plus the repository's other required checks. Do not require `mac-evidence/fast/*`: it is a fast signal on drafts,
not the gate. Whether to require branches to be up to date before merging is the repository owner's choice. With
`strict: true` the gated head contains the current base branch, so the full matrix tests the merged tree, but every
merge makes each other ready pull request update and rerun its full tier, which serializes merges. With
`strict: false` merges do not wait on one another and the full tier still must pass at the exact head, but that
head need not contain the latest base branch. Open pull requests as drafts: a pull request that is ready for review
runs the full tier on every push.

Migration: switching an untiered policy to tiers renames its matrix checks (the old
`mac-evidence/<profile>/<shard>` names stop updating on open heads); bump `policy_revision`, activate with an empty
queue, then add the four `mac-evidence/full/*` names to branch protection. Open drafts then stay unmergeable until
they are ready or labelled, which is intended.

#### Build once: shards run from their build's test products

A UI or unit test matrix entry may name a `build`: a build template profile of the same policy (no Flutter pin, no
matrix entries of its own) that pins the entry's template's Xcode (the keyholder signs a consumer only for products
its own Xcode built). Script entries cannot, since their script owns its xcodebuild calls, and keep building
themselves. Naming it makes that profile's run at each head a build-for-testing producer (`build_for_testing`:
an arm64 `build-for-testing` whose sealed `test-products.tar` the controller retains), still published as
`mac-evidence/<build profile>`, and every entry naming it a consumer that runs `test-without-building` from those
products instead of building:

```json
"matrix": [
 {"profile": "org-ios-sim-uitest-v1", "shard": "smoke", "tier": "fast", "build": "org-ios-sim-build-v1", "simulator": {…}},
 {"profile": "org-ios-sim-uitest-v1", "shard": "ipad", "tier": "full", "build": "org-ios-sim-build-v1", "simulator": {…}},
 {"profile": "org-ios-sim-script-v1", "shard": "ipad-script", "tier": "full", "simulator": {…}}]
```

The dependency lives in the poller, not the job queue: no consumer job exists until its producer has succeeded.

- Until then a consumer run is recorded **waiting**: no job, the producer's run key in `github_runs.awaits`, and a
  `queued` check titled "Waiting for build `<job>`", which is not evidence. A new producer attempt republishes it.
- Soon after the producer succeeds the poller polls that repository again, between two owner-form repositories or between
  two cycles, and admits each waiting consumer whose entry is admitted at that head. All rules of a poll apply (tiers,
  skip paths, `matrix_skip_drafts`, the order for free queue slots). It does so once per consumer and producer job (a poll
  GitHub refuses with a rate limit does not count and is made again once the limit has passed);
  a consumer that still waits is left to the next cycle. The request's `products` name the producer's job ID, the
  SHA-256 of its `test-products.tar` and its `.xctestrun`. The run is the same run (key and check) it waited as, whichever
  producer attempt's products its job names; its key binds the entry's `build` and the producer's run key (so its
  recipe digest and pins, never an attempt or its products), and a producer's key binds `build_for_testing`: adding
  or removing a `build`, or changing the build's recipe, admits new runs, and the old consumer jobs stop being
  current.
- A producer that failed, timed out, was cancelled or expired, or succeeded without sealed products, **blocks**
  every waiting consumer (`action_required`, "Build job `<job>` failed; no test products …"). Each poll re-evaluates,
  so a successful rerun of the build (owner rerun API or `/mac-evidence` comment) makes them wait again and then
  admits them. A consumer that already has a job keeps it.
- Products evicted from the products pool (a draft's held-back shards, say, outlived their seven-day retention)
  when a consumer is due (no job yet, or a service-ended attempt to rerun) start a producer **rebuild** and the
  consumers keep waiting. So does a producer whose job record retention pruned (a draft held at one head past the
  90-day metadata window), and an owner rerun of such a build starts a new attempt too. Rebuilds are bounded at two per run per hour, apart from requested and automatic reruns;
  at the bound waiting consumers are blocked until a later poll may rebuild again.
- A new producer run whose build already exists does not build again. This is what happens at every open head when
  you raise `policy_revision`: the build's check completes from the build that already succeeded, and the shards run
  from its products in the same poll. The shards themselves run again. The existing build is used only when all of
  this holds; otherwise a build is queued:
  - it was made for a pull request of the same repository at the same commit, with the same recipe (profile, version
    and digest, Xcode) and the same request apart from the pull request number;
  - it succeeded, its signed receipt verifies, and its products are still in the products pool;
  - no newer build of the same kind failed or is still running.

  A build submitted through the API is never used: its receipt names the API principal, which the check would publish.

  The check then links the original job and receipt, which names the policy revision the build was made under. Two
  runs can share one build this way. Rerunning one of them starts a new build for that run only, and a cancelled or
  superseded run does not affect the other. If the products are evicted before the shards start, the build is
  rebuilt as described above.
- The owner rerun API reruns a consumer from its build's current retained products, or answers 409
  `no_test_products` when there are none.
- A new push supersedes the old head as before: its producer and consumer jobs are cancelled, its waiting runs drop
  out of the current runs, and its products are unpinned once no consumer job names them.

## Signer receipts

`POST /v1/jobs/<id>/sign` (see [install](install.md#code-signer-optional-signed-testflight)) has the controller
send the signer one JSON line over its socket, `{"job_id","receipt" (base64 of the exact job receipt envelope),
"archive_path","manifest_path"}`, with the two paths fixed to `<inbox>/<job id>/App.xcarchive.tar` and
`<inbox>/<job id>/signing-manifest.json`. The signer answers one JSON line `{"ok":true,"receipt","ipa_sha256",
"ipa_size"}` followed by the ipa bytes, or `{"ok":false,"error":"<reason>"}`. Each side checks the other's peer UID.

Before it opens archive bytes the signer requires: the job receipt's Ed25519 signature under a key pinned in
`signer.json`; complete succeeded `ios_archive` evidence (`ValidateSuccess` against the receipt's own identity,
including cleanup, release and GitHub App default-branch provenance consistent with the repository and commit);
the request's job ID; and `signing_manifest_sha256` equal to the manifest file. It then copies the archive
privately, requires the manifest's size and SHA-256, and extracts the copy refusing anything but root-owned
`0755` directories and `0755`/`0644` regular files below `App.xcarchive/`, traversal, duplicate or case-colliding
names, and any `0755` set other than the manifest's executables. It refuses a signing manifest older than schema 2
(no entitlements provenance; rebuild the archive), an app or app extension whose entitlements the worker recorded
`unresolved`, an existing `embedded.mobileprovision`,
a bundle the admin policy does not list, and a profile that is not this bundle's unexpired App Store profile for the
team and configured certificate (no `ProvisionedDevices`/`ProvisionsAllDevices`, `beta-reports-active` true, exact
`application-identifier`, `get-task-allow` false). Each app and app extension is signed with the requested
entitlements the profile allows (`aps-environment` takes the profile's value; `$(AppIdentifierPrefix)` and
`$(TeamIdentifierPrefix)` resolve to `<team>.`) plus `application-identifier`, the team identifier,
`get-task-allow` false, `beta-reports-active` true (TestFlight; from the App Store profile, whatever the build
requested) and, if not requested, `keychain-access-groups` `[<team>.<bundle id>]`; frameworks and
dylibs are signed without entitlements. Signing is inside-out (dylibs, frameworks, app extensions and nested apps,
root app) with `codesign --force --sign <SHA-1> --keychain <kc> [--entitlements <plist>] --timestamp`, each node
verified with `codesign --verify --strict`. The ipa is a deterministic zip (`Payload/<App>.app`, byte-ordered
entries, 1980-01-01 timestamps, modes `0755`/`0644`), re-extracted and re-verified: every node verifies, every app
and app extension embeds its exact profile bytes and carries exactly the planned entitlements
(`codesign -d --entitlements :-`).

The signer receipt is an Ed25519 envelope in the job receipt's canonical form, signed by the key `signer-init`
generated; the controller pins it (`signer.key_id`/`public_key`) and checks the job, archive, manifest, job
receipt and ipa digests before storing `App.ipa` and `signer-receipt.json`. Capabilities publish the key.

```json
{"payload":{"archive":{"name":"App.xcarchive.tar","sha256":"850b…ca2c","size_bytes":13312},
 "build_name":"2.0.1","build_number":"17",
 "bundles":[{"bundle_id":"com.example.app","entitlements_sha256":"1a83…8223","path":"Products/Applications/Example.app","profile_sha256":"d44a…0a0c","profile_uuid":"8A464E05-BF03-7AF2-4322-00C8687455FC"},
  {"bundle_id":"com.example.lib","path":"Products/Applications/Example.app/Frameworks/Lib.framework"},
  {"bundle_id":"com.example.app.widget","entitlements_sha256":"dde2…93d0","path":"Products/Applications/Example.app/PlugIns/Widget.appex","profile_sha256":"3ffa…d071","profile_uuid":"690502AA-80A5-AE7D-0E87-DC99CFCED750"}],
 "commit":"cccc…cccc","dylibs":["Products/Applications/Example.app/Frameworks/libswiftCore.dylib"],
 "identity_sha1":"1B19192636BDFF18B441495C549D46DD3102084A",
 "ipa":{"name":"App.ipa","sha256":"b1b7…1ddf","size_bytes":6721},
 "job_id":"job-1","job_receipt_sha256":"3dc8…1338","repository":{"id":77,"name":"example-org/example-app"},
 "schema":1,"signed_at":"2026-11-06T12:00:00Z","signer":{"key_id":"macserve-signer-studio"},
 "signing_manifest_sha256":"d9ac…a00d","team_id":"ABCDE12345"},
 "signature":{"algorithm":"Ed25519","encoding":"base64","key_id":"macserve-signer-studio","value":"…"}}
```

`entitlements_sha256` is the SHA-256 of the exact entitlements plist passed to codesign. Uploading (part 3) verifies
this receipt with the published key before using the ipa.

## Linux workflow waiter

Install a reviewed, checksummed `macserve` binary and trusted pins without checking out PR code. Give the
workflow only `GITHUB_TOKEN` permissions `contents: read`, `checks: read`, `pull-requests: write`.
Do not use `pull_request_target` to execute PR code or transfer App/private-network credentials.

```sh
macserve wait --pins /absolute/trusted-pins.json \
  --pr \"$PR_NUMBER\" --sha \"$PR_HEAD_SHA\" \
  --request \"actions:$GITHUB_RUN_ID:$GITHUB_RUN_ATTEMPT\" --timeout 90m
```

`PR_HEAD_SHA` must be the event's `pull_request.head.sha`, not `GITHUB_SHA`'s synthetic merge commit.
The pins JSON contains `repository_id`, `app_id`, `profile_digest`, `required_tests`, `verification_keys`,
and `request` with `repo`, `profile`, `kind`, `xcode` (version/build), and the exact `simulator` pins when needed.
An optional pinned `request.sha` must match `--sha`. For an org test-template job, `required_tests` is the job's
`.macserve.json` shard selectors in file order (its admitted snapshot has none). Use the admitted profile digest,
not a hash of hand-edited JSON. Public keys are standard base64. Protect this policy independently of the
submitted branch.

The waiter posts a machine comment, binds its immutable ID/body to the admitted job/attempt, filters paginated
checks by exact head/name/App, rereads the selected check, verifies the pinned receipt and rereads the PR head.
Timeout, supersession, missing/invalid evidence or non-success exits nonzero; it never cancels shared Mac work.
Success prints JSON and writes `job_id`, `check_url`, `receipt_digest` to `GITHUB_OUTPUT` when supplied, plus
verified test counts to `GITHUB_STEP_SUMMARY`. Downstream jobs can depend on this waiter job. Offline Mac/network
outages keep the required check pending or missing; they do not clear a gate.

Native signatures attest recorded observations for trusted code, not host integrity or honest tests. Private
screenshots/source and full manifests stay behind authenticated downloads; a compact GitHub receipt does not
give an uncredentialed Linux job arbitrary artifact access. Real App authorization, branch protection, target
recipes, account boundaries and GUI qualification still require the approved deployment acceptance window.

## Concurrency record (receipt schema 2)

Receipts sealed by this release are payload schema 2 and carry `concurrency`: `lane`, `max_lanes`,
`overlap_count` (every job that ran in the broker while this one did), `overlapped_jobs` (`job_id`,
`overlap_seconds` of the 8 longest of them), `overlaps_sha256` (sha256 of the JSON array of the complete list, which
the full manifest's worker result carries, so the compact receipt stays within its publication limit),
`attribution` (`account/v1`: every non-baseline job-UID process was the job's, the single-job rule;
`lineage+device/v1`: the lane attribution of docs/architecture.md), `unattributed_residue` and `idle_verdict`
(`clean`: the job ended with the full job-account check; `not_required`: siblings ran, its own processes and
simulator were removed and nothing unattributed remained, or admission refused the job before anything of it ran
because one of its inspections was cut short; `deferred`: cleanup unverified). A job whose lane cleanup
left unattributed processes beside other jobs, or whose final barrier, final admission alone or residue count was cut
short by its deadline after its cleanup was verified (docs/architecture.md, Cleanup), is completed only after the worker's next idle check: `clean` (with any
`unattributed_residue` recorded) when it passed, else `deferred` with `cleanup_ok` false. `resources` gains
`host_peak_memory_mib` when sampled. A success receipt requires `cleanup_ok` and an idle verdict of `clean` or
`not_required`. Schema-1 receipts stay valid and carry neither field.

