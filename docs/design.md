# Design decisions

## Single GVM service account

The MCP server authenticates to GVM using one dedicated service account. AI agents and end users never hold GVM credentials — they authenticate to the MCP server itself. This isolates credential exposure to a single, auditable surface.

## Protocol bridge only

The server translates MCP tool calls into GMP operations and returns structured results. It implements no vulnerability analysis, prioritization, or remediation logic. That belongs in the agent or a platform built on top.

## No model of GVM's internals

The bridge validates the shape of its own inputs — UUID format, string length, value ranges — and stops there. It carries no copy of GVM's filter columns, object schema, or version-specific behaviour.

Where GVM is lossy or ambiguous, report what GVM actually did rather than predicting what it will do. A check derived from GVM's own response stays correct as GVM changes; a check derived from a table of GVM's internals is correct only for the version it was written against, and goes wrong quietly.

## Secondary data never fails the response

A tool may make more than one GMP call — resolving a report ID before fetching the report, or reading a target to annotate a task. Where the second call only enriches the response, its failure resolves that field to `null` and the tool still returns. Only a call the response cannot be built without may surface as an error.

## stderr for all diagnostics

The stdio transport uses stdout as the JSON-RPC channel. Any byte written to stdout outside of the MCP framing corrupts the stream. All logging goes to stderr via the structured JSON logger.

## Structured error returns

Tools return `{"error": true, "code": "...", "message": "..."}` rather than raising exceptions into the MCP framework. This gives the calling agent a machine-readable error it can act on, rather than an opaque protocol-level failure.

## API key authentication (HTTP transport)

Bearer token authentication is implemented as a pure ASGI middleware rather than `BaseHTTPMiddleware`. This is intentional: `BaseHTTPMiddleware` buffers response bodies, which breaks SSE streaming. The pure ASGI approach passes the scope/receive/send triple through without buffering.

API keys are loaded from `MCP_API_KEYS` at startup. Each token maps to a client name used in logs and policy lookups. There is no key rotation API — tokens are managed by restarting the server with an updated env var. JWT support is deferred to a future phase if expiry or richer metadata is needed.

The stdio transport bypasses auth entirely — it is a trusted local process model, consistent with how MCP clients like Claude Desktop work.

## Configuration-driven policy engine

Authorization policy lives in a YAML file (`MCP_POLICY_FILE`) rather than code or a database. YAML is expressive enough to define per-client tool lists and CIDR ranges without requiring a running service or migration tooling. Policy takes effect on server restart.

The policy engine is deny-by-default at the per-client level: if a `clients` block exists and a client is not listed, they fall back to the `default` block. If no `default` block is defined, the built-in default permits everything — this keeps the server usable without a policy file for trusted deployments.

CIDR rules are enforced when a target is created and again when a scan is launched. `start_scan`, `start_task` and `resume_scan` receive only a target or task UUID, so for a restricted client the server reads the target's hosts from GVM before starting. This covers targets created outside MCP or before the policy was tightened. If any host is not allowed, or the hosts cannot be read, nothing is started. The error does not name the denied hosts, since the caller may not know them; they are logged instead.

`stop_scan` has no host check. The server does not track who started a scan, so any client allowed to use the tool can stop any scan GVM lets the service account stop, including scans started outside MCP. Leave it out of `allowed_tools` for clients that should not.

`delete_task` and `delete_target` have no host check either, for the same reason: a client allowed to use them can delete any task or target the service account can. Both only move objects to GVM's trashcan. The server offers no permanent deletion and no restore, so undoing a delete, or making it final, stays with a GVM operator.

## Minimal runtime dependencies

`python-gvm` for GMP, `mcp[cli]` for the MCP server, `pyyaml` for policy files. No framework beyond what the protocol requires.

---

# Known limitations

## Policy & authorization

- **The launch-time CIDR check is not atomic.** The target is read just before the scan starts, so a target edited in GVM between the two is not caught. Scans started by GVM itself or outside MCP are not checked.

- **A range must fit inside one CIDR rule.** A target given as an address range (`10.0.0.1-10.0.0.50` or `10.0.0.1-50`) or a CIDR block is allowed only if a single `allowed_cidrs` entry contains all of it, even when two adjacent entries would cover it together.

- **Hostnames not matched by CIDR rules.** When a client has explicit CIDR restrictions, hostname targets (e.g. `myhost.example.com`) are denied — they cannot be resolved to an IP at policy check time. Use IP addresses or CIDR ranges in targets when CIDR policy is active.

- **No API key expiry.** API keys are static strings with no built-in rotation or TTL. Revoke a key by removing it from `MCP_API_KEYS` and restarting the server.

## Scanning

- **No scan scheduling.** Tasks must be triggered explicitly via `start_scan` (new task) or `start_task` (re-run an existing one). There is no recurring or time-based scheduling; GVM's own schedules are untouched by either tool.

- **`start_task`'s status check is advisory.** The tool reads a task's status and returns `conflict` if it is already active, but the status can change between that read and the start — a GVM schedule, the GSA web UI, another MCP replica or a second worker process can all start the same task. `_scan_start_lock` serialises starts within one process only. GVM remains authoritative and its rejection surfaces as `gvm_response_error`.

- **`resume_scan` continues the existing report.** GVM adds to the unfinished report instead of creating a new one, skips the hosts that were already finished, and scans the others from the start. It uses the target as it is now, so the host check applies to its current hosts. GVM resumes only `Stopped` and `Interrupted` tasks; the tool returns `conflict` for any other status. That check is advisory, as in `start_task`.

- **`stop_scan`'s status check is advisory too.** GVM reports success when asked to stop a task that is not running, so the tool reads the status first and returns `conflict` for those. A scan that finishes between that read and the stop is still reported as stopped.

- **A scan cannot be stopped in its first seconds.** While a task is `Requested`, gvmd has not handed it to the scanner. Stopping it then marks the task `Stopped`, yet the scanner still receives and runs the scan, out of reach of GVM (reproduced on gvmd 26.39.0 with ospd-openvas 22.10.5). `stop_scan` returns `not_ready` in that state and changes nothing; the caller retries.

- **A failed stop can still show as `Stopped`.** If gvmd cannot reach the scanner, for example while it is loading its feed, it answers a stop with an error but marks the task `Stopped` anyway, and the scan stays queued in the scanner. `stop_scan` returns the error as `gvm_response_error`; a later call returns `conflict`, because GVM reports the task as stopped.

- **`delete_task` refuses active tasks.** Asked to delete a running task, gvmd stops its scan as a side effect, which is unsafe in the states described above. The tool returns `conflict` instead, and the caller stops the scan first. It also refuses a status it does not know, which may be an active one. The check is advisory, as in `start_task`: a scan started outside this process between the check and the delete is not caught.

- **The concurrency limit counts only `status=Running`.** Tasks in `Requested` or `Queued` are not counted, so a burst of starts can briefly overshoot `max_concurrent_scans`. `start_task` and `resume_scan` make this cheaper to trigger than `start_scan` did.

- **`list_tasks` is paged by GVM.** GVM pages every task list by the service account's *Rows Per Page* setting (10 and 100 have both been observed, so do not assume a number), so large deployments see a truncated list. Pass `rows=-1` for every task, or `rows=N` to page. Note that `rows=-1` is not literally unlimited: gvmd rewrites it to the account's *Max Rows Per Page* (1000 by default). A supplied filter is merged with GVM's built-in defaults rather than replacing them — `name~x` is run as `apply_overrides=0 min_qod=70 name~x first=1 rows=100 sort=name` — so a filter without `rows=` still returns a single page. (The account's saved *Tasks Filter* is not merged in.)

- **`list_reports` is paged and filtered like `list_tasks`, on other columns.** GVM ignores `target`, `total`, `last` and `comment` for reports although it honours them for tasks, and adds `critical`, `task`, `task_id`, `scan_start` and `scan_end`. Each tool therefore has its own allowlist. Reports of a task in the trashcan are not listed, and `get_report` cannot read them.

- **Low-confidence results are left out by default.** GVM hides results below 70% quality of detection (QoD) unless told otherwise. `get_report` takes `min_qod` to include them, and `total_result_count` in both report tools counts them, so a caller can see that some were left out. `fetch_scan_results` always uses GVM's default.

- **GMP filter terms are OR-ed unless joined with `and`.** `severity>5 total<4` returns the union of both terms — *more* rows than either alone — which reads as the filter having been ignored. This is GMP's own semantics; the server documents it in the `list_tasks` tool description but does not rewrite the caller's filter, since silently converting OR to AND would be exactly the kind of hidden behaviour the bridge avoids.

- **Filter keywords are allowlisted because GVM drops unknown ones silently.** gvmd discards a filter term whose keyword it does not recognise (`zzzbogus<4`) or whose value it cannot parse (`last<yesterday`) without reporting an error and without any marker in the response — the caller gets a wider result set and no way to detect it. Acting on that (starting a batch of tasks, say) would hit the wrong set, so `_validate_filter` rejects those terms up front. The allowlist in `server.py` was verified term by term against a live gvmd; `progress`, `permission`, `alterable`, `in_use`, `observers`, `config`, `scanner`, `average_duration`, `overrides`, `notes`, `levels` and `timezone` are deliberately absent because gvmd ignores them for tasks. A gvmd whose columns differ can fall back to `MCP_FILTER_VALIDATION=warn`, which restores the silent behaviour.

- **Relative filter dates use `m` for minutes and `M` for months.** `last<-1m` selects tasks whose last report is older than one *minute*, i.e. nearly all of them. The distinction is GMP's; the validator accepts both and the error message for an unparseable date spells the units out.

- **Absolute filter dates are wall-clock, minute-resolution, and offset-free.** Probing a gvmd speaking GMP 22.7 showed three things. First, a Z or UTC offset is parsed and then discarded (`14:30Z`, `14:30+05:00` and `14:30` select the same rows), so the validator rejects offsets instead of letting them skew the result silently; the error names the offset-free value to send. That includes the `+02:00` in `last_report_date`, so a value read from a task has its offset dropped before being fed back. Second, seconds are truncated, so `last<2026-08-14T14:30:59` behaves as `14:30`. Third, the wall-clock is read in the gvmd timezone's *standard* time, ignoring DST: during summer time an offset-free timestamp copied from `last_report_date` selects rows one hour later than it reads. Prefer relative offsets (`-30d`) or date-only values when an hour matters. An out-of-range date such as `2026-13-01` is not dropped either: gvmd evaluates it against a nonsense value (`<` matches every task, `>` none), which is why the validator range-checks the calendar instead of only matching the shape.

- **Task severity is the last report's severity.** GVM sends no task-level severity element, so `list_tasks` reports `last_report/report/severity`. A task that has never completed a report has `severity: null` — not `0.0`, which would be indistinguishable from a genuinely clean scan.

- **`host_count` comes from the target, not the task.** Task XML names a task's target but not its hosts, so `list_tasks` issues a second `get_targets` call in the same session and joins on target UUID, using gvmd's own computed `max_hosts` rather than re-implementing CIDR expansion. gvmd caps each `get_targets` page at *Max Rows Per Page* (1000 by default) even for `rows=-1`, so the join pages with `first=` until it has read the `<target_count><filtered>` total. It never waits for an empty page, because gvmd answers a `first=` past the end by silently restarting at page one. Paging stops early once every target the returned tasks reference has been seen (an empty task page fetches no targets), and never runs past `GVM_TARGET_MAX_PAGES` pages (10 by default), so an estate of 100,000 targets costs a bounded number of GMP calls per `list_tasks` rather than a hundred. Tasks whose target lies past the cap get `host_count: null` and the cap is logged as a warning. A target that was deleted or moved to the trashcan yields `host_count: null`, and so does every task if the account cannot read targets at all: the task list is still returned, and the failure is logged. `get_scan_status` resolves its single target once and reuses the value for the rest of the poll. A failed resolution is retried on the next poll instead of pinning `null`.

- **`get_scan_status` polls on a fixed interval.** The tool polls every 10 seconds with no push notification or webhook mechanism from GVM. It stops and returns a `"timeout"` error once the configurable deadline (`GVM_SCAN_POLL_TIMEOUT`, default 3600 s) is reached; call the tool again to resume monitoring.

## Configuration & deployment

- **Hardcoded default UUIDs.** The default scan config and scanner UUIDs are hardcoded constants matching a standard [Greenbone Community Edition](https://greenbone.github.io/docs/latest/22.4/container/index.html#download) install. Non-standard deployments must pass explicit UUIDs, which `list_scan_configs` and `list_scanners` return.

- **Single GVM instance.** The server connects to one GVM instance, configured at startup. Multi-instance routing is not supported.

> [!NOTE]
> For CI-specific constraints and tradeoffs (GHCR mirror, auth secret), see [ci.md](ci.md).
