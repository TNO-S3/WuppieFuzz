# Logging, progress and reports

## Semantics

- **Logging** records operational events at a severity, with a message and
  optional structured fields. Progress logging is an event in that stream.
- **Progress reporting** is a user-facing indication of work completed, rate,
  or estimated time. Currently campaign and deduplication progress are logged;
  they are suppressed when their level is disabled. A separate progress display
  would be independent of logging and is not currently implemented.
- A **report** is a command result or generated artifact, not a log event.
  Final command reports are independent of log level.

Logs are written to stderr. `--log-format human|json` selects their
presentation and `--log-level` / `LOG_LEVEL` selects a global severity;
target-specific `RUST_LOG` directives can override that severity. JSON logging
uses newline-delimited tracing subscriber events, including `timestamp`,
`level`, `target`, and `fields.message`. Other diagnostics or output from
dependencies can appear on stderr, including before logging is initialized.
Do not treat stderr as a guaranteed pure JSON stream.

Commands that perform work write final summaries to stdout. `--output-format
human-readable|json` controls the report independently of log format and
level. JSON summaries are single JSON objects, including on failures reached
after a command has started reporting. Setup failures, forced termination, and
some artifact write failures can prevent a summary; exit status and stderr
remain important. `version`, when present, identifies the report format
version, except in the `version` command's output where it is the application
version. Findings are target observations, not automatically WuppieFuzz errors.

`fuzz` reports counts of finding observations, not unique defects or saved
files; request counts are responses received, excluding failed requests and
timeouts. `reproduce` reports each processed request's outcome; skipped or
failed requests cause a nonzero exit, while an observed finding does not.
`dedup` additionally writes `clusters.json`. `output-corpus` fails if it cannot
write the corpus or requested graph reports.

Both `verify-auth` and `reproduce` report per-request method, endpoint and
outcome on stdout in human and JSON formats, including failed requests.
Request indices start at zero. Reports include credentials, full URLs, headers,
cookies and bodies without redaction. Response bodies are truncated after
1 KiB unless `-vv` is supplied. Replay includes a shell-quoted curl command
with request headers, client defaults, applicable cookies and the request body.
Replay commands are also logged at DEBUG. Logs, replay files, reports and
command output can contain credentials and request data; handle them accordingly.
The JSON field is still named `sensitive` for compatibility, but its contents
are always included.

`version` supports JSON output. `license` and `sbom` do not accept output or
log format options and do not initialize logging. `license` includes the
project license and third-party notices; `sbom` lists components and licenses.

## Writing events

Use the `tracing` facade. The configured subscriber captures both tracing events
and dependency `log` records through a one-way bridge. Prefer stable,
action-oriented messages without bracketed event labels. Put queryable values
in named fields instead of interpolating them into the message:

```rust
tracing::info!(processed, total, "Crash deduplication progress");
tracing::warn!(path = %path.display(), error = %error, "Failed to write report");
```

Use native numeric and boolean fields rather than formatted strings; use `%`
for display-only values and `?` for debugging values. Do not duplicate field
values in the message. Keep error context in an `error` field. ERROR indicates
an operational failure, WARN an actionable degradation, INFO significant
lifecycle/progress, DEBUG detailed decisions, and TRACE high-volume
diagnostics. An expected target finding is not itself an operational error.
Keep progress bounded or periodic; do not emit INFO per request.

Do not redact credentials or request data from events. Logs may contain
credentials, headers and bodies, particularly replay and TRACE diagnostics.
Spans are optional context for operations with a meaningful lifetime, not a
substitute for events or reports. Tracing spans are separate from OpenTelemetry
coverage received from the target.

## JSON report contracts

See [command output examples](report-examples.md) for human-readable and JSON
reports and structured logging examples.

Schemas use JSON Schema draft 2020-12 and live in [`../schemas`](../schemas/).
They describe WuppieFuzz-owned formats:

| Output | Schema |
| --- | --- |
| `fuzz` summary | [`fuzz-report.schema.json`](../schemas/fuzz-report.schema.json) |
| `verify-auth` summary | [`verify-auth-report.schema.json`](../schemas/verify-auth-report.schema.json) |
| `reproduce` summary | [`reproduce-report.schema.json`](../schemas/reproduce-report.schema.json) |
| `dedup` summary | [`dedup-report.schema.json`](../schemas/dedup-report.schema.json) |
| `output-corpus` summary | [`output-corpus-report.schema.json`](../schemas/output-corpus-report.schema.json) |
| `version` output | [`version-report.schema.json`](../schemas/version-report.schema.json) |
| `dedup` artifact `clusters.json` | [`clusters.schema.json`](../schemas/clusters.schema.json) |

`clusters.json` predates versioned summaries and has no version field.
`--report`'s `report.json` instead follows the external
[Web Fuzzing Commons schema](https://github.com/WebFuzzing/Commons/blob/master/src/main/resources/wfc/schemas/report.yaml)
(schema version 0.10.0). Coverage HTML, XML, LCOV, text, SQLite, corpus YAML,
and diagnostic JSON events are not JSON command reports and are not described
by these schemas.

When changing a report, update its schema and `tests/report_contracts.rs`
together, including success, failure, optional-field and sensitive-data cases
as applicable. Treat changing existing fields or their semantics as a
compatibility change. Do not silently change a published schema version or
claim a JSON report was written after an artifact write failed.
