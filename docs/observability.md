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
Endpoints come from the input or OpenAPI specification, with query strings and
fragments removed; literal path segments are not redacted. Request indices start
at zero. Both reports omit credentials, full URLs, headers, cookies and bodies
by default. `--include-sensitive` opts into detailed exchanges in either format;
`-vv` also includes full response bodies rather than truncating them at 1 KiB.
This changes the former human authentication output, which exposed credentials
by default, and replay's former per-request INFO output. Replay's curl commands
are approximations and may omit headers or cookies applied by the HTTP client.
Other stderr diagnostics and existing logs are not covered by report redaction.
Logs, replay files, reports, and command output may contain secrets; handle them
accordingly.

`version` supports JSON output; `license` and `sbom` reject JSON output rather
than silently ignoring the format selection.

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

Never introduce new credential, authorization header, cookie, request-body, or
response-body logging. Existing paths may still log sensitive data, particularly
replay and TRACE diagnostics. Do not use `#[instrument]`'s automatic argument
capture on sensitive values: explicitly skip or select safe fields. Spans are
optional context for operations with a meaningful lifetime, not a substitute
for events or reports. Tracing spans are separate from OpenTelemetry coverage
received from the target.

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
