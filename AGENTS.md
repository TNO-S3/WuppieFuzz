# Agent instructions

For changes to logging, progress, command output, or reports, follow
[`docs/observability.md`](docs/observability.md). In particular:

- Use `tracing` events with concise messages and typed fields. Do not redact
  credentials or other request data from logs or reports.
- Keep diagnostic logs on stderr and final command reports on stdout. Logging
  and report format/level selection are independent.
- Update the relevant JSON Schema and report contract tests when changing a
  WuppieFuzz-owned JSON report. Reference upstream schemas for external formats.
- Logs and reports can contain credentials, headers, request bodies and
  response bodies; document this when changing their handling.
