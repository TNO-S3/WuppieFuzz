# Agent instructions

For changes to logging, progress, command output, or reports, follow
[`docs/observability.md`](docs/observability.md). In particular:

- Use `tracing` events with concise messages and typed fields; do not introduce
  new credential, header, request-body, or response-body logging.
- Keep diagnostic logs on stderr and final command reports on stdout. Logging
  and report format/level selection are independent.
- Update the relevant JSON Schema and report contract tests when changing a
  WuppieFuzz-owned JSON report. Reference upstream schemas for external formats.
- Do not add automatic argument recording to spans without checking for
  sensitive values. Existing logs and reports can contain sensitive data.
