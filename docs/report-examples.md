# Command output examples

These examples were captured against a local API with one `GET /items`
endpoint and a fictional `Bearer example-token` credential. Human and JSON
examples are separate runs, so campaign counts and durations differ. Paths
are normalized to `/work/wuppiefuzz` where absolute; timestamps, versions and
values will vary. JSON is pretty-printed here for readability; the CLI writes
each JSON report on one line.

Reports are written to stdout independently of logging. Credentials and
request data are not redacted from reports or logs. Setup failures can prevent
a report from being produced.

## `fuzz`

Human-readable:

```text
Fuzzing campaign report
Stop reason: timeout
Findings observed: 0
Reproducer directory: ./crashes
corpus minimization: time: 0.010s, executed sequences: 1, requests: 1, avg seq/sec: 104.6, avg req/sec: 104.6
fuzzing: time: 2s, executed sequences: 995, requests: 3460, avg seq/sec: 496.8, avg req/sec: 1727.6
total measured phases: time: 2s, executed sequences: 996, requests: 3461, avg seq/sec: 494.9, avg req/sec: 1719.8
```

JSON:

```json
{
  "version": 1,
  "stop_reason": "timeout",
  "findings_observed": 0,
  "reproducer_directory": "./crashes",
  "corpus_minimization": {
    "duration_seconds": 0.006197458,
    "sequences": 1,
    "requests": 1
  },
  "fuzzing": {
    "duration_seconds": 2.001764041,
    "sequences": 884,
    "requests": 3713
  },
  "total": {
    "duration_seconds": 2.007961499,
    "sequences": 885,
    "requests": 3714
  }
}
```

## `verify-auth`

Human-readable:

```text
Authentication verification report
Result: success
Authentication mode: raw
Requests checked: 1
Requests:
  #0 GET /items: completed, HTTP 200

Authentication:
  Mode:                 Raw
  Authorization header: Bearer example-token

Request:  GET http://127.0.0.1:51367/items
  Headers:
    authorization: Bearer example-token
    user-agent: wuppiefuzz/0.1.0
Response: 200 OK
  Headers:
    server: BaseHTTP/0.6 Python/3.14.7
    date: Fri, 18 Dec 2026 17:32:46 GMT
    content-type: application/json
    content-length: 2
  Body:
    {}
```

JSON:

```json
{
  "version": 1,
  "status": "success",
  "checked": 1,
  "authentication_mode": "raw",
  "failure": null,
  "requests": [
    {
      "index": 0,
      "method": "GET",
      "endpoint": "/items",
      "outcome": "completed",
      "http_status": 200
    }
  ],
  "sensitive": {
    "credentials": "Authentication:\n  Mode:                 Raw\n  Authorization header: Bearer example-token\n",
    "exchanges": [
      {
        "method": "GET",
        "url": "http://127.0.0.1:51367/items",
        "request_headers": [
          { "name": "authorization", "value": "Bearer example-token" },
          { "name": "user-agent", "value": "wuppiefuzz/0.1.0" }
        ],
        "cookies": "",
        "status": 200,
        "response_headers": [
          { "name": "server", "value": "BaseHTTP/0.6 Python/3.14.7" },
          { "name": "date", "value": "Fri, 18 Dec 2026 17:32:46 GMT" },
          { "name": "content-type", "value": "application/json" },
          { "name": "content-length", "value": "2" }
        ],
        "body": "{}"
      }
    ],
    "failure_details": null
  }
}
```

## `reproduce`

Human-readable:

```text
Replay report
Result: completed
Input: tmp/report-examples/corpus/0
Requests processed: 1 of 1
Requests:
  #0 GET /items: completed, HTTP 200

Request #0:
curl 'http://127.0.0.1:51367/items?' \
    --request GET \
    --header 'accept: application/json' \
    --header 'authorization: Bearer example-token' \
    --header 'user-agent: wuppiefuzz/0.1.0'
Response body:
{}
```

JSON:

```json
{
  "version": 1,
  "input_file": "tmp/report-examples/corpus/0",
  "total_requests": 1,
  "skipped_requests": 0,
  "stop_reason": "completed",
  "requests": [
    {
      "index": 0,
      "method": "GET",
      "endpoint": "/items",
      "outcome": "completed",
      "http_status": 200
    }
  ],
  "sensitive": [
    {
      "index": 0,
      "curl": "curl 'http://127.0.0.1:51367/items?' \\\n    --request GET \\\n    --header 'accept: application/json' \\\n    --header 'authorization: Bearer example-token' \\\n    --header 'user-agent: wuppiefuzz/0.1.0'",
      "response_body": "{}",
      "error": null
    }
  ]
}
```

For both commands, response bodies are truncated after 1 KiB. For example, a
1,100-byte body ends with `... (76 more bytes not shown)`. Add `-vv` to include
the full body; the bodies above are short enough that their output is identical
with or without `-vv`.

## `dedup`

Human-readable:

```text
Deduplication report
Files processed: 0
Reproduced: 0
Unique clusters: 0
Non-reproducible: 0
Skipped: 0
Cluster report: /work/wuppiefuzz/tmp/report-examples/dedup/clusters.json
```

JSON:

```json
{
  "version": 1,
  "report_path": "/work/wuppiefuzz/tmp/report-examples/dedup/clusters.json",
  "summary": {
    "total_files": 0,
    "reproduced": 0,
    "unique_clusters": 0,
    "non_reproducible": 0,
    "skipped": 0
  }
}
```

The separate `clusters.json` artifact contains the cluster details.

## `output-corpus`

Human-readable:

```text
Corpus generation report
Inputs generated: 1
Corpus directory: tmp/report-examples/corpus
```

JSON:

```json
{
  "version": 1,
  "inputs": 1,
  "corpus_directory": "tmp/report-examples/corpus",
  "report_directory": null
}
```

## `version`

Human-readable:

```text
WuppieFuzz version: 1.8.1-528c5190bbfd8f64a6173007e93553a0a9ebf965

```

JSON:

```json
{
  "version": "1.8.1-528c5190bbfd8f64a6173007e93553a0a9ebf965\n"
}
```

The version string in this capture includes a trailing newline.

## `license`

Human-readable output begins with the version and license notice. This is an
excerpt, not the complete license text:

```text
WuppieFuzz version: 1.8.1-528c5190bbfd8f64a6173007e93553a0a9ebf965

===============================================================================
                                LICENSE NOTICE
===============================================================================
```

The command does not accept output or log format options.

## `sbom`

Human-readable output begins with the version and dependency list. This is an
excerpt, not the complete software bill of materials:

```text
WuppieFuzz version: 1.8.1-528c5190bbfd8f64a6173007e93553a0a9ebf965

Software Bill of Materials including license notice
---------------------------------------------------
addr2line 0.27.1
	licensed under "Apache-2.0 OR MIT"
```

The command does not accept output or log format options.

## Structured log event

These are separate captures of the same kind of `output-corpus` event on
stderr. They show the same message and fields in the two log formats.

Human-readable (`--log-format human`):

```text
2026-12-18T15:58:04.176784Z  INFO wuppiefuzz::initial_corpus: Generated corpus written path=tmp/report-examples/corpus inputs=1
```

JSON (`--log-format json`):

```json
{
  "timestamp": "2026-12-18T15:58:04.187606Z",
  "level": "INFO",
  "fields": {
    "message": "Generated corpus written",
    "path": "tmp/report-examples/corpus",
    "inputs": 1
  },
  "target": "wuppiefuzz::initial_corpus"
}
```

Actual JSON log events are newline-delimited. Other diagnostics may also appear
on stderr, so stderr is not guaranteed to be a pure JSON stream.
