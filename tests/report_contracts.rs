use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

fn run(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wuppiefuzz"))
        .current_dir(directory)
        .env_remove("RUST_LOG")
        .args(args)
        .output()
        .unwrap()
}

fn report(output: &Output, schema: &str, success: bool) -> Value {
    assert_eq!(
        output.status.success(),
        success,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid report: {error}: {:?}", output.stdout));
    let schema: Value = serde_json::from_str(schema).unwrap();
    jsonschema::validator_for(&schema)
        .unwrap()
        .validate(&value)
        .unwrap_or_else(|error| panic!("report does not match schema: {error}: {value}"));
    value
}

fn workspace() -> PathBuf {
    let tmp = Path::new(env!("CARGO_MANIFEST_DIR")).join("tmp");
    fs::create_dir_all(&tmp).unwrap();
    tempfile::Builder::new()
        .prefix("report-contract-")
        .tempdir_in(tmp)
        .unwrap()
        .keep()
}

fn spec(directory: &Path, server: &str) -> PathBuf {
    let path = directory.join("openapi.yaml");
    fs::write(
        &path,
        format!(
            "openapi: 3.0.3\ninfo:\n  title: report test\n  version: '1'\nservers:\n  - url: {server}\npaths:\n  /items:\n    get:\n      responses:\n        '200':\n          description: ok\n          content:\n            application/json:\n              schema:\n                type: object\n"
        ),
    )
    .unwrap();
    path
}

#[test]
fn command_outputs_match_their_schemas() {
    let mut server = mockito::Server::new();
    let _mock = server
        .mock("GET", "/items")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body("{}")
        .create();
    let directory = workspace();
    let spec = spec(&directory, &server.url());
    let spec = spec.to_str().unwrap();

    let corpus = directory.join("corpus");
    let output = run(
        &directory,
        &[
            "output-corpus",
            corpus.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let generated = report(
        &output,
        include_str!("../schemas/output-corpus-report.schema.json"),
        true,
    );
    assert!(generated["inputs"].as_u64().unwrap() > 0);

    let output = run(
        &directory,
        &[
            "--output-format",
            "json",
            "--log-format",
            "json",
            "output-corpus",
            corpus.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--log-level",
            "info",
        ],
    );
    report(
        &output,
        include_str!("../schemas/output-corpus-report.schema.json"),
        true,
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| serde_json::from_str::<Value>(line).is_ok())
    );

    let graph_reports = directory.join("graphs");
    let output = run(
        &directory,
        &[
            "output-corpus",
            corpus.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--report-path",
            graph_reports.to_str().unwrap(),
            "--log-level",
            "off",
        ],
    );
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "Corpus generation report\nInputs generated: {}\nCorpus directory: {}\nGraph report directory: {}\n",
            generated["inputs"],
            corpus.display(),
            graph_reports.display()
        )
    );

    let output = run(
        &directory,
        &[
            "output-corpus",
            corpus.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-format",
            "json",
            "--log-level",
            "info",
        ],
    );
    report(
        &output,
        include_str!("../schemas/output-corpus-report.schema.json"),
        true,
    );
    let events: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["message"] == "Generated corpus written"
            && event["fields"]["inputs"].is_number()
    }));

    let blocked = directory.join("not-a-directory");
    fs::write(&blocked, "file").unwrap();
    let output = run(
        &directory,
        &[
            "output-corpus",
            blocked.join("corpus").to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let input = fs::read_dir(&corpus)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let output = run(
        &directory,
        &[
            "reproduce",
            input.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let replay = report(
        &output,
        include_str!("../schemas/reproduce-report.schema.json"),
        true,
    );
    assert_eq!(
        replay["stop_reason"],
        "completed",
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(replay["requests"][0]["http_status"], 200);
    assert_eq!(replay["requests"][0]["method"], "GET");
    assert_eq!(replay["requests"][0]["endpoint"], "/items");
    assert!(replay["sensitive"][0]["curl"].is_string());

    let crashes = directory.join("crashes");
    let dedup = directory.join("dedup");
    fs::create_dir(&crashes).unwrap();
    fs::copy(&input, crashes.join("case")).unwrap();
    let output = run(
        &directory,
        &[
            "dedup",
            crashes.to_str().unwrap(),
            "--output",
            dedup.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let summary = report(
        &output,
        include_str!("../schemas/dedup-report.schema.json"),
        true,
    );
    assert_eq!(summary["summary"]["non_reproducible"], 1);
    let human_dedup = directory.join("dedup-human");
    let output = run(
        &directory,
        &[
            "dedup",
            crashes.to_str().unwrap(),
            "--output",
            human_dedup.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--log-level",
            "off",
        ],
    );
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "Deduplication report\nFiles processed: 1\nReproduced: 0\nUnique clusters: 0\nNon-reproducible: 1\nSkipped: 0\nCluster report: {}\n",
            human_dedup
                .canonicalize()
                .unwrap()
                .join("clusters.json")
                .display()
        )
    );
    let clusters: Value =
        serde_json::from_slice(&fs::read(dedup.join("clusters.json")).unwrap()).unwrap();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/clusters.schema.json")).unwrap();
    jsonschema::validator_for(&schema)
        .unwrap()
        .validate(&clusters)
        .unwrap();

    let output = run(
        &directory,
        &[
            "fuzz",
            spec,
            "--timeout",
            "2",
            "--output-format",
            "json",
            "--log-format",
            "json",
            "--log-level",
            "info",
        ],
    );
    let campaign = report(
        &output,
        include_str!("../schemas/fuzz-report.schema.json"),
        true,
    );
    assert_eq!(campaign["stop_reason"], "timeout");
    let events: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["event"] == "Testcase" && event["fields"]["corpus_size"].is_number()
    }));

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let target = format!("http://127.0.0.1:{port}");
    let output = run(
        &directory,
        &[
            "reproduce",
            input.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--target",
            &target,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let replay = report(
        &output,
        include_str!("../schemas/reproduce-report.schema.json"),
        false,
    );
    assert_eq!(replay["stop_reason"], "send_failed");

    drop(_mock);
    let _failure = server
        .mock("GET", "/items")
        .match_query(mockito::Matcher::Any)
        .with_status(500)
        .create();
    let output = run(
        &directory,
        &[
            "reproduce",
            input.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let replay = report(
        &output,
        include_str!("../schemas/reproduce-report.schema.json"),
        true,
    );
    assert_eq!(replay["stop_reason"], "finding");
    assert_eq!(replay["requests"][0]["http_status"], 500);
    assert_eq!(
        replay["requests"][0]["finding_kind"],
        "Status5xxNotSpecified"
    );

    let dedup = directory.join("dedup-with-findings");
    let output = run(
        &directory,
        &[
            "dedup",
            crashes.to_str().unwrap(),
            "--output",
            dedup.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--minimize",
            "--output-format",
            "json",
            "--log-level",
            "off",
        ],
    );
    let summary = report(
        &output,
        include_str!("../schemas/dedup-report.schema.json"),
        true,
    );
    assert_eq!(summary["summary"]["unique_clusters"], 1);
    let human_dedup = directory.join("dedup-with-findings-human");
    let output = run(
        &directory,
        &[
            "dedup",
            crashes.to_str().unwrap(),
            "--output",
            human_dedup.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--minimize",
            "--log-level",
            "off",
        ],
    );
    assert!(output.status.success());
    let human = String::from_utf8_lossy(&output.stdout);
    let minimization = &summary["summary"]["minimization"];
    assert!(human.contains(&format!(
        "Minimization:\n  Minimized: {}\n  Unchanged: {}\n  Failed: {}\n",
        minimization["minimized"], minimization["unchanged"], minimization["failed"]
    )));
    let clusters: Value =
        serde_json::from_slice(&fs::read(dedup.join("clusters.json")).unwrap()).unwrap();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/clusters.schema.json")).unwrap();
    jsonschema::validator_for(&schema)
        .unwrap()
        .validate(&clusters)
        .unwrap();
    assert_eq!(
        clusters["clusters"][0]["minimization"]["mode"],
        "representative"
    );
}

#[test]
fn auth_json_reports_credentials_and_exchange_details() {
    let mut server = mockito::Server::new();
    let _mock = server
        .mock("GET", "/items")
        .with_status(401)
        .with_body("private-body")
        .create();
    let directory = workspace();
    let spec = spec(&directory, &server.url());
    let auth = directory.join("auth.yaml");
    fs::write(
        &auth,
        "mode: raw\nconfiguration:\n  contents: 'Bearer report-test-secret'\n",
    )
    .unwrap();

    let args = [
        "verify-auth",
        "--openapi-spec",
        spec.to_str().unwrap(),
        "--authentication",
        auth.to_str().unwrap(),
        "--output-format",
        "json",
        "--log-level",
        "off",
        "-v",
    ];
    let output = run(&directory, &args);
    let value = report(
        &output,
        include_str!("../schemas/verify-auth-report.schema.json"),
        false,
    );
    assert_eq!(value["failure"]["kind"], "unauthorized");
    assert_eq!(value["requests"][0]["method"], "GET");
    assert_eq!(value["requests"][0]["endpoint"], "/items");
    assert_eq!(value["requests"][0]["outcome"], "unauthorized");
    assert_eq!(value["requests"][0]["http_status"], 401);
    assert!(
        value["sensitive"]["credentials"]
            .as_str()
            .unwrap()
            .contains("report-test-secret")
    );
    assert_eq!(value["sensitive"]["exchanges"][0]["body"], "private-body");

    drop(_mock);
    let _success = server.mock("GET", "/items").with_status(200).create();
    let output = run(&directory, &args);
    let value = report(
        &output,
        include_str!("../schemas/verify-auth-report.schema.json"),
        true,
    );
    assert_eq!(value["status"], "success");
    assert_eq!(value["checked"], 1);
    assert!(
        value["sensitive"]["credentials"]
            .as_str()
            .unwrap()
            .contains("report-test-secret")
    );

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let target = format!("http://127.0.0.1:{port}");
    let mut args = args.to_vec();
    args.extend(["--target", &target]);
    let output = run(&directory, &args);
    let value = report(
        &output,
        include_str!("../schemas/verify-auth-report.schema.json"),
        false,
    );
    assert_eq!(value["failure"]["kind"], "send_failed");
    assert!(value["failure"]["http_status"].is_null());
    assert_eq!(value["requests"][0]["outcome"], "send_failed");
    assert!(
        value["sensitive"]["failure_details"]
            .as_str()
            .unwrap()
            .contains(&target)
    );
}

#[test]
fn auth_and_replay_human_reports_include_details_without_logging() {
    let mut server = mockito::Server::new();
    let mock = server
        .mock("GET", "/items")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"private":"private-body"}"#)
        .create();
    let directory = workspace();
    let spec = spec(&directory, &server.url());
    let spec = spec.to_str().unwrap();
    let auth = directory.join("auth.yaml");
    fs::write(
        &auth,
        "mode: raw\nconfiguration:\n  contents: 'Bearer report-test-secret'\n",
    )
    .unwrap();
    let auth = auth.to_str().unwrap();
    let auth_args = [
        "verify-auth",
        "--openapi-spec",
        spec,
        "--authentication",
        auth,
        "--log-level",
        "off",
    ];
    let mut removed_flag = auth_args.to_vec();
    removed_flag.push("--include-sensitive");
    let output = run(&directory, &removed_flag);
    assert!(!output.status.success());
    let output = run(&directory, &auth_args);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Authentication verification report"));
    assert!(
        stdout.contains("GET /items: completed, HTTP 200"),
        "{stdout}"
    );
    assert!(stdout.contains("report-test-secret"));
    assert!(stdout.contains("private-body"));
    assert!(output.stderr.is_empty());

    let corpus = directory.join("corpus");
    let output = run(
        &directory,
        &[
            "output-corpus",
            corpus.to_str().unwrap(),
            "--openapi-spec",
            spec,
            "--log-level",
            "off",
        ],
    );
    assert!(output.status.success());
    let corpus_report = String::from_utf8_lossy(&output.stdout);
    assert!(corpus_report.starts_with("Corpus generation report\nInputs generated: "));
    assert!(!corpus_report.contains("Graph report directory:"));
    let input = fs::read_dir(&corpus)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let input = input.to_str().unwrap();
    let replay_args = [
        "reproduce",
        input,
        "--openapi-spec",
        spec,
        "--authentication",
        auth,
        "--log-level",
        "off",
    ];
    let output = run(&directory, &replay_args);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Replay report"));
    assert!(stdout.contains("GET /items: finding, HTTP 200"), "{stdout}");
    assert!(stdout.contains("report-test-secret"));
    assert!(stdout.contains("private-body"));

    let mut args = replay_args.to_vec();
    args.extend(["--output-format", "json"]);
    let output = run(&directory, &args);
    let value = report(
        &output,
        include_str!("../schemas/reproduce-report.schema.json"),
        true,
    );
    assert!(
        value["sensitive"][0]["curl"]
            .as_str()
            .unwrap()
            .contains("report-test-secret")
    );
    assert!(
        value["sensitive"][0]["response_body"]
            .as_str()
            .unwrap()
            .contains("private-body")
    );

    let output = run(
        &directory,
        &[
            "reproduce",
            input,
            "--openapi-spec",
            spec,
            "--authentication",
            auth,
            "--log-level",
            "debug",
            "--log-format",
            "json",
        ],
    );
    assert!(output.status.success());
    let events: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["message"] == "Built replay request"
            && event["fields"]["curl"]
                .as_str()
                .is_some_and(|curl| curl.contains("Bearer report-test-secret"))
    }));

    drop(mock);
    let _unauthorized = server.mock("GET", "/items").with_status(401).create();
    let output = run(&directory, &auth_args);
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("Result: failed"));
    assert!(stdout.contains("GET /items: unauthorized, HTTP 401"));
    assert!(stdout.contains("report-test-secret"));
    assert!(!stderr.contains("HTTP 401"));
}

#[test]
fn response_bodies_can_be_requested_in_full() {
    let mut server = mockito::Server::new();
    let body = "x".repeat(1100);
    let _mock = server
        .mock("GET", "/items")
        .with_status(200)
        .with_body(body.as_str())
        .create();
    let directory = workspace();
    let spec = spec(&directory, &server.url());
    let args = [
        "verify-auth",
        "--openapi-spec",
        spec.to_str().unwrap(),
        "--output-format",
        "json",
        "--log-level",
        "off",
    ];
    let output = run(&directory, &args);
    let truncated = report(
        &output,
        include_str!("../schemas/verify-auth-report.schema.json"),
        true,
    );
    assert!(
        truncated["sensitive"]["exchanges"][0]["body"]
            .as_str()
            .unwrap()
            .contains("76 more bytes not shown")
    );
    let mut args = args.to_vec();
    args.push("-vv");
    let output = run(&directory, &args);
    let full = report(
        &output,
        include_str!("../schemas/verify-auth-report.schema.json"),
        true,
    );
    assert_eq!(full["sensitive"]["exchanges"][0]["body"], body);
}

#[test]
fn version_json_matches_schema_and_unsupported_formats_are_rejected() {
    let directory = workspace();
    let output = run(&directory, &["version", "--output-format", "json"]);
    let value = report(
        &output,
        include_str!("../schemas/version-report.schema.json"),
        true,
    );
    assert!(!value["version"].as_str().unwrap().is_empty());
    let output = run(&directory, &["--output-format", "json", "version"]);
    report(
        &output,
        include_str!("../schemas/version-report.schema.json"),
        true,
    );
    for command in ["license", "sbom"] {
        let help = run(&directory, &[command, "--help"]);
        assert!(help.status.success());
        let help = String::from_utf8_lossy(&help.stdout);
        assert!(!help.contains("--output-format"));
        assert!(!help.contains("--log-format"));
        for flag in ["--output-format", "--log-format"] {
            let value = "json";
            let output = run(&directory, &[command, flag, value]);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let output = run(&directory, &[flag, value, command]);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
        let output = run(&directory, &["--output-format", "human-readable", command]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
