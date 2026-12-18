use std::{fmt::Write, sync::Arc};

use anyhow::{Context, Result};
use reqwest::{
    Method, StatusCode,
    blocking::Client,
    header::{HeaderMap, HeaderValue},
};
use reqwest_cookie_store::CookieStoreMutex;
use url::Url;

use super::Authentication;
use crate::{
    configuration::Configuration,
    header,
    openapi::spec::Spec,
    reporting::output::{RequestResult, report_body, write_report},
};

/// What the report contains, beyond the essentials.
#[derive(Clone, Copy)]
struct ReportOptions {
    /// Print response bodies in full, instead of cutting them off
    full_bodies: bool,
}

/// A request that was sent to the API, and the response that came back.
struct Exchange {
    method: Method,
    url: Url,
    request_headers: HeaderMap,
    cookies: String,
    status: StatusCode,
    response_headers: HeaderMap,
    body: String,
}

/// The result of probing all endpoints of the API.
enum Outcome {
    Success {
        checked: usize,
    },
    Unauthorized(Box<Exchange>),
    SendFailed {
        endpoint: String,
        error: reqwest::Error,
    },
    BuildFailed {
        endpoint: String,
        error: anyhow::Error,
    },
}

enum ProbeResult<'a> {
    Response(&'a Exchange),
    SendFailed,
    BuildFailed,
}

impl Outcome {
    fn is_success(&self) -> bool {
        matches!(self, Outcome::Success { .. })
    }

    fn into_result(self) -> Result<()> {
        match self {
            Outcome::Success { .. } => Ok(()),
            Outcome::Unauthorized(_) | Outcome::SendFailed { .. } | Outcome::BuildFailed { .. } => {
                bail!("Authentication verification failed")
            }
        }
    }
}

/// Sends a GET request to `url` and records the request and the response.
fn send_request(
    client: &Client,
    cookie_store: &CookieStoreMutex,
    default_headers: &HeaderMap,
    url: &str,
) -> Result<Result<Exchange, reqwest::Error>> {
    let request = client
        .get(url)
        .build()
        .with_context(|| format!("Could not build request for {url}"))?;

    // The client adds the default headers and cookies when sending, so they
    // are not part of the built request.
    let mut request_headers = default_headers.clone();
    request_headers.extend(request.headers().clone());
    let method = request.method().clone();
    let url = request.url().clone();
    let cookies = cookie_header(cookie_store, &url);

    let response = match client.execute(request) {
        Ok(response) => response,
        Err(e) => return Ok(Err(e)),
    };
    let status = response.status();
    let response_headers = response.headers().clone();
    let body = response
        .text()
        .unwrap_or_else(|e| format!("<could not read body: {e}>"));

    Ok(Ok(Exchange {
        method,
        url,
        request_headers,
        cookies,
        status,
        response_headers,
        body,
    }))
}

/// The cookies the client will send along with a request to `url`, as `name=value; ...`
fn cookie_header(cookie_store: &CookieStoreMutex, url: &Url) -> String {
    match cookie_store.lock() {
        Ok(store) => store
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; "),
        Err(_) => String::new(),
    }
}

/// Probes every path with the given client. A "401 Unauthorized" means authentication
/// has failed, in which case probing stops and the exchange is returned in the outcome.
/// `observe` is called for every completed exchange and failed request.
fn check_endpoints<'a>(
    client: &Client,
    cookie_store: &CookieStoreMutex,
    default_headers: &HeaderMap,
    server_url: &str,
    paths: impl IntoIterator<Item = &'a str>,
    mut observe: impl FnMut(&str, ProbeResult<'_>),
) -> Outcome {
    let mut checked = 0;
    for path in paths {
        let url = format!("{server_url}{path}");
        match send_request(client, cookie_store, default_headers, &url) {
            Ok(Ok(exchange)) => {
                observe(path, ProbeResult::Response(&exchange));
                if exchange.status == StatusCode::UNAUTHORIZED {
                    return Outcome::Unauthorized(Box::new(exchange));
                }
                checked += 1;
            }
            Ok(Err(error)) => {
                observe(path, ProbeResult::SendFailed);
                return Outcome::SendFailed {
                    endpoint: url,
                    error,
                };
            }
            Err(error) => {
                observe(path, ProbeResult::BuildFailed);
                return Outcome::BuildFailed {
                    endpoint: url,
                    error,
                };
            }
        }
    }
    Outcome::Success { checked }
}

/// Labeled lines of the report, with the values aligned.
fn rows(indent: &str, items: &[(&str, String)]) -> String {
    let width = items
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0)
        + 2;
    let mut out = String::new();
    for (label, value) in items {
        let label = format!("{label}:");
        let _ = writeln!(out, "{indent}{label:<width$}{value}");
    }
    out
}

fn format_headers(out: &mut String, headers: &HeaderMap<HeaderValue>, cookies: &str) {
    let _ = writeln!(out, "  Headers:");
    for (name, value) in headers {
        let _ = writeln!(
            out,
            "    {name}: {}",
            String::from_utf8_lossy(value.as_bytes())
        );
    }
    if !cookies.is_empty() {
        let _ = writeln!(out, "    cookie: {cookies}");
    }
}

/// Cuts long bodies short, so that a large response doesn't bury the rest of the report.
/// Formats the exchange as a block, preceded by a blank line to set it apart.
fn format_exchange(exchange: &Exchange, options: ReportOptions) -> String {
    let mut out = String::from("\n");
    let _ = writeln!(out, "Request:  {} {}", exchange.method, exchange.url);
    format_headers(&mut out, &exchange.request_headers, &exchange.cookies);
    let _ = writeln!(out, "Response: {}", exchange.status);
    format_headers(&mut out, &exchange.response_headers, "");
    let _ = writeln!(out, "  Body:");
    let body = report_body(&exchange.body, options.full_bodies);
    if body.is_empty() {
        let _ = writeln!(out, "    (empty)");
    }
    for line in body.lines() {
        let _ = writeln!(out, "    {line}");
    }
    out
}

fn format_credentials(authentication: &Authentication) -> String {
    let mut items = vec![];
    match authentication {
        Authentication::None => items.push(("Mode", "None".to_string())),
        Authentication::Raw(contents) => {
            items.push(("Mode", "Raw".to_string()));
            items.push(("Authorization header", contents.clone()));
        }
        Authentication::Basic(config) => {
            items.push(("Mode", "Basic".to_string()));
            items.push(("Credentials (base64)", config.clone()));
        }
        Authentication::Bearer(token) => {
            items.push(("Mode", "Bearer".to_string()));
            items.push(("Token", token.clone()));
        }
        Authentication::Cookie(cookies) => {
            items.push(("Mode", "Cookie".to_string()));
            let cookies = cookies
                .iter()
                .map(|cookie| format!("{}={}", cookie.name(), cookie.value()))
                .collect::<Vec<_>>();
            items.push(("Cookies", cookies.join("; ")));
        }
        Authentication::OAuth(tokens) => {
            items.push(("Mode", "OAuth".to_string()));
            items.push(("Access token", tokens.access_token.clone()));
        }
    }
    format!("Authentication:\n{}", rows("  ", &items))
}

/// Verifies authentication and writes the final report independently of logging.
pub fn verify_auth(api: Spec, verbose: u8, include_sensitive: bool) -> Result<()> {
    // Get the API server from the OpenAPI spec
    let server = api
        .servers
        .first()
        .ok_or_else(|| anyhow!("No servers found in the OpenAPI specification."))?;
    let server_url = Url::parse(&server.url)?;

    let mut authentication =
        super::initialize(&server_url).context("Could not initialize authentication")?;

    // Setup cookie store to save the authentication token. This token is added to all HTTP headers.
    let cookie_store = Arc::new(CookieStoreMutex::new(
        authentication.cookie_store(&server_url)?,
    ));
    let mut default_headers = authentication.generate_headers();
    default_headers.extend(header::get_default_headers()?);
    let client = Client::builder()
        .cookie_provider(Arc::clone(&cookie_store))
        .default_headers(default_headers.clone())
        .build()?;

    let options = ReportOptions {
        full_bodies: verbose >= 2,
    };
    let paths = api.paths.iter().flat_map(|paths| paths.keys());
    let mut checked = 0;
    let mut exchanges = Vec::new();
    let mut human_exchanges = String::new();
    let mut requests = Vec::new();
    let outcome = check_endpoints(
        &client,
        &cookie_store,
        &default_headers,
        &server.url,
        paths.map(String::as_str),
        |path, result| {
            let index = requests.len();
            match result {
                ProbeResult::Response(exchange) => {
                    checked += 1;
                    let outcome = if exchange.status == StatusCode::UNAUTHORIZED {
                        "unauthorized"
                    } else {
                        "completed"
                    };
                    requests.push(RequestResult::new(
                        index,
                        "GET",
                        path,
                        outcome,
                        Some(exchange.status.as_u16()),
                    ));
                    if include_sensitive {
                        exchanges.push(sensitive_exchange(exchange, options));
                        human_exchanges.push_str(&format_exchange(exchange, options));
                    }
                }
                ProbeResult::SendFailed => {
                    requests.push(RequestResult::new(index, "GET", path, "send_failed", None))
                }
                ProbeResult::BuildFailed => {
                    requests.push(RequestResult::new(index, "GET", path, "build_failed", None))
                }
            }
        },
    );

    let failure = match &outcome {
        Outcome::Success { checked: count } => {
            debug_assert_eq!(*count, checked);
            None
        }
        Outcome::Unauthorized(exchange) => Some(serde_json::json!({
            "kind": "unauthorized", "http_status": exchange.status.as_u16()
        })),
        Outcome::SendFailed { .. } => {
            Some(serde_json::json!({ "kind": "send_failed", "http_status": null }))
        }
        Outcome::BuildFailed { .. } => {
            Some(serde_json::json!({ "kind": "build_failed", "http_status": null }))
        }
    };
    let failure_details = match &outcome {
        Outcome::SendFailed { endpoint, error } if include_sensitive => {
            Some(format!("{endpoint}: {error}"))
        }
        Outcome::BuildFailed { endpoint, error } if include_sensitive => {
            Some(format!("{endpoint}: {error:#}"))
        }
        _ => None,
    };
    let sensitive = include_sensitive.then(|| {
        serde_json::json!({
            "credentials": format_credentials(&authentication),
            "exchanges": exchanges,
            "failure_details": failure_details,
        })
    });
    let status = if outcome.is_success() {
        "success"
    } else {
        "failed"
    };
    let mut human = format!(
        "Authentication verification report\nResult: {status}\nAuthentication mode: {}\nRequests checked: {checked}\nRequests:",
        authentication_mode(&authentication)
    );
    for request in &requests {
        let _ = write!(human, "\n{}", request.human());
    }
    if include_sensitive {
        let _ = write!(
            human,
            "\n\n{}{}",
            format_credentials(&authentication),
            human_exchanges
        );
        if let Some(details) = failure_details {
            let _ = write!(human, "\nFailure details: {details}");
        }
    }
    write_report(
        Configuration::must_get().output_format,
        &human,
        &serde_json::json!({
            "version": 1,
            "status": status,
            "checked": checked,
            "authentication_mode": authentication_mode(&authentication),
            "failure": failure,
            "requests": requests,
            "sensitive": sensitive,
        }),
    )?;
    outcome.into_result()
}

fn authentication_mode(authentication: &Authentication) -> &'static str {
    match authentication {
        Authentication::None => "none",
        Authentication::Raw(_) => "raw",
        Authentication::Basic(_) => "basic",
        Authentication::Bearer(_) => "bearer",
        Authentication::Cookie(_) => "cookie",
        Authentication::OAuth(_) => "oauth",
    }
}

fn sensitive_exchange(exchange: &Exchange, options: ReportOptions) -> serde_json::Value {
    let headers = |headers: &HeaderMap| {
        headers
            .iter()
            .map(|(name, value)| {
                serde_json::json!({
                    "name": name.as_str(),
                    "value": String::from_utf8_lossy(value.as_bytes()),
                })
            })
            .collect::<Vec<_>>()
    };
    let body = report_body(&exchange.body, options.full_bodies);
    serde_json::json!({
        "method": exchange.method.as_str(),
        "url": exchange.url.as_str(),
        "request_headers": headers(&exchange.request_headers),
        "cookies": exchange.cookies,
        "status": exchange.status.as_u16(),
        "response_headers": headers(&exchange.response_headers),
        "body": body,
    })
}

#[cfg(test)]
mod tests {
    use mockito::Server;
    use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};

    use super::*;

    fn check(server_url: &str, paths: &[&str]) -> (Outcome, usize) {
        let default_headers = HeaderMap::new();
        let cookie_store = Arc::new(CookieStoreMutex::default());
        let client = Client::builder()
            .cookie_provider(Arc::clone(&cookie_store))
            .build()
            .unwrap();
        let mut observed = 0;
        let outcome = check_endpoints(
            &client,
            &cookie_store,
            &default_headers,
            server_url,
            paths.iter().copied(),
            |_, result| {
                if matches!(result, ProbeResult::Response(_)) {
                    observed += 1;
                }
            },
        );
        (outcome, observed)
    }

    #[test]
    fn all_endpoints_authorized_is_success() {
        let mut server = Server::new();
        let a = server.mock("GET", "/a").with_status(200).create();
        let b = server.mock("GET", "/b").with_status(200).create();

        let (outcome, observed) = check(&server.url(), &["/a", "/b"]);

        a.assert();
        b.assert();
        assert!(outcome.is_success());
        assert!(matches!(outcome, Outcome::Success { checked: 2 }));
        assert_eq!(observed, 2);
    }

    #[test]
    fn stops_at_first_unauthorized_endpoint() {
        let mut server = Server::new();
        let a = server.mock("GET", "/a").with_status(200).create();
        let secret = server
            .mock("GET", "/secret")
            .with_status(401)
            .with_body("go away")
            .create();
        let b = server.mock("GET", "/b").with_status(200).expect(0).create();

        let (outcome, observed) = check(&server.url(), &["/a", "/secret", "/b"]);

        a.assert();
        secret.assert();
        b.assert();
        let Outcome::Unauthorized(exchange) = outcome else {
            panic!("expected an unauthorized outcome");
        };
        assert_eq!(exchange.url.path(), "/secret");
        assert_eq!(exchange.body, "go away");
        assert_eq!(observed, 2);
    }

    #[test]
    fn unreachable_server_is_a_send_failure() {
        // Nothing listens on a port that was just freed
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let (outcome, observed) = check(&format!("http://127.0.0.1:{port}"), &["/a"]);

        assert!(matches!(outcome, Outcome::SendFailed { .. }));
        assert_eq!(observed, 0);
    }

    #[test]
    fn invalid_url_is_a_build_failure() {
        let (outcome, observed) = check("http://[::", &["/a"]);

        assert!(matches!(outcome, Outcome::BuildFailed { .. }));
        assert_eq!(observed, 0);
    }

    #[test]
    fn report_contains_request_and_response_details() {
        let mut request_headers = HeaderMap::new();
        request_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        let mut response_headers = HeaderMap::new();
        response_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let exchange = Exchange {
            method: Method::GET,
            url: Url::parse("http://localhost:8080/pets").unwrap(),
            request_headers,
            cookies: "session=abc; theme=dark".to_string(),
            status: StatusCode::UNAUTHORIZED,
            response_headers,
            body: "nope".to_string(),
        };

        let report = format_exchange(&exchange, QUIET);

        assert!(report.contains("Request:  GET http://localhost:8080/pets"));
        assert!(report.contains("authorization: Bearer secret"));
        assert!(report.contains("cookie: session=abc; theme=dark"));
        assert!(report.contains("Response: 401 Unauthorized"));
        assert!(report.contains("content-type: text/plain"));
        assert!(report.contains("  Body:\n    nope\n"));
        // The exchange is separated from whatever precedes it by a blank line
        assert!(report.starts_with("\nRequest:"));
    }

    const QUIET: ReportOptions = ReportOptions { full_bodies: false };
    const FULL_BODIES: ReportOptions = ReportOptions { full_bodies: true };

    fn exchange_with_body(body: &str) -> Exchange {
        Exchange {
            method: Method::GET,
            url: Url::parse("http://localhost/").unwrap(),
            request_headers: HeaderMap::new(),
            cookies: String::new(),
            status: StatusCode::OK,
            response_headers: HeaderMap::new(),
            body: body.to_string(),
        }
    }

    #[test]
    fn empty_and_multiline_bodies_are_indented() {
        let format = |body: &str| format_exchange(&exchange_with_body(body), QUIET);

        assert!(format("").ends_with("  Body:\n    (empty)\n"));
        assert!(format("one\ntwo").ends_with("  Body:\n    one\n    two\n"));
    }

    #[test]
    fn long_bodies_are_only_printed_in_full_when_asked() {
        let exchange = exchange_with_body(&"x".repeat(1024 + 10));

        assert!(format_exchange(&exchange, QUIET).contains("(10 more bytes not shown)"));
        let full = format_exchange(&exchange, FULL_BODIES);
        assert!(!full.contains("more bytes not shown"));
        assert!(full.contains(&"x".repeat(1024 + 10)));
    }

    #[test]
    fn short_bodies_are_kept_and_long_bodies_are_truncated_on_a_char_boundary() {
        assert_eq!(report_body("short", false), "short");

        // 'é' is 2 bytes, so the 1024-byte limit falls in the middle of a character
        let long = format!("a{}", "é".repeat(1024));
        let truncated = report_body(&long, false);
        assert!(truncated.starts_with("aéé"));
        assert!(truncated.ends_with(&format!("... ({} more bytes not shown)", long.len() - 1023)));
    }
}
