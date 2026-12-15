use std::{borrow::Cow, fmt::Write, sync::Arc};

use anyhow::{Context, Result};
use reqwest::{
    Method, StatusCode,
    blocking::Client,
    header::{HeaderMap, HeaderValue},
};
use reqwest_cookie_store::CookieStoreMutex;
use url::Url;

use super::Authentication;
use crate::{header, openapi::spec::Spec};

const BANNER: &str =
    "=============================================================================";
const LOG_TIP: &str = "Tip: for less verbose logging, set the flag \"--log-level=warn\"";
const MAX_DISPLAYED_BODY_BYTES: usize = 1024;

/// What the report contains, beyond the essentials.
#[derive(Clone, Copy)]
struct ReportOptions {
    /// Print response bodies in full, instead of cutting them off
    full_bodies: bool,
    /// Suggest lowering the log level
    show_log_tip: bool,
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
}

impl Outcome {
    fn is_success(&self) -> bool {
        matches!(self, Outcome::Success { .. })
    }

    fn into_result(self) -> Result<()> {
        match self {
            Outcome::Success { .. } => Ok(()),
            Outcome::Unauthorized(exchange) => {
                bail!(
                    "Could not authenticate: received 401 Unauthorized from {}",
                    exchange.url
                )
            }
            Outcome::SendFailed { error, .. } => {
                Err(error).context("Error sending request to the API")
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
/// `observe` is called for every other completed exchange, as soon as it completes.
fn check_endpoints<'a>(
    client: &Client,
    cookie_store: &CookieStoreMutex,
    default_headers: &HeaderMap,
    server_url: &str,
    paths: impl IntoIterator<Item = &'a str>,
    mut observe: impl FnMut(&Exchange),
) -> Result<Outcome> {
    let mut checked = 0;
    for path in paths {
        let url = format!("{server_url}{path}");
        match send_request(client, cookie_store, default_headers, &url)? {
            Ok(exchange) => {
                if exchange.status == StatusCode::UNAUTHORIZED {
                    return Ok(Outcome::Unauthorized(Box::new(exchange)));
                }
                observe(&exchange);
                checked += 1;
            }
            Err(error) => {
                return Ok(Outcome::SendFailed {
                    endpoint: url,
                    error,
                });
            }
        }
    }
    Ok(Outcome::Success { checked })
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
fn truncate_body(body: &str) -> Cow<'_, str> {
    if body.len() <= MAX_DISPLAYED_BODY_BYTES {
        return Cow::Borrowed(body);
    }
    let mut end = MAX_DISPLAYED_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!(
        "{}\n... ({} more bytes not shown)",
        &body[..end],
        body.len() - end
    ))
}

/// Formats the exchange as a block, preceded by a blank line to set it apart.
fn format_exchange(exchange: &Exchange, options: ReportOptions) -> String {
    let mut out = String::from("\n");
    let _ = writeln!(out, "Request:  {} {}", exchange.method, exchange.url);
    format_headers(&mut out, &exchange.request_headers, &exchange.cookies);
    let _ = writeln!(out, "Response: {}", exchange.status);
    format_headers(&mut out, &exchange.response_headers, "");
    let _ = writeln!(out, "  Body:");
    let body = if options.full_bodies {
        Cow::Borrowed(exchange.body.as_str())
    } else {
        truncate_body(&exchange.body)
    };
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

fn format_outcome(outcome: &Outcome, options: ReportOptions) -> String {
    let mut out = String::new();
    match outcome {
        Outcome::Success { checked } => {
            let s = if *checked == 1 { "" } else { "s" };
            let _ = write!(out, "\nResult: success ({checked} endpoint{s} checked)\n");
        }
        Outcome::Unauthorized(exchange) => {
            out.push_str(&format_exchange(exchange, options));
            out.push_str("\nResult: failed\n");
            out.push_str(&rows(
                "  ",
                &[(
                    "Reason",
                    format!("received {} from {}", exchange.status, exchange.url),
                )],
            ));
        }
        Outcome::SendFailed { endpoint, error } => {
            out.push_str("\nResult: failed\n");
            out.push_str(&rows(
                "  ",
                &[
                    (
                        "Reason",
                        format!("could not send request to {endpoint}: {error}"),
                    ),
                    ("Hint", "is the API up and running?".to_string()),
                ],
            ));
        }
    }
    out.push('\n');
    if options.show_log_tip {
        let _ = writeln!(out, "{LOG_TIP}");
    }
    let _ = writeln!(out, "{BANNER}");
    out
}

/// `verbose` is the number of times the verbose flag was given: once prints every
/// exchange, twice also prints response bodies in full.
pub fn verify_auth(api: Spec, verbose: u8) -> Result<()> {
    println!("{BANNER}");
    println!(" WuppieFuzz authentication verification");
    println!("{BANNER}\n");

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

    print!("{}", format_credentials(&authentication));

    let options = ReportOptions {
        full_bodies: verbose >= 2,
        show_log_tip: log::max_level() > log::LevelFilter::Warn,
    };
    let paths = api.paths.iter().flat_map(|paths| paths.keys());
    let outcome = check_endpoints(
        &client,
        &cookie_store,
        &default_headers,
        &server.url,
        paths.map(String::as_str),
        |exchange| {
            if verbose >= 1 {
                print!("{}", format_exchange(exchange, options));
            }
        },
    )?;

    // Failures go to stderr, so that stdout only carries successful output
    let report = format_outcome(&outcome, options);
    if outcome.is_success() {
        print!("{report}");
    } else {
        eprint!("{report}");
    }
    outcome.into_result()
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
            |_| observed += 1,
        )
        .unwrap();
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
        assert_eq!(observed, 1);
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

        let report = format_outcome(&Outcome::Unauthorized(Box::new(exchange)), WITH_TIP);

        assert!(report.contains("Request:  GET http://localhost:8080/pets"));
        assert!(report.contains("authorization: Bearer secret"));
        assert!(report.contains("cookie: session=abc; theme=dark"));
        assert!(report.contains("Response: 401 Unauthorized"));
        assert!(report.contains("content-type: text/plain"));
        assert!(report.contains("  Body:\n    nope\n"));
        assert!(report.contains("Result: failed"));
        assert!(
            report.contains("Reason: received 401 Unauthorized from http://localhost:8080/pets")
        );
        assert!(report.contains(LOG_TIP));
        // The exchange is separated from whatever precedes it by a blank line
        assert!(report.starts_with("\nRequest:"));
    }

    const WITH_TIP: ReportOptions = ReportOptions {
        full_bodies: false,
        show_log_tip: true,
    };
    const QUIET: ReportOptions = ReportOptions {
        full_bodies: false,
        show_log_tip: false,
    };
    const FULL_BODIES: ReportOptions = ReportOptions {
        full_bodies: true,
        show_log_tip: false,
    };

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
        let exchange = exchange_with_body(&"x".repeat(MAX_DISPLAYED_BODY_BYTES + 10));

        assert!(format_exchange(&exchange, QUIET).contains("(10 more bytes not shown)"));
        let full = format_exchange(&exchange, FULL_BODIES);
        assert!(!full.contains("more bytes not shown"));
        assert!(full.contains(&"x".repeat(MAX_DISPLAYED_BODY_BYTES + 10)));
    }

    #[test]
    fn short_bodies_are_kept_and_long_bodies_are_truncated_on_a_char_boundary() {
        assert_eq!(truncate_body("short"), "short");

        // 'é' is 2 bytes, so the 1024-byte limit falls in the middle of a character
        let long = format!("a{}", "é".repeat(MAX_DISPLAYED_BODY_BYTES));
        let truncated = truncate_body(&long);
        assert!(truncated.starts_with("aéé"));
        assert!(truncated.ends_with(&format!("... ({} more bytes not shown)", long.len() - 1023)));
    }

    #[test]
    fn log_tip_is_optional() {
        let report = format_outcome(&Outcome::Success { checked: 1 }, QUIET);

        assert!(report.contains("Result: success (1 endpoint checked)"));
        assert!(!report.contains(LOG_TIP));
        assert!(report.contains(BANNER));
    }
}
