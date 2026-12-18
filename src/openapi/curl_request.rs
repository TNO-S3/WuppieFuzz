use anyhow::{Context, Result, anyhow};
use base64::{display::Base64Display, engine::general_purpose::STANDARD};
use reqwest::header::{COOKIE, HeaderMap, HeaderValue};
use reqwest_cookie_store::CookieStoreMutex;

pub struct CurlRequest<'a> {
    request: &'a reqwest::blocking::Request,
    headers: HeaderMap,
}

impl<'a> CurlRequest<'a> {
    pub fn new(
        request: &'a reqwest::blocking::Request,
        default_headers: &HeaderMap,
        cookie_store: &CookieStoreMutex,
    ) -> Result<Self> {
        let mut headers = request.headers().clone();
        for (name, value) in default_headers {
            if !request.headers().contains_key(name) {
                headers.append(name, value.clone());
            }
        }
        if !headers.contains_key(COOKIE) {
            let store = cookie_store
                .lock()
                .map_err(|error| anyhow!("Failed to lock cookie store: {error}"))?;
            let cookies = store
                .get_request_values(request.url())
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            if !cookies.is_empty() {
                headers.insert(
                    COOKIE,
                    HeaderValue::from_str(&cookies).context("Failed to build cookie header")?,
                );
            }
        }
        Ok(Self { request, headers })
    }

    /// Gives the URL of this request (the path, but with all path and query
    /// parameters filled)
    pub fn url(&self) -> &str {
        self.request.url().as_str()
    }

    /// Gives the body of this request as byteslice
    pub fn body(&self) -> Option<&[u8]> {
        self.request
            .body()
            .and_then(reqwest::blocking::Body::as_bytes)
    }
}

impl std::fmt::Display for CurlRequest<'_> {
    fn fmt(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        if let Some(body) = self.request.body() {
            let wrapper = Base64Display::new(
                body.as_bytes()
                    .expect("stream body not expected from static request"),
                &STANDARD,
            );
            writeln!(fmt, "echo {wrapper} | \\")?;
            writeln!(fmt, "base64 --decode | \\")?;
        }

        write!(fmt, "curl {}", shell_quote(self.request.url().as_str()))?;
        write!(fmt, " \\\n    --request {}", self.request.method())?;
        for (key, value) in &self.headers {
            if let Ok(text) = value.to_str() {
                write!(
                    fmt,
                    " \\\n    --header {}",
                    shell_quote(&format!("{key}: {text}"))
                )?
            } else {
                write!(
                    fmt,
                    " \\\n    --header \"{}: $(echo -n {} | base64 --decode)\"",
                    key,
                    Base64Display::new(value.as_bytes(), &STANDARD)
                )?
            }
        }

        if self.request.body().is_some() {
            write!(fmt, " \\\n    --data-binary @-")?;
        }
        Ok(())
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::AUTHORIZATION;
    use reqwest_cookie_store::{CookieStore, RawCookie};

    #[test]
    fn quotes_url_and_header_values_for_shell() {
        let request = reqwest::blocking::Client::new()
            .get("http://example.test/items?x=1&y=2")
            .header("x-example", "hello'$(command)")
            .build()
            .unwrap();
        let cookie_store = CookieStoreMutex::default();
        let curl = CurlRequest::new(&request, &HeaderMap::new(), &cookie_store)
            .unwrap()
            .to_string();
        assert!(curl.contains("'http://example.test/items?x=1&y=2'"));
        assert!(curl.contains("'x-example: hello'\\''$(command)'"));
    }

    #[test]
    fn includes_effective_headers_cookies_and_binary_body() {
        let request = reqwest::blocking::Client::new()
            .post("http://example.test/items?token=query-secret")
            .header("x-override", "request-value")
            .body(vec![0, b'\n', b'X'])
            .build()
            .unwrap();
        let mut defaults = HeaderMap::new();
        defaults.insert(AUTHORIZATION, HeaderValue::from_static("Bearer test-token"));
        defaults.insert("x-static", HeaderValue::from_static("static-value"));
        defaults.insert("x-override", HeaderValue::from_static("default-value"));
        let mut store = CookieStore::default();
        store
            .insert_raw(&RawCookie::new("session", "cookie-value"), request.url())
            .unwrap();
        let cookies = CookieStoreMutex::new(store);
        let curl = CurlRequest::new(&request, &defaults, &cookies)
            .unwrap()
            .to_string();

        assert!(curl.contains("token=query-secret"));
        assert!(curl.contains("'authorization: Bearer test-token'"));
        assert!(curl.contains("'cookie: session=cookie-value'"));
        assert!(curl.contains("'x-static: static-value'"));
        assert!(curl.contains("'x-override: request-value'"));
        assert!(!curl.contains("default-value"));
        assert!(curl.contains("echo AApY |"));
        assert!(curl.contains("--data-binary @-"));
    }
}
