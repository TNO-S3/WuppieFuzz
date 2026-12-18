use base64::{display::Base64Display, engine::general_purpose::STANDARD};

pub struct CurlRequest<'a>(
    pub &'a reqwest::blocking::Request,
    pub &'a crate::authentication::Authentication,
);

impl CurlRequest<'_> {
    /// Gives the URL of this request (the path, but with all path and query
    /// parameters filled)
    pub fn url(&self) -> &str {
        self.0.url().as_str()
    }

    /// Gives the body of this request as byteslice
    pub fn body(&self) -> Option<&[u8]> {
        self.0.body().and_then(reqwest::blocking::Body::as_bytes)
    }
}

impl std::fmt::Display for CurlRequest<'_> {
    fn fmt(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        if let Some(body) = self.0.body() {
            let wrapper = Base64Display::new(
                body.as_bytes()
                    .expect("stream body not expected from static request"),
                &STANDARD,
            );
            writeln!(fmt, "echo {wrapper} | \\")?;
            writeln!(fmt, "base64 --decode | \\")?;
        }

        write!(fmt, "curl {}", shell_quote(self.0.url().as_str()))?;
        write!(fmt, " \\\n    --request {}", self.0.method())?;
        if let Some(token) = self.1.last_header() {
            write!(
                fmt,
                " \\\n    --header {}",
                shell_quote(&format!("Authorization: {token}"))
            )?;
        }
        for (key, value) in self.0.headers() {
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

        if self.0.body().is_some() {
            write!(fmt, " \\\n    --data @-")?;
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

    #[test]
    fn quotes_url_and_header_values_for_shell() {
        let request = reqwest::blocking::Client::new()
            .get("http://example.test/items?x=1&y=2")
            .header("x-example", "hello'$(command)")
            .build()
            .unwrap();
        let auth = crate::authentication::Authentication::None;
        let curl = CurlRequest(&request, &auth).to_string();
        assert!(curl.contains("'http://example.test/items?x=1&y=2'"));
        assert!(curl.contains("'x-example: hello'\\''$(command)'"));
    }
}
