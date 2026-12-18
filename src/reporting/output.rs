use std::{
    borrow::Cow,
    io::{self, Write},
};

use serde::Serialize;

use crate::configuration::OutputFormat;

#[derive(Serialize)]
pub(crate) struct RequestResult {
    pub index: usize,
    pub method: String,
    pub endpoint: String,
    pub outcome: &'static str,
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_kind: Option<String>,
}

impl RequestResult {
    pub fn new(
        index: usize,
        method: &str,
        endpoint: &str,
        outcome: &'static str,
        http_status: Option<u16>,
    ) -> Self {
        Self {
            index,
            method: method.to_owned(),
            endpoint: endpoint.split(['?', '#']).next().unwrap_or("").to_owned(),
            outcome,
            http_status,
            finding_kind: None,
        }
    }

    pub fn human(&self) -> String {
        let status = self
            .http_status
            .map(|status| format!(", HTTP {status}"))
            .unwrap_or_default();
        let finding = self
            .finding_kind
            .as_ref()
            .map(|kind| format!(", {kind}"))
            .unwrap_or_default();
        format!(
            "  #{} {} {}: {}{}{}",
            self.index, self.method, self.endpoint, self.outcome, status, finding
        )
    }
}

pub(crate) fn report_body(body: &str, full: bool) -> Cow<'_, str> {
    const LIMIT: usize = 1024;
    if full || body.len() <= LIMIT {
        return Cow::Borrowed(body);
    }
    let mut end = LIMIT;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!(
        "{}\n... ({} more bytes not shown)",
        &body[..end],
        body.len() - end
    ))
}

pub(crate) fn write_report(
    format: OutputFormat,
    human: &str,
    report: &impl Serialize,
) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    match format {
        OutputFormat::HumanReadable => writeln!(stdout, "{human}")?,
        OutputFormat::Json => {
            serde_json::to_writer(&mut stdout, report)?;
            writeln!(stdout)?;
        }
    }
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_result_omits_query_and_fragment() {
        let result = RequestResult::new(
            0,
            "GET",
            "/items?token=secret#fragment",
            "completed",
            Some(200),
        );
        assert_eq!(result.endpoint, "/items");
        assert!(!result.human().contains("secret"));
    }
}
