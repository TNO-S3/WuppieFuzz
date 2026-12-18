use log::LevelFilter;
use tracing_subscriber::{EnvFilter, fmt};

use crate::configuration::LogFormat;

fn filter(level: LevelFilter, rust_log: Option<&str>) -> EnvFilter {
    let level = level.to_string().to_lowercase();
    let directives = match rust_log {
        Some(value) if !value.is_empty() => format!("{value},{level}"),
        _ => level,
    };
    EnvFilter::new(directives)
}

pub(crate) fn init(format: LogFormat, level: LevelFilter) {
    let rust_log = std::env::var("RUST_LOG").ok();
    let filter = filter(level, rust_log.as_deref());
    match format {
        LogFormat::Human => fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init(),
        LogFormat::Json => fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .json()
            .init(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    use super::*;

    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_events_preserve_field_types_and_escape_values() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = fmt()
            .with_writer(move || Capture(Arc::clone(&writer)))
            .with_env_filter(filter(LevelFilter::Info, None))
            .json()
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                count = 42_u64,
                reason = "a \"quoted\"\nvalue",
                enabled = true,
                "Campaign progress"
            );
            tracing::debug!("Filtered event");
        });

        let bytes = output.lock().unwrap();
        let event: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["message"], "Campaign progress");
        assert_eq!(event["fields"]["count"], 42);
        assert_eq!(event["fields"]["reason"], "a \"quoted\"\nvalue");
        assert_eq!(event["fields"]["enabled"], true);
    }

    #[test]
    fn rust_log_target_directives_survive_the_configured_global_level() {
        let filter = filter(LevelFilter::Warn, Some("info,dependency=debug"));
        let directives = filter.to_string();
        assert!(directives.contains("dependency=debug"));
        assert!(directives.contains("warn"));
        assert!(!directives.split(',').any(|directive| directive == "info"));
    }

    #[test]
    fn subscriber_bridges_log_records_to_stderr() {
        const CHILD: &str = "WUPPIEFUZZ_TEST_LOG_BRIDGE";
        if std::env::var_os(CHILD).is_some() {
            init(LogFormat::Json, LevelFilter::Info);
            log::info!(target: "dependency", "Dependency event");
            log::debug!(target: "dependency", "Filtered event");
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logging::tests::subscriber_bridges_log_records_to_stderr",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        assert!(output.status.success());
        let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(event["target"], "dependency");
        assert_eq!(event["fields"]["message"], "Dependency event");
    }
}
