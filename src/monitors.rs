//! Coverage monitor for Wuppiefuzz. It defines how statistics are printed to the terminal
//! while fuzzing, and tracks the time consumed.

use std::{
    borrow::Cow,
    fmt,
    io::Write,
    time::{Duration, Instant},
};

use libafl::{
    alloc::fmt::Debug,
    events::SimpleEventManager,
    monitors::{
        Monitor,
        stats::{AggregatorOps, ClientStats, ClientStatsManager, UserStats, UserStatsValue},
    },
};
use libafl_bolts::{ClientId, Error, format_duration};
use serde_json::json;

use crate::{
    configuration::OutputFormat,
    executor::{CampaignStopReason, ExecutionCounts},
    state::CRASHES_DIR,
    types::EventManagerType,
};

pub(crate) struct PhaseSummary {
    duration: Duration,
    counts: ExecutionCounts,
}

fn format_summary_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds == 0 && !duration.is_zero() {
        if duration < Duration::from_millis(1) {
            return "<0.001s".to_string();
        }
        return format!("{:.3}s", duration.as_secs_f64());
    }

    let days = seconds / 86_400;
    let hours = (seconds / 3_600) % 24;
    let minutes = (seconds / 60) % 60;
    let seconds = seconds % 60;
    if days > 0 {
        format!("{days}d {hours}h {minutes}m {seconds}s")
    } else if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

impl PhaseSummary {
    pub(crate) fn new(duration: Duration, start: ExecutionCounts, end: ExecutionCounts) -> Self {
        Self {
            duration,
            counts: ExecutionCounts {
                sequences: end.sequences - start.sequences,
                requests: end.requests - start.requests,
            },
        }
    }

    fn combined(&self, other: &Self) -> Self {
        Self {
            duration: self.duration + other.duration,
            counts: ExecutionCounts {
                sequences: self.counts.sequences + other.counts.sequences,
                requests: self.counts.requests + other.counts.requests,
            },
        }
    }

    fn format(&self, phase: &str) -> String {
        let seconds = self.duration.as_secs_f64();
        let rates = if seconds == 0.0 {
            "avg seq/sec: n/a, avg req/sec: n/a".to_string()
        } else {
            format!(
                "avg seq/sec: {:.1}, avg req/sec: {:.1}",
                self.counts.sequences as f64 / seconds,
                self.counts.requests as f64 / seconds
            )
        };
        format!(
            "{phase}: time: {}, executed sequences: {}, requests: {}, {rates}",
            format_summary_duration(self.duration),
            self.counts.sequences,
            self.counts.requests,
        )
    }
}

pub(crate) fn write_campaign_report(
    writer: &mut impl Write,
    format: OutputFormat,
    minimization: &PhaseSummary,
    fuzzing: &PhaseSummary,
    findings: u64,
    stop_reason: CampaignStopReason,
) -> anyhow::Result<()> {
    let total = minimization.combined(fuzzing);
    let reason = stop_reason.as_str();
    match format {
        OutputFormat::HumanReadable => {
            writeln!(writer, "Fuzzing campaign report")?;
            writeln!(writer, "Stop reason: {reason}")?;
            writeln!(writer, "Findings observed: {findings}")?;
            writeln!(writer, "Reproducer directory: {CRASHES_DIR}")?;
            writeln!(writer, "{}", minimization.format("corpus minimization"))?;
            writeln!(writer, "{}", fuzzing.format("fuzzing"))?;
            writeln!(writer, "{}", total.format("total measured phases"))?;
        }
        OutputFormat::Json => {
            let phase = |summary: &PhaseSummary| {
                json!({
                    "duration_seconds": summary.duration.as_secs_f64(),
                    "sequences": summary.counts.sequences,
                    "requests": summary.counts.requests,
                })
            };
            serde_json::to_writer(
                &mut *writer,
                &json!({
                    "version": 1,
                    "stop_reason": reason,
                    "findings_observed": findings,
                    "reproducer_directory": CRASHES_DIR,
                    "corpus_minimization": phase(minimization),
                    "fuzzing": phase(fuzzing),
                    "total": phase(&total),
                }),
            )?;
            writeln!(writer)?;
        }
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod phase_summary_tests {
    use super::*;

    #[test]
    fn phase_and_combined_rates_use_matching_counts_and_durations() {
        let start = ExecutionCounts {
            sequences: 10,
            requests: 20,
        };
        let after_minimization = ExecutionCounts {
            sequences: 14,
            requests: 26,
        };
        let end = ExecutionCounts {
            sequences: 34,
            requests: 56,
        };
        let minimization = PhaseSummary::new(Duration::from_secs(2), start, after_minimization);
        let fuzzing = PhaseSummary::new(Duration::from_secs(4), after_minimization, end);

        assert!(minimization.format("minimization").contains(
            "time: 2s, executed sequences: 4, requests: 6, avg seq/sec: 2.0, avg req/sec: 3.0"
        ));
        assert!(fuzzing.format("fuzzing").contains(
            "time: 4s, executed sequences: 20, requests: 30, avg seq/sec: 5.0, avg req/sec: 7.5"
        ));
        assert!(minimization.combined(&fuzzing).format("total").contains(
            "time: 6s, executed sequences: 24, requests: 36, avg seq/sec: 4.0, avg req/sec: 6.0"
        ));
    }

    #[test]
    fn durations_omit_leading_zero_units_but_keep_lower_units() {
        for (duration, expected) in [
            (Duration::ZERO, "0s"),
            (Duration::from_nanos(1), "<0.001s"),
            (Duration::from_millis(25), "0.025s"),
            (Duration::from_secs(59), "59s"),
            (Duration::from_secs(60), "1m 0s"),
            (Duration::from_secs(720), "12m 0s"),
            (Duration::from_secs(3_600), "1h 0m 0s"),
            (Duration::from_secs(86_400), "1d 0h 0m 0s"),
            (Duration::from_secs(95_696), "1d 2h 34m 56s"),
        ] {
            assert_eq!(format_summary_duration(duration), expected);
        }
    }

    #[test]
    fn zero_duration_rates_are_unavailable() {
        let summary = PhaseSummary::new(
            Duration::ZERO,
            ExecutionCounts::default(),
            ExecutionCounts::default(),
        );
        assert!(
            summary
                .format("empty")
                .contains("avg seq/sec: n/a, avg req/sec: n/a")
        );
    }

    #[test]
    fn campaign_report_is_independent_of_logging() {
        let empty = ExecutionCounts::default();
        let end = ExecutionCounts {
            sequences: 2,
            requests: 3,
        };
        let minimization = PhaseSummary::new(Duration::from_secs(1), empty, end);
        let fuzzing = PhaseSummary::new(Duration::from_secs(2), end, end);
        let mut output = Vec::new();

        write_campaign_report(
            &mut output,
            OutputFormat::HumanReadable,
            &minimization,
            &fuzzing,
            1,
            CampaignStopReason::Timeout,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Stop reason: timeout"));
        assert!(text.contains("Findings observed: 1"));
        assert!(
            text.contains("total measured phases: time: 3s, executed sequences: 2, requests: 3")
        );
    }

    #[test]
    fn json_report_has_structured_counts_and_failure_reason() {
        let empty = ExecutionCounts::default();
        let end = ExecutionCounts {
            sequences: 2,
            requests: 3,
        };
        let minimization = PhaseSummary::new(Duration::from_secs(1), empty, end);
        let fuzzing = PhaseSummary::new(Duration::from_secs(2), end, end);
        let mut output = Vec::new();

        write_campaign_report(
            &mut output,
            OutputFormat::Json,
            &minimization,
            &fuzzing,
            0,
            CampaignStopReason::TransportError,
        )
        .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(report["version"], 1);
        assert_eq!(report["stop_reason"], "transport_error");
        assert_eq!(report["findings_observed"], 0);
        assert_eq!(report["reproducer_directory"], "./crashes");
        assert_eq!(report["total"]["duration_seconds"], 3.0);
        assert_eq!(report["total"]["sequences"], 2);
        assert_eq!(report["total"]["requests"], 3);
    }
}

/// Constructs an event manager
pub fn construct_event_mgr() -> EventManagerType {
    // The Monitor trait define how the fuzzer stats are reported to the user
    let mon = CoverageMonitor::new(Box::new(|event: MonitorEvent| {
        tracing::info!(
            event = event.kind,
            corpus_size = event.corpus_size,
            objectives = event.objectives,
            observed_findings = event.observed_findings,
            elapsed_seconds = event.elapsed_seconds,
            "{}",
            event.message
        );
    }) as Box<dyn FnMut(MonitorEvent)>);

    // The event manager handle the various events generated during the fuzzing loop
    // such as the notification of the addition of a new item to the corpus
    SimpleEventManager::new(mon)
}

/// A monitor notification and its queryable campaign context.
pub struct MonitorEvent {
    /// Human-readable description.
    pub message: String,
    /// LibAFL event kind.
    pub kind: String,
    /// Current corpus size.
    pub corpus_size: u64,
    /// Number of objectives.
    pub objectives: u64,
    /// Number of observed findings.
    pub observed_findings: u64,
    /// Elapsed monitor time.
    pub elapsed_seconds: f64,
}

/// Tracking monitor during fuzzing.
#[derive(Clone)]
pub struct CoverageMonitor<F>
where
    F: FnMut(MonitorEvent),
{
    print_fn: F,
    start_time: Instant,
    client_stats: Vec<ClientStats>,
    observed_crashes: u64,
}

impl<F> Debug for CoverageMonitor<F>
where
    F: FnMut(MonitorEvent),
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimpleMonitor")
            .field("start_time", &self.start_time)
            .field("client_stats", &self.client_stats)
            .finish()
    }
}

impl<F> Monitor for CoverageMonitor<F>
where
    F: FnMut(MonitorEvent),
{
    fn display(
        &mut self,
        client_stats_mgr: &mut ClientStatsManager,
        event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        // `Instant` is monotonic, so it won't go backwards relative to `start_time`.
        let total_time = Instant::now().duration_since(self.start_time);

        let global_stats = client_stats_mgr.global_stats();
        let objective_size = global_stats.objective_size;
        let total_execs = global_stats.total_execs;
        let corpus_size = global_stats.corpus_size;

        let client_stats = &client_stats_mgr.client_stats()[&ClientId(0)];
        if event_msg == "Objective" {
            self.observed_crashes += 1;
            return Ok(());
        }
        let observed_crashes = self.observed_crashes;
        let default_sequences = UserStats::new(UserStatsValue::Number(0), AggregatorOps::None);
        let executed_sequences = Self::seq_stats(client_stats, &default_sequences);

        let output_string = {
            if event_msg == "Testcase" {
                match total_execs {
                    0 => format!("Initial corpus loaded: {corpus_size} inputs"),
                    _ => format!(
                        "Corpus updated: {corpus_size} inputs after {}",
                        format_duration(&total_time),
                    ),
                }
            } else if event_msg == "UserStats" {
                return Ok(());
            } else {
                format!(
                    "{}: run time: {}, corpus: {}, objectives: {}, observed crashes: {}, executed sequences: {}, seq/sec: {}, requests: {}, req/sec: {}, coverage: {}, endpoint coverage: {}, current sequence: {}",
                    event_msg,
                    format_duration(&total_time),
                    corpus_size,
                    objective_size,
                    observed_crashes,
                    executed_sequences,
                    Self::seq_sec_stats(client_stats, total_time.as_secs().try_into().unwrap()),
                    Self::req_stats(
                        client_stats,
                        &UserStats::new(UserStatsValue::Number(0), AggregatorOps::None)
                    ),
                    Self::req_sec_stats(
                        client_stats,
                        &UserStats::new(UserStatsValue::Number(0), AggregatorOps::None),
                        total_time.as_secs().try_into().unwrap()
                    ),
                    Self::cov_stats(
                        client_stats,
                        &UserStats::new(
                            UserStatsValue::String(Cow::Borrowed("unknown")),
                            AggregatorOps::None
                        )
                    ),
                    Self::end_cov_stats(
                        client_stats,
                        &UserStats::new(
                            UserStatsValue::String(Cow::Borrowed("unknown")),
                            AggregatorOps::None
                        )
                    ),
                    Self::current_sequence_stats(
                        client_stats,
                        &UserStats::new(
                            UserStatsValue::String(Cow::Borrowed("unknown")),
                            AggregatorOps::None
                        )
                    ),
                )
            }
        };
        (self.print_fn)(MonitorEvent {
            message: output_string,
            kind: event_msg.to_owned(),
            corpus_size,
            objectives: objective_size,
            observed_findings: observed_crashes,
            elapsed_seconds: total_time.as_secs_f64(),
        });
        Ok(())
    }
}

impl<F> CoverageMonitor<F>
where
    F: FnMut(MonitorEvent),
{
    /// Creates the monitor, using the `current_time` as `start_time`.
    pub fn new(print_fn: F) -> Self {
        Self {
            print_fn,
            start_time: Instant::now(),
            client_stats: vec![],
            observed_crashes: 0,
        }
    }

    /// Creates the monitor with a given `start_time`.
    pub fn with_time(print_fn: F, start_time: Instant) -> Self {
        Self {
            print_fn,
            start_time,
            client_stats: vec![],
            observed_crashes: 0,
        }
    }

    fn req_stats<'a>(client_stats: &'a ClientStats, default: &'a UserStats) -> &'a UserStats {
        client_stats.get_user_stats("requests").unwrap_or(default)
    }

    fn seq_stats<'a>(client_stats: &'a ClientStats, default: &'a UserStats) -> &'a UserStats {
        client_stats.get_user_stats("sequences").unwrap_or(default)
    }

    fn seq_sec_stats(client_stats: &ClientStats, secs: usize) -> UserStats {
        UserStats::new(
            Self::seq_stats(
                client_stats,
                &UserStats::new(UserStatsValue::Number(0), AggregatorOps::None),
            )
            .value()
            .clone()
            .stats_div(secs)
            .expect("Something went wrong"),
            AggregatorOps::None,
        )
    }

    fn req_sec_stats<'a>(
        client_stats: &'a ClientStats,
        default: &'a UserStats,
        secs: usize,
    ) -> UserStats {
        UserStats::new(
            client_stats
                .get_user_stats("requests")
                .unwrap_or(default)
                .value()
                .clone()
                .stats_div(secs)
                .expect("Something went wrong"),
            AggregatorOps::None,
        )
    }

    fn cov_stats<'a>(client_stats: &'a ClientStats, default: &'a UserStats) -> &'a UserStats {
        client_stats
            .get_user_stats("wuppiefuzz_code_coverage")
            .unwrap_or(default)
    }

    fn end_cov_stats<'a>(client_stats: &'a ClientStats, default: &'a UserStats) -> &'a UserStats {
        client_stats
            .get_user_stats("wuppiefuzz_endpoint_coverage")
            .unwrap_or(default)
    }

    fn current_sequence_stats<'a>(
        client_stats: &'a ClientStats,
        default: &'a UserStats,
    ) -> &'a UserStats {
        client_stats
            .get_user_stats("current_sequence")
            .unwrap_or(default)
    }
}
