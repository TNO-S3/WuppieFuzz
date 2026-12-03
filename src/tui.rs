//! AFL++-like terminal UI. Instead of scrolling log lines, a single non-scrolling
//! screen is redrawn with fuzzing statistics, persistent warnings (deduplicated, with
//! occurrence counts) and the most recent log messages.

use std::{
    collections::VecDeque,
    io::{IsTerminal, Write},
    sync::Mutex,
    time::{Duration, Instant},
};

use log::{Level, LevelFilter, Log, Metadata, Record};
use unicode_truncate::UnicodeTruncateStr;

const MAX_RECENT_LOGS: usize = 8;
const MAX_WARNINGS: usize = 10;
const MIN_REDRAW_INTERVAL: Duration = Duration::from_millis(100);

/// Statistics shown in the statistics table.
#[allow(missing_docs)]
#[derive(Default, Clone)]
pub struct Stats {
    pub run_time: String,
    pub corpus: u64,
    pub objectives: u64,
    pub observed_crashes: u64,
    pub sequences: String,
    pub sequences_per_sec: String,
    pub requests: String,
    pub requests_per_sec: String,
    pub coverage: String,
    pub endpoint_coverage: String,
    pub current_sequence: String,
    pub last_event: String,
}

#[derive(Default)]
struct State {
    stats: Stats,
    warnings: Vec<(Level, String, u64)>,
    recent: VecDeque<String>,
    last_draw: Option<Instant>,
    started: bool,
}

static STATE: Mutex<State> = Mutex::new(State {
    stats: Stats {
        run_time: String::new(),
        corpus: 0,
        objectives: 0,
        observed_crashes: 0,
        sequences: String::new(),
        sequences_per_sec: String::new(),
        requests: String::new(),
        requests_per_sec: String::new(),
        coverage: String::new(),
        endpoint_coverage: String::new(),
        current_sequence: String::new(),
        last_event: String::new(),
    },
    warnings: Vec::new(),
    recent: VecDeque::new(),
    last_draw: None,
    started: false,
});

/// Logger that feeds the TUI instead of printing to the terminal.
struct TuiLogger {
    level: LevelFilter,
}

impl Log for TuiLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let msg = record.args().to_string();
        let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if record.level() <= Level::Warn {
            match state
                .warnings
                .iter_mut()
                .find(|(l, m, _)| *l == record.level() && *m == msg)
            {
                Some((_, _, count)) => *count += 1,
                None => state.warnings.push((record.level(), msg.clone(), 1)),
            }
        }
        if state.recent.len() == MAX_RECENT_LOGS {
            state.recent.pop_front();
        }
        state
            .recent
            .push_back(format!("[{}] {}", record.level(), msg));
        draw(&mut state, false);
    }

    fn flush(&self) {}
}

/// Installs the TUI logger as the global logger.
pub fn init(level: LevelFilter) -> Result<(), log::SetLoggerError> {
    log::set_boxed_logger(Box::new(TuiLogger { level }))?;
    log::set_max_level(level);
    Ok(())
}

/// Updates the displayed statistics and redraws the screen.
pub fn update(stats: Stats) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.stats = stats;
    draw(&mut state, true);
}

/// Prints all collected warnings below the final screen, so they stay in the terminal
/// scrollback after the fuzzer finishes.
pub fn finish() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if !state.started {
        return;
    }
    draw(&mut state, true);
    println!();
}

fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(120)
        .max(40)
}

fn draw(state: &mut State, force: bool) {
    let now = Instant::now();
    if !force
        && state
            .last_draw
            .is_some_and(|t| now.duration_since(t) < MIN_REDRAW_INTERVAL)
    {
        return;
    }
    state.last_draw = Some(now);
    state.started = true;

    let width = terminal_width();
    let s = &state.stats;
    let mut lines: Vec<String> = vec![
        format!("{:=^width$}", " WuppieFuzz "),
        format!(
            " run time : {:<24} last event : {}",
            s.run_time, s.last_event
        ),
        format!("{:-^width$}", " overall results "),
        format!(
            " corpus size       : {:<14} requests          : {}",
            s.corpus, s.requests
        ),
        format!(
            " objectives        : {:<14} requests/sec      : {}",
            s.objectives, s.requests_per_sec
        ),
        format!(
            " observed crashes  : {:<14} sequences         : {}",
            s.observed_crashes, s.sequences
        ),
        format!(
            " code coverage     : {:<14} sequences/sec     : {}",
            s.coverage, s.sequences_per_sec
        ),
        format!(" endpoint coverage : {}", s.endpoint_coverage),
        format!(" current sequence  : {}", s.current_sequence),
        format!("{:-^width$}", " warnings "),
    ];
    if state.warnings.is_empty() {
        lines.push(" none".to_string());
    }
    let skipped = state.warnings.len().saturating_sub(MAX_WARNINGS);
    for (level, msg, count) in state.warnings.iter().skip(skipped) {
        lines.push(format!(" [{level}] {msg} (x{count})"));
    }
    lines.push(format!("{:-^width$}", " recent log "));
    lines.extend(state.recent.iter().map(|l| format!(" {l}")));

    let mut out = String::new();
    if std::io::stdout().is_terminal() {
        out.push_str("\x1b[H\x1b[J");
    }
    for line in lines {
        let single_line = line.replace(['\n', '\r'], " ");
        let (truncated, _) = single_line.unicode_truncate(width);
        out.push_str(truncated);
        out.push('\n');
    }
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
}
