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
use unicode_truncate::{Alignment, UnicodeTruncateStr};

const MAX_RECENT_LOGS: usize = 8;
const MAX_WARNINGS: usize = 10;
const MIN_REDRAW_INTERVAL: Duration = Duration::from_millis(100);

/// Statistics shown in the statistics table.
#[allow(missing_docs)]
#[derive(Default, Clone)]
pub struct Stats {
    pub run_time: String,
    pub corpus: u64,
    pub server_error_sequences: String,
    pub validation_error_sequences: String,
    pub timed_out_sequences: String,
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
    target: String,
    seq_lines: usize,
}

static STATE: Mutex<State> = Mutex::new(State {
    stats: Stats {
        run_time: String::new(),
        corpus: 0,
        server_error_sequences: String::new(),
        validation_error_sequences: String::new(),
        timed_out_sequences: String::new(),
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
    target: String::new(),
    seq_lines: 0,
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

/// Sets the name and version of the API under test, shown in the header.
pub fn set_target(title: &str, version: &str) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.target = format!("{title} {version}");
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

/// Fits `text` into exactly `width` columns, truncating or padding with spaces.
fn fit(text: &str, width: usize) -> String {
    let single_line = text.replace(['\n', '\r'], " ");
    let (truncated, _) = single_line.unicode_truncate(width);
    truncated
        .unicode_pad(width, Alignment::Left, true)
        .into_owned()
}

/// A horizontal border with titled segments, e.g. `├─ title ──┬─ other ──┤`.
/// `cuts` lists the inner widths of the segments with their titles; segments are joined by
/// `mid`, which differs per border so the vertical lines connect properly.
fn border(left: char, mid: &[char], right: char, segments: &[(usize, &str)]) -> String {
    let mut out = String::from(left);
    for (idx, (width, title)) in segments.iter().enumerate() {
        if idx > 0 {
            out.push(mid[idx - 1]);
        }
        let label = if title.is_empty() {
            String::new()
        } else {
            format!(" {title} ")
        };
        let label = fit(
            &label,
            (*width).saturating_sub(1).min(label.chars().count()),
        );
        out.push('─');
        out.push_str(&label);
        let used = 1 + label.chars().count();
        out.extend(std::iter::repeat_n('─', width.saturating_sub(used)));
    }
    out.push(right);
    out
}

/// Greedy word wrap on spaces; words longer than `width` are split.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let mut word: Vec<char> = word.chars().collect();
        while word.len() > width {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            lines.push(word.drain(..width).collect());
        }
        let word: String = word.into_iter().collect();
        if current.is_empty() {
            current = word;
        } else if current.chars().count() + 1 + word.chars().count() <= width {
            current.push(' ');
            current.push_str(&word);
        } else {
            lines.push(std::mem::replace(&mut current, word));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Inserts thousands separators in the integer part of a numeric string; other text is
/// returned unchanged.
fn group_digits(text: &str) -> String {
    let (int_part, frac) = match text.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (text, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return text.to_string();
    }
    let mut out = String::new();
    for (i, c) in int_part.chars().enumerate() {
        if i > 0 && (int_part.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if let Some(f) = frac {
        out.push('.');
        out.push_str(f);
    }
    out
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

    let is_tty = std::io::stdout().is_terminal();
    let paint = |code: &str, text: String| {
        if is_tty {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text
        }
    };

    let total = terminal_width();
    // total = │ left │ right │  -> three vertical lines
    let left_w = (total - 3) / 2;
    let right_w = total - 3 - left_w;
    let full_w = total - 2;
    let s = &state.stats;

    let bar = |c: &str| paint("36", c.to_string());
    // Colours the label (before the first ':') and the value of a cell.
    let cell = |text: String, width: usize| {
        let fitted = fit(&text, width);
        match fitted.split_once(':') {
            Some((label, value)) => format!(
                "{}:{}",
                paint("32", label.to_string()),
                paint("1;37", value.to_string())
            ),
            None => fitted,
        }
    };
    let two_cols = |l: String, r: String| {
        format!(
            "{}{}{}{}{}",
            bar("│"),
            cell(l, left_w),
            bar("│"),
            cell(r, right_w),
            bar("│")
        )
    };
    let one_col = |l: &str| format!("{}{}{}", bar("│"), fit(l, full_w), bar("│"));

    let mut lines: Vec<String> = Vec::new();
    lines.push(border(
        '┌',
        &['┬'],
        '┐',
        &[(left_w, "process timing"), (right_w, "overall results")],
    ));
    lines.push(two_cols(
        format!(" run time      : {}", s.run_time),
        format!(
            " corpus size        : {}",
            group_digits(&s.corpus.to_string())
        ),
    ));
    lines.push(two_cols(
        format!(" last event    : {}", s.last_event),
        format!(
            " server errors      : {}",
            group_digits(&s.server_error_sequences.to_string())
        ),
    ));
    lines.push(two_cols(
        String::new(),
        format!(
            " validation errors  : {}",
            group_digits(&s.validation_error_sequences.to_string())
        ),
    ));
    lines.push(two_cols(
        String::new(),
        format!(
            " timeouts           : {}",
            group_digits(&s.timed_out_sequences.to_string())
        ),
    ));
    lines.push(border(
        '├',
        &['┼'],
        '┤',
        &[(left_w, "throughput"), (right_w, "coverage")],
    ));
    lines.push(two_cols(
        format!(" requests      : {}", group_digits(&s.requests.to_string())),
        format!(" code coverage      : {}", s.coverage),
    ));
    lines.push(two_cols(
        format!(
            " requests/sec  : {}",
            group_digits(&s.requests_per_sec.to_string())
        ),
        format!(" endpoint coverage  : {}", s.endpoint_coverage),
    ));
    lines.push(two_cols(
        format!(
            " sequences     : {}",
            group_digits(&s.sequences.to_string())
        ),
        String::new(),
    ));
    lines.push(two_cols(
        format!(
            " sequences/sec : {}",
            group_digits(&s.sequences_per_sec.to_string())
        ),
        String::new(),
    ));
    lines.push(border(
        '├',
        &['┴'],
        '┤',
        &[(left_w, "current sequence"), (right_w, "")],
    ));
    // The sequence can be long: wrap it in full over as many lines as needed. The line count
    // never shrinks, so the rest of the screen does not jump around.
    let mut chunks = wrap_words(&s.current_sequence, full_w.saturating_sub(1).max(1));
    state.seq_lines = state.seq_lines.max(chunks.len()).max(1);
    chunks.resize(state.seq_lines, String::new());
    for chunk in chunks {
        lines.push(one_col(&format!(" {chunk}")));
    }
    lines.push(border('├', &[], '┤', &[(full_w, "warnings")]));
    let skipped = state.warnings.len().saturating_sub(MAX_WARNINGS);
    if state.warnings.is_empty() {
        lines.push(format!(
            "{}{}{}",
            bar("│"),
            paint("32", fit(" none", full_w)),
            bar("│")
        ));
    }
    for (level, msg, count) in state.warnings.iter().skip(skipped) {
        let code = if *level == Level::Error {
            "1;31"
        } else {
            "1;33"
        };
        let text = paint(code, fit(&format!(" [{level}] {msg} (x{count})"), full_w));
        lines.push(format!("{}{}{}", bar("│"), text, bar("│")));
    }
    lines.push(border('├', &[], '┤', &[(full_w, "recent log")]));
    for _ in state.recent.len()..MAX_RECENT_LOGS {
        lines.push(one_col(""));
    }
    for l in &state.recent {
        lines.push(one_col(&format!(" {l}")));
    }
    let version = format!(
        " WuppieFuzz {} ",
        crate::wuppie_version::get_wuppie_version()
    );
    let version = fit(&version, full_w).trim_end().to_string();
    let dashes = full_w.saturating_sub(version.chars().count() + 1);
    lines.push(format!("└{}{version}─┘", "─".repeat(dashes)));

    let title = paint(
        "1;36",
        format!(
            "{:^total$}",
            if state.target.is_empty() {
                "WuppieFuzz | Target: unknown".to_string()
            } else {
                format!("WuppieFuzz | Target: {}", state.target)
            }
        ),
    );
    let mut out = String::new();
    if is_tty {
        out.push_str("\x1b[H\x1b[J");
    }
    out.push_str(&title);
    out.push('\n');
    for line in lines {
        let line = if line.starts_with('\x1b') || !is_tty {
            line
        } else {
            paint("36", line)
        };
        out.push_str(&line);
        out.push('\n');
    }
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
}
