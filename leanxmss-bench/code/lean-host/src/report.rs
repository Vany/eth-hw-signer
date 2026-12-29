//! The transcript, the statistics and the report. A loopback run marks every line of its report.
use lean_core::{BeginCycles, FinishCycles};
use std::fmt::Display;
use std::io::Write;
use std::time::Instant;

/// Cycles to ms at `hz`.
pub fn ms(cycles: u32, hz: u64) -> f64 {
    f64::from(cycles) * 1000.0 / hz as f64
}

/// min, median, max of `values`; `None` when empty.
pub fn min_median_max(mut values: Vec<f64>) -> Option<(f64, f64, f64)> {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    if n == 0 {
        return None;
    }
    let median = if n % 2 == 1 { values[n / 2] } else { (values[n / 2 - 1] + values[n / 2]) / 2.0 };
    Some((values[0], median, values[n - 1]))
}

/// Every timing of one signature.
#[derive(Clone)]
pub struct Sample {
    pub begin: BeginCycles,
    pub finish: FinishCycles,
    /// The host's counter search, wall.
    pub search_ms: f64,
    /// From sending BEGIN to having FINISH's reply; the checks come after.
    pub wall_ms: f64,
    /// Keccak-f calls of the search: computed, whole batches.
    pub trials: usize,
    /// The board's ms at BEGIN, from its own clock.
    pub board_ms: u32,
    /// The host's instant at BEGIN's reply.
    pub at: Instant,
}

impl Sample {
    fn measures(&self, hz: u64) -> Vec<(&'static str, f64)> {
        let b = &self.begin;
        let f = &self.finish;
        let board = |cycles: u32| ms(cycles, hz);
        let mut v = vec![
            ("board begin: climb", board(b.climb)),
            ("board begin: commit 1", board(b.commit1)),
            ("board begin: R0 (2 paths)", board(b.r0)),
            ("board begin: commit 2", board(b.commit2)),
            ("board begin: total", board(b.total)),
            ("host search", self.search_ms),
            ("board finish: check", board(f.check)),
            ("board finish: commit 3", board(f.commit3)),
            ("board finish: recheck", board(f.recheck)),
            ("board finish: starts", board(f.starts)),
            ("board finish: steps", board(f.steps)),
            ("board finish: self-check", board(f.selfcheck)),
            ("board finish: total", board(f.total)),
        ];
        let both = board(b.total) + board(f.total);
        v.push(("usb = wall - board - search", self.wall_ms - both - self.search_ms));
        v.push(("whole signature (wall)", self.wall_ms));
        v
    }
}

/// The transcript: a `SOURCE` line, then one `SIG` line per signature, written from the board's raw bytes before
/// anything is compared with them. The expected bytes never reach it.
pub struct Transcript {
    file: std::fs::File,
}

impl Transcript {
    pub fn create(path: &std::path::Path, source: &str) -> std::io::Result<Self> {
        let mut file = std::fs::File::create(path)?;
        writeln!(file, "SOURCE {source}")?;
        Ok(Self { file })
    }

    pub fn sig(&mut self, leaf: u32, message: &[u8], signature: &[u8]) -> std::io::Result<()> {
        writeln!(self.file, "{}", sig_line(leaf, message, signature))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `SIG <leaf> <message hex> <signature hex>`, the test data's line.
pub fn sig_line(leaf: u32, message: &[u8], signature: &[u8]) -> String {
    format!("SIG {leaf} {} {}", hex(message), hex(signature))
}

/// The report's lines; a loopback run marks each one.
#[derive(Default)]
pub struct Report {
    pub loopback: bool,
    /// The board's USB serial and the name written in its place: a serial identifies one chip.
    pub alias: Option<(String, String)>,
    lines: Vec<String>,
}

impl Report {
    pub fn line(&mut self, text: impl Display) {
        let text = text.to_string();
        self.lines.push(match &self.alias {
            Some((serial, name)) => text.replace(serial, name),
            None => text,
        });
    }

    pub fn text(&self) -> String {
        let mark = |line: &String| {
            if self.loopback { format!("LOOPBACK, not a measurement | {line}") } else { line.clone() }
        };
        let mut text = self.lines.iter().map(mark).collect::<Vec<_>>().join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        text
    }

    /// One table: min, median, max in ms of every measure over `samples`, then the host search's Keccak-f calls,
    /// computed (whole batches), not counted.
    pub fn phase(&mut self, title: &str, samples: &[Sample], hz: u64) {
        let count = match samples.len() {
            1 => "1 signature".to_string(),
            n => format!("{n} signatures"),
        };
        self.line(format!("{title}: {count}"));
        if samples.is_empty() {
            return;
        }
        let rows: Vec<Vec<f64>> =
            samples.iter().map(|s| s.measures(hz).into_iter().map(|(_, v)| v).collect()).collect();
        for (i, (name, _)) in samples[0].measures(hz).iter().enumerate() {
            let (min, median, max) = min_median_max(rows.iter().map(|row| row[i]).collect()).expect("not empty");
            self.line(format!("  {name:<30} min {min:9.3}  median {median:9.3}  max {max:9.3}  ms"));
        }
        let trials = samples.iter().map(|s| s.trials as f64).collect();
        let (min, median, max) = min_median_max(trials).expect("not empty");
        self.line(format!(
            "  host search keccak-f (computed, not counted)  min {min:.0}  median {median:.0}  max {max:.0}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::testdata;

    #[test]
    fn min_median_max_of_small_sets() {
        assert_eq!(min_median_max(vec![]), None);
        assert_eq!(min_median_max(vec![3.0, 1.0, 2.0]), Some((1.0, 2.0, 3.0)));
        assert_eq!(min_median_max(vec![4.0, 1.0, 3.0, 2.0]), Some((1.0, 2.5, 4.0)));
        assert_eq!(min_median_max(vec![7.5]), Some((7.5, 7.5, 7.5)));
        assert_eq!(ms(160_000, 160_000_000), 1.0);
        assert_eq!(ms(1_600_000, 160_000_000), 10.0);
        assert_eq!(ms(105, 160_000_000), 0.000_656_25);
    }

    #[test]
    fn sig_lines_are_the_testdata_lines() {
        let text = include_str!("../../lean-core/testdata/vectors.txt");
        for (vector, line) in testdata::vectors().iter().zip(text.lines()) {
            assert_eq!(sig_line(vector.leaf, &vector.message, &vector.signature), line);
        }
        assert_eq!(hex(&[0, 1, 254, 255]), "0001feff");
    }

    #[test]
    fn a_loopback_report_marks_every_line() {
        let mut report = Report { loopback: true, ..Default::default() };
        report.line("one");
        report.line(String::new());
        report.line(format!("{}", 2));
        assert_eq!(
            report.text(),
            "LOOPBACK, not a measurement | one\nLOOPBACK, not a measurement | \nLOOPBACK, not a measurement | 2\n"
        );
        assert_eq!(Report::default().text(), "");
    }

    #[test]
    fn a_serial_never_reaches_the_report() {
        let mut report = Report { alias: Some(("0123ABCD".into(), "board-1".into())), ..Default::default() };
        report.line("port: /dev/cu.usbmodem0123ABCD1   serial=0123ABCD");
        assert_eq!(report.text(), "port: /dev/cu.usbmodemboard-11   serial=board-1\n");
    }

    #[test]
    fn a_phase_table_lists_every_measure() {
        let sample = Sample {
            begin: BeginCycles { climb: 1, commit1: 2, r0: 3, commit2: 4, total: 10 },
            finish: FinishCycles { check: 1, commit3: 2, recheck: 3, starts: 4, steps: 5, selfcheck: 6, total: 21 },
            search_ms: 5.0,
            wall_ms: 100.0,
            trials: 128,
            board_ms: 7,
            at: Instant::now(),
        };
        let measures = sample.measures(1_000);
        assert_eq!(measures.len(), 15);
        assert_eq!(measures.last().map(|(n, _)| *n), Some("whole signature (wall)"));
        let board = [1.0, 2.0, 3.0, 4.0, 10.0, 5.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 21.0];
        assert_eq!(measures[..13].iter().map(|m| m.1).collect::<Vec<_>>(), board);
        assert_eq!(measures[13].1, 100.0 - 31.0 - 5.0);
        assert_eq!(measures[14].1, 100.0);
        let mut report = Report::default();
        report.phase("phase (x)", &[sample], 1_000);
        report.phase("phase (empty)", &[], 1_000);
        let text = report.text();
        assert!(text.contains("phase (x): 1 signature\n  board begin: climb"), "{text}");
        assert!(text.contains("  whole signature (wall)         min   100.000  median   100.000  max   100.000  ms\n"), "{text}");
        assert!(text.contains("host search keccak-f (computed, not counted)  min 128  median 128  max 128\nphase (empty): 0 signatures\n"), "{text}");
    }
}
