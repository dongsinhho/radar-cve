//! The scanner can block in filesystem or HTTP calls. A single, short-lived
//! worker keeps the elapsed time visible without changing the scan order.
use std::{
    io::{self, IsTerminal, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Default, Clone, Copy)]
enum Phase {
    #[default]
    Discovery,
    Waiting(&'static str),
    Known(&'static str, usize, usize),
    Stop,
}

impl Phase {
    fn line(self, dirs: usize, tick: usize, seconds: u64, width: usize) -> String {
        let spinner = ['|', '/', '-', '\\'][tick % 4];
        let text = match self {
            Self::Discovery => format!("Scanning  {dirs} dirs"),
            Self::Waiting(label) => {
                let position = 9usize.abs_diff(tick % 18);
                let pulse = if width >= 48 {
                    format!(" [{}#{}]", "-".repeat(position), "-".repeat(9 - position))
                } else {
                    String::new()
                };
                format!("{label}{pulse}")
            }
            Self::Known(label, done, total) => {
                let percent = done * 100 / total;
                let bar = if width >= 58 {
                    format!(
                        " [{}{}]",
                        "#".repeat(percent / 10),
                        "-".repeat(10 - percent / 10)
                    )
                } else {
                    String::new()
                };
                format!("{label}{bar} {percent:>3}%  {done}/{total}")
            }
            Self::Stop => return String::new(),
        };
        super::shorten(
            &format!("{spinner} {text}  {seconds}s"),
            width.saturating_sub(1),
        )
    }
}

#[derive(Default)]
pub(crate) struct Progress {
    phase: Arc<Mutex<Phase>>,
    worker: Option<JoinHandle<()>>,
}

impl Progress {
    pub(crate) fn start(json: bool, dirs: Arc<AtomicUsize>) -> Self {
        let mut progress = Self::default();
        if json
            || !io::stderr().is_terminal()
            || !io::stdout().is_terminal()
            || super::plain_terminal()
        {
            return progress;
        }
        let phase = progress.phase.clone();
        progress.worker = thread::Builder::new()
            .name("progress".into())
            .spawn(move || {
                let start = Instant::now();
                let mut tick = 0;
                let mut previous = 0;
                loop {
                    thread::park_timeout(Duration::from_millis(if tick == 0 { 300 } else { 120 }));
                    let state = *phase.lock().unwrap();
                    if matches!(state, Phase::Stop) {
                        if previous > 0 {
                            let _ = write!(io::stderr(), "\r{:previous$}\r", "");
                        }
                        return;
                    }
                    let line = state.line(
                        dirs.load(Ordering::Relaxed),
                        tick,
                        start.elapsed().as_secs(),
                        super::dimensions().0,
                    );
                    let _ = write!(io::stderr(), "\r{line:previous$}\r");
                    previous = line.len();
                    tick += 1;
                }
            })
            .ok();
        progress
    }

    pub(crate) fn waiting(&self, label: &'static str) {
        if self.worker.is_some() {
            *self.phase.lock().unwrap() = Phase::Waiting(label);
        }
    }

    pub(crate) fn update(&self, label: &'static str, done: usize, total: usize) {
        if self.worker.is_some() && total > 0 {
            *self.phase.lock().unwrap() = Phase::Known(label, done.min(total), total);
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            *self.phase.lock().unwrap() = Phase::Stop;
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

#[test]
fn percentages_are_phase_local_and_discovery_has_no_fake_total() {
    let line = Phase::Discovery.line(123, 0, 2, 80);
    assert!(line.contains("123 dirs") && !line.contains('%'));
    let waiting = Phase::Waiting("OSV");
    assert_ne!(waiting.line(0, 0, 2, 80), waiting.line(0, 4, 2, 80));
    assert!(!waiting.line(0, 0, 2, 80).contains('%'));
    let phase = Phase::Known("OSV", 15, 20);
    assert!(phase.line(0, 0, 3, 80).contains("[#######---]  75%  15/20"));
    let narrow = phase.line(0, 0, 3, 32);
    assert!(narrow.contains("75%") && narrow.len() < 32);
}
