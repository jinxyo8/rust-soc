//! Notices a WAL backlog that keeps growing.
//!
//! A backlog above the limit is plain to see; one that grows slowly, run
//! after run, means the store cannot keep up and events will wait longer and
//! longer before rules see them. The health endpoint reports both.

use std::collections::VecDeque;
use std::time::Duration;

/// How often the backlog is sampled.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(30);
/// Samples in the window: five minutes.
pub const WINDOW: usize = 10;
/// Growth over the window that counts; a few events of jitter do not.
pub const MIN_GROWTH: u64 = 1_000;

#[derive(Debug, Default)]
pub struct BacklogWatch {
    samples: VecDeque<u64>,
}

impl BacklogWatch {
    pub fn push(&mut self, backlog: u64) {
        if self.samples.len() == WINDOW {
            self.samples.pop_front();
        }
        self.samples.push_back(backlog);
    }

    /// The growth over the whole window when the backlog never went down in
    /// it and grew by at least [`MIN_GROWTH`].
    pub fn growing(&self) -> Option<u64> {
        if self.samples.len() < WINDOW {
            return None;
        }
        let never_down = self
            .samples
            .iter()
            .zip(self.samples.iter().skip(1))
            .all(|(a, b)| b >= a);
        let first = *self.samples.front()?;
        let last = *self.samples.back()?;
        (never_down && last >= first + MIN_GROWTH).then(|| last - first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steady_growth_over_the_window_is_reported() {
        let mut w = BacklogWatch::default();
        for i in 0..WINDOW as u64 - 1 {
            w.push(i * 500);
            assert_eq!(w.growing(), None, "not a full window yet");
        }
        w.push((WINDOW as u64 - 1) * 500);
        assert_eq!(w.growing(), Some(4_500));
    }

    #[test]
    fn a_backlog_that_drains_or_jitters_is_not() {
        let mut w = BacklogWatch::default();
        for i in 0..WINDOW as u64 {
            w.push(if i == 5 { 100 } else { 1_000 + i * 500 });
        }
        assert_eq!(w.growing(), None, "it went down once");
        let mut w = BacklogWatch::default();
        for i in 0..WINDOW as u64 {
            w.push(i * 10);
        }
        assert_eq!(w.growing(), None, "too little growth");
    }
}
