//! The time zone of a log's own times, where the log does not say it.
//!
//! BSD syslog stamps (`Dec 22 10:00:00`) carry no zone, and many devices
//! write local time. A source's `timezone` option says which; the source
//! runs its parser inside [`within`], and the parsers that meet a time
//! without a zone read it with [`to_utc`]. Without the option such a time
//! is read as UTC.

use std::cell::Cell;

use chrono::{DateTime, Duration, LocalResult, NaiveDateTime, TimeZone as _, Utc};
use vrl::compiler::TimeZone;

/// A zone by its IANA name, such as `Asia/Taipei`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zone(TimeZone);

impl Zone {
    /// `None` when there is no zone of that name. `local` is refused: what it
    /// means depends on where the server runs.
    pub fn parse(name: &str) -> Option<Self> {
        match TimeZone::parse(name) {
            Some(z @ TimeZone::Named(_)) => Some(Self(z)),
            _ => None,
        }
    }

    fn to_utc(self, t: NaiveDateTime) -> DateTime<Utc> {
        let TimeZone::Named(tz) = self.0 else {
            return t.and_utc();
        };
        match tz.from_local_datetime(&t) {
            LocalResult::Single(t) => t.with_timezone(&Utc),
            // The hour that comes twice when clocks go back: the first one.
            LocalResult::Ambiguous(t, _) => t.with_timezone(&Utc),
            // The hour that clocks going forward leave out: the sender did
            // not switch, so what it wrote an hour before still applies.
            LocalResult::None => tz
                .from_local_datetime(&(t - Duration::hours(1)))
                .earliest()
                .map_or(t.and_utc(), |t| t.with_timezone(&Utc) + Duration::hours(1)),
        }
    }
}

thread_local! {
    static ZONE: Cell<Option<Zone>> = const { Cell::new(None) };
}

/// Runs `f`, with times that carry no zone read as times in `zone`.
pub fn within<R>(zone: Option<Zone>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Zone>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ZONE.set(self.0);
        }
    }
    let _restore = Restore(ZONE.replace(zone));
    f()
}

/// The zone [`within`] set, for a VRL program's `parse_timestamp`.
pub(super) fn for_vrl() -> Option<TimeZone> {
    ZONE.get().map(|z| z.0)
}

/// A time without a zone, as UTC.
pub(super) fn to_utc(t: NaiveDateTime) -> DateTime<Utc> {
    ZONE.get().map_or_else(|| t.and_utc(), |z| z.to_utc(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_times_become_utc() {
        let at = |zone: &str, t: &str| {
            let t = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S").unwrap();
            within(Zone::parse(zone), || to_utc(t)).to_rfc3339()
        };
        assert_eq!(
            at("Asia/Taipei", "2026-12-22 10:00:00"),
            "2026-12-22T02:00:00+00:00"
        );
        let la = "America/Los_Angeles";
        assert_eq!(at(la, "2026-07-01 10:00:00"), "2026-07-01T17:00:00+00:00");
        assert_eq!(at(la, "2026-12-01 10:00:00"), "2026-12-01T18:00:00+00:00");
        // 01:30 comes twice on November 1; 02:30 does not exist on March 8.
        assert_eq!(at(la, "2026-11-01 01:30:00"), "2026-11-01T08:30:00+00:00");
        assert_eq!(at(la, "2026-03-08 02:30:00"), "2026-03-08T10:30:00+00:00");
        // Set for the call only.
        let t = NaiveDateTime::default();
        assert_eq!(to_utc(t), t.and_utc());
        for bad in ["", "local", "Taipei", "+08:00"] {
            assert_eq!(Zone::parse(bad), None, "{bad}");
        }
    }
}
