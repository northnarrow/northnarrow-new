//! Lot 341 (alpha 2/4): today's detection records, counted as the writer
//! appends them to the signed chain — the summary at the top of
//! `nn-admin status --key`: records of the UTC day by severity, the
//! responses the no-enforcement gate suppressed (`would have: <action>`),
//! and (lot M18) the records that say what they could not verify
//! (`unverified`: an R011 record of a module tool whose environment the
//! exec pump did not read).
//!
//! The count starts at the agent's start (or at 00:00 UTC, whichever is
//! later) and starts again at each UTC midnight; the chain itself
//! (`nn-admin detections`) holds every record.

use std::collections::BTreeMap;

use nn_evidence::time::{Timestamp, civil, format_date, format_secs, from_utc, utc};
use nn_model::Severity;
use nn_proto::admin_protocol::RecordsToday;

use nn_core::response::profile::WOULD_HAVE_PREFIX;

/// The counts of one UTC day.
#[derive(Debug, Clone)]
pub struct TodayCounts {
    day: civil::Date,
    since: Timestamp,
    by_severity: [u64; 4],
    would_have: BTreeMap<String, u64>,
    unverified: BTreeMap<String, u64>,
}

/// The severities, highest first, with their slot.
const SEVERITIES: [(Severity, &str); 4] = [
    (Severity::Critical, "Critical"),
    (Severity::High, "High"),
    (Severity::Medium, "Medium"),
    (Severity::Low, "Low"),
];

fn slot(s: Severity) -> usize {
    SEVERITIES
        .iter()
        .position(|(v, _)| *v == s)
        .unwrap_or(SEVERITIES.len() - 1)
}

/// The action a record's `response` says the gate suppressed
/// (`would have: KillProcess` → `KillProcess`); `None` for any other text.
pub fn would_have_action(response: &str) -> Option<&str> {
    response
        .strip_prefix(WOULD_HAVE_PREFIX)
        .map(|a| a.split_whitespace().next().unwrap_or(""))
        .filter(|a| !a.is_empty())
}

impl TodayCounts {
    /// Counting from `start` (the agent's start).
    pub fn new(start: Timestamp) -> Self {
        Self {
            day: utc(start).date(),
            since: start,
            by_severity: [0; 4],
            would_have: BTreeMap::new(),
            unverified: BTreeMap::new(),
        }
    }

    /// A new UTC day starts the count again, from its midnight.
    fn roll(&mut self, now: Timestamp) {
        let today = utc(now).date();
        if today != self.day {
            self.day = today;
            self.since = from_utc(today.at(0, 0, 0, 0)).unwrap_or(now);
            self.by_severity = [0; 4];
            self.would_have.clear();
            self.unverified.clear();
        }
    }

    /// One record appended at `now`; `unverified`: what it says it could
    /// not verify (lot M18).
    pub fn note(
        &mut self,
        now: Timestamp,
        severity: Severity,
        response: &str,
        unverified: Option<&str>,
    ) {
        self.roll(now);
        self.by_severity[slot(severity)] += 1;
        if let Some(action) = would_have_action(response) {
            *self.would_have.entry(action.to_string()).or_default() += 1;
        }
        if let Some(what) = unverified {
            *self.unverified.entry(what.to_string()).or_default() += 1;
        }
    }

    /// What `nn-admin status` shows, as of `now`.
    pub fn snapshot(&mut self, now: Timestamp) -> RecordsToday {
        self.roll(now);
        let mut would_have: Vec<(String, u64)> = self
            .would_have
            .iter()
            .map(|(a, n)| (a.clone(), *n))
            .collect();
        // most first, then by name
        would_have.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let unverified = self
            .unverified
            .iter()
            .map(|(w, n)| (w.clone(), *n))
            .collect();
        RecordsToday {
            day: format_date(self.day),
            since: format_secs(self.since),
            by_severity: SEVERITIES
                .iter()
                .zip(self.by_severity)
                .filter(|(_, n)| *n > 0)
                .map(|((_, name), n)| (name.to_string(), n))
                .collect(),
            would_have,
            unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(day: i8, h: i8, m: i8) -> Timestamp {
        from_utc(civil::date(2026, 11, day).at(h, m, 0, 0)).unwrap()
    }

    fn at(h: i8, m: i8) -> Timestamp {
        on(13, h, m)
    }

    /// Named (lot 341): today's records by severity, highest first, and the
    /// suppressed responses by action — a record that ran or logged is no
    /// "would have".
    #[test]
    fn today_counts_records_by_severity_and_what_would_have_run() {
        let mut c = TodayCounts::new(at(9, 30));
        c.note(at(9, 31), Severity::Low, "none", None);
        c.note(
            at(9, 32),
            Severity::High,
            "would have: KillProcessTree",
            None,
        );
        c.note(at(9, 33), Severity::High, "would have: KillProcess", None);
        c.note(
            at(9, 34),
            Severity::Critical,
            "would have: KillProcessTree",
            None,
        );
        c.note(
            at(9, 35),
            Severity::Medium,
            "KillProcess (already gone)",
            None,
        );
        c.note(at(9, 36), Severity::Low, "suppressed (detect-only)", None);
        let s = c.snapshot(at(10, 0));
        assert_eq!(s.day, "2026-11-13");
        assert_eq!(s.since, "2026-11-13T09:30:00Z");
        assert_eq!(
            s.by_severity,
            vec![
                ("Critical".to_string(), 1),
                ("High".to_string(), 2),
                ("Medium".to_string(), 1),
                ("Low".to_string(), 2),
            ]
        );
        assert_eq!(
            s.would_have,
            vec![
                ("KillProcessTree".to_string(), 2),
                ("KillProcess".to_string(), 1),
            ]
        );
    }

    /// Named (lot M18, the review of #676, F1): today's records that say
    /// what they could not verify are counted by what — an R011 record of a
    /// module tool whose environment was not read is not lost among the Low
    /// ones read clean — and a new day starts that count again too.
    #[test]
    fn today_counts_the_records_that_could_not_verify_their_environment() {
        let mut c = TodayCounts::new(at(9, 30));
        c.note(at(9, 31), Severity::Low, "none", None);
        c.note(at(9, 32), Severity::Low, "none", Some("environment"));
        c.note(at(9, 33), Severity::Low, "none", Some("environment"));
        c.note(at(9, 34), Severity::High, "would have: KillProcess", None);
        let s = c.snapshot(at(10, 0));
        assert_eq!(
            s.by_severity,
            vec![("High".to_string(), 1), ("Low".to_string(), 3)]
        );
        assert_eq!(s.unverified, vec![("environment".to_string(), 2)]);
        assert!(c.snapshot(on(14, 0, 1)).unverified.is_empty(), "a new day");
    }

    /// A new UTC day counts from its midnight, from zero.
    #[test]
    fn a_new_day_starts_the_count_again() {
        let mut c = TodayCounts::new(at(23, 0));
        c.note(at(23, 10), Severity::High, "would have: Quarantine", None);
        let next = on(14, 0, 5);
        let s = c.snapshot(next);
        assert_eq!(s.day, "2026-11-14");
        assert_eq!(s.since, "2026-11-14T00:00:00Z");
        assert!(s.by_severity.is_empty());
        assert!(s.would_have.is_empty());
        c.note(next, Severity::Low, "none", None);
        assert_eq!(c.snapshot(next).by_severity, vec![("Low".to_string(), 1)]);
    }

    #[test]
    fn only_the_gate_s_text_is_a_would_have() {
        assert_eq!(
            would_have_action("would have: KillProcess"),
            Some("KillProcess")
        );
        assert_eq!(would_have_action("would have: "), None);
        assert_eq!(would_have_action("KillProcess"), None);
        assert_eq!(would_have_action("none"), None);
    }
}
