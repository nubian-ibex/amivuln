// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Releases past their support: their data stopped, so it cannot read as
//! complete (ADR-0022).

use std::collections::BTreeMap;

use amivuln_core::{Day, PastSupport};

use super::{Ecosystem, PackageRef, SourceReport, SourceStatus, host_source_id};

/// Fails the distribution source of every release past its support on `now`,
/// naming each release once. The findings stay.
///
/// It runs after every source was loaded: a release's end is not a failure of
/// an endpoint, so it must neither send the run to a mirror, which could answer
/// with less, nor be cleared by one.
pub(super) fn fail_ended_releases(
    sources: &mut [SourceReport],
    packages: &[(String, PackageRef)],
    now: i64,
) {
    // A clock that cannot be read judges every dated release as ended rather
    // than none.
    let date = jiff::Timestamp::from_second(now).map_or(jiff::civil::Date::MAX, |t| {
        jiff::tz::TimeZone::UTC.to_datetime(t).date()
    });
    let today = Day {
        year: date.year(),
        month: date.month(),
        day: date.day(),
    };
    let mut seen = Vec::new();
    for report in sources {
        // A distribution's packages are judged by the first report of its
        // source: a later one with the same name is the language packages' own.
        if seen.contains(&report.source) {
            continue;
        }
        seen.push(report.source);
        if matches!(report.status, SourceStatus::Skipped(_)) {
            continue;
        }
        // Keyed by the release's name, so the order is stable and a release is
        // told once, however many packages it has.
        let ended: BTreeMap<String, String> = packages
            .iter()
            .map(|(_, p)| p.ecosystem)
            .filter(|eco| !eco.is_language() && host_source_id(*eco) == report.source)
            .filter_map(|eco| Some((release_name(eco), reason(eco, eco.past_support(today)?))))
            .collect();
        if ended.is_empty() {
            continue;
        }
        let mut why: Vec<String> = ended.into_values().collect();
        if let SourceStatus::Failed(earlier) = &report.status {
            why.push(earlier.clone());
        }
        report.status = SourceStatus::Failed(why.join(". "));
    }
}

fn release_name(eco: Ecosystem) -> String {
    amivuln_report::ecosystem_label(eco)
}

fn reason(eco: Ecosystem, past: PastSupport) -> String {
    let when = match past {
        PastSupport::Since(Day { year, month, day }) => {
            let date = format!("{year}-{month:02}-{day:02}");
            match eco {
                // Fedora sets the date when a later release ships, so it moves.
                Ecosystem::Fedora(_) => {
                    format!("end of life {date}, as known to this version of amivuln")
                }
                _ => format!("last day {date}"),
            }
        }
        PastSupport::OlderThanKnown => "older than every release amivuln has a date for".to_owned(),
        PastSupport::Interim => "an interim release gets nine months".to_owned(),
    };
    // Said where the distributor sells or runs one, never guessed from a
    // package's version.
    let extended = match (eco, past) {
        (_, PastSupport::Interim) => None,
        (Ecosystem::Debian(_), _) => Some("Debian ELTS"),
        (Ecosystem::Ubuntu(_), _) => Some("Ubuntu Pro, ESM"),
        (Ecosystem::Rhel(_), _) => Some("Red Hat Extended Life Cycle Support"),
        _ => None,
    };
    let extended = extended.map_or_else(String::new, |name| {
        format!("; extended support data ({name}) is not read")
    });
    format!(
        "{} is past its support ({when}), so newer security fixes may be missing and the result is not complete{extended}",
        release_name(eco)
    )
}
