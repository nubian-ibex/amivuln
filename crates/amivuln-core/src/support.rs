// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Until when the data of a distribution release is complete (ADR-0022).

use crate::Ecosystem;

/// A calendar day in UTC. Field order makes the derived order chronological.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day {
    /// Year.
    pub year: i16,
    /// Month, 1 to 12.
    pub month: i8,
    /// Day of the month, from 1.
    pub day: i8,
}

/// Why a release is past the support the data amivuln reads covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastSupport {
    /// The last day it covered is over.
    Since(Day),
    /// It is older than every release amivuln has a date for.
    OlderThanKnown,
    /// An Ubuntu interim release, nine months after it shipped.
    Interim,
}

/// Releases of one distribution, oldest first, with the last day covered.
type Table = &'static [(u16, Day)];

const fn until(release: u16, year: i16, month: i8, day: i8) -> (u16, Day) {
    (release, Day { year, month, day })
}

// Sources of every date are listed in ADR-0022.
const FEDORA: Table = &[
    until(40, 2025, 5, 13),
    until(41, 2025, 12, 15),
    until(42, 2026, 5, 27),
    until(43, 2026, 12, 2),
    until(44, 2027, 6, 2),
    until(45, 2027, 12, 8),
];
// Debian LTS, the last stage OSV's Debian data follows.
const DEBIAN: Table = &[
    until(7, 2018, 5, 31),
    until(8, 2020, 6, 30),
    until(9, 2022, 6, 30),
    until(10, 2024, 6, 30),
    until(11, 2026, 8, 31),
    until(12, 2028, 6, 30),
    until(13, 2030, 6, 30),
];
// Interim releases: the day distro-info-data states. A newer one keeps the
// nine-month estimate of `interim_support_ended`.
const UBUNTU_INTERIM: Table = &[
    until(2010, 2021, 7, 22),
    until(2104, 2022, 1, 20),
    until(2110, 2022, 7, 14),
    until(2210, 2023, 7, 20),
    until(2304, 2024, 1, 25),
    until(2310, 2024, 7, 11),
    until(2410, 2025, 7, 10),
    until(2504, 2026, 1, 15),
    until(2510, 2026, 7, 9),
    until(2610, 2027, 7, 15),
    until(2704, 2028, 1, 20),
];

// Standard security maintenance of the LTS releases; Ubuntu Pro is not read.
const UBUNTU_LTS: Table = &[
    until(1404, 2019, 4, 25),
    until(1604, 2021, 4, 30),
    until(1804, 2023, 5, 31),
    until(2004, 2025, 5, 29),
    until(2204, 2027, 6, 1),
    until(2404, 2029, 5, 31),
    until(2604, 2031, 5, 29),
];
// The `main` repository; `community` ends sooner and is not judged apart.
const ALPINE: Table = &[
    until(302, 2017, 5, 1),
    until(303, 2017, 11, 1),
    until(304, 2018, 5, 1),
    until(305, 2018, 11, 1),
    until(306, 2019, 5, 1),
    until(307, 2019, 11, 1),
    until(308, 2020, 5, 1),
    until(309, 2020, 11, 1),
    until(310, 2021, 5, 1),
    until(311, 2021, 11, 1),
    until(312, 2022, 5, 1),
    until(313, 2022, 11, 1),
    until(314, 2023, 5, 1),
    until(315, 2023, 11, 1),
    until(316, 2024, 5, 23),
    until(317, 2024, 11, 22),
    until(318, 2025, 5, 9),
    until(319, 2025, 11, 1),
    until(320, 2026, 4, 1),
    until(321, 2026, 11, 1),
    until(322, 2027, 5, 1),
    until(323, 2027, 11, 1),
    until(324, 2028, 6, 1),
];
const LEAP: Table = &[
    until(1500, 2019, 12, 3),
    until(1501, 2021, 2, 2),
    until(1502, 2022, 1, 4),
    until(1503, 2022, 12, 31),
    until(1504, 2023, 12, 31),
    until(1505, 2024, 12, 31),
    until(1506, 2026, 4, 30),
    until(1600, 2027, 10, 31),
    until(1601, 2028, 10, 31),
];
// Red Hat Enterprise Linux and its rebuilds: the end of maintenance support.
const ENTERPRISE: Table = &[
    until(8, 2029, 5, 31),
    until(9, 2032, 5, 31),
    until(10, 2035, 5, 31),
];

impl Ecosystem {
    /// Why this release is past its support on `today`, or `None` when it is
    /// not: it is covered, it is newer than every date amivuln has, or the
    /// distribution has no releases to end.
    #[must_use]
    pub fn past_support(&self, today: Day) -> Option<PastSupport> {
        let (table, release) = match *self {
            Self::Fedora(v) => (FEDORA, v),
            Self::Debian(v) => (DEBIAN, v),
            Self::Ubuntu(v) => {
                if !(v % 100 == 4 && (v / 100).is_multiple_of(2)) {
                    // The day the release ended, where the table has it: whole
                    // months kept an ended release complete for weeks.
                    if let Some((_, last)) = UBUNTU_INTERIM.iter().find(|(known, _)| *known == v) {
                        return (today > *last).then_some(PastSupport::Since(*last));
                    }
                    return self
                        .interim_support_ended(today.year, today.month)
                        .then_some(PastSupport::Interim);
                }
                (UBUNTU_LTS, v)
            }
            Self::Alpine(v) => (ALPINE, v),
            // Tumbleweed and the other rolling or unversioned ecosystems.
            Self::Opensuse(0)
            | Self::Arch
            | Self::Gentoo
            | Self::Flatpak
            | Self::Go
            | Self::Crates => return None,
            // Leap 42.x came before 15.0, whatever its number says.
            Self::Opensuse(4200..=4299) => return Some(PastSupport::OlderThanKnown),
            Self::Opensuse(v) => (LEAP, v),
            Self::Rhel(v) => (ENTERPRISE, Self::rhel_release(v).0),
            Self::Rocky(v) | Self::Alma(v) => (ENTERPRISE, v),
        };
        if table.first().is_some_and(|(oldest, _)| release < *oldest) {
            return Some(PastSupport::OlderThanKnown);
        }
        table
            .iter()
            .find(|(known, _)| *known == release)
            .filter(|(_, last)| today > *last)
            .map(|(_, last)| PastSupport::Since(*last))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(year: i16, month: i8, day: i8) -> Day {
        Day { year, month, day }
    }

    const EVER: Day = Day {
        year: 9999,
        month: 12,
        day: 31,
    };

    #[test]
    fn an_interim_release_keeps_the_nine_month_estimate_only_when_newer() {
        // In the table: the day decides.
        assert_eq!(
            Ecosystem::Ubuntu(2610).past_support(day(2026, 11, 28)),
            None
        );
        assert_eq!(
            Ecosystem::Ubuntu(2610).past_support(day(2027, 7, 16)),
            Some(PastSupport::Since(day(2027, 7, 15)))
        );
        // Newer than the table: the estimate stays.
        assert_eq!(
            Ecosystem::Ubuntu(2810).past_support(day(2026, 11, 28)),
            None
        );
        assert_eq!(
            Ecosystem::Ubuntu(2810).past_support(day(2029, 8, 1)),
            Some(PastSupport::Interim)
        );
    }

    #[test]
    fn a_release_ends_the_day_after_its_last_covered_one() {
        for (eco, last, next) in [
            (Ecosystem::Debian(11), day(2026, 8, 31), day(2026, 9, 1)),
            (Ecosystem::Ubuntu(2004), day(2025, 5, 29), day(2025, 5, 30)),
            (Ecosystem::Alpine(320), day(2026, 4, 1), day(2026, 4, 2)),
            (Ecosystem::Opensuse(1506), day(2026, 4, 30), day(2026, 5, 1)),
            (Ecosystem::Fedora(43), day(2026, 12, 2), day(2026, 12, 3)),
            (Ecosystem::Rhel(8), day(2029, 5, 31), day(2029, 6, 1)),
            (Ecosystem::Rhel(1002), day(2035, 5, 31), day(2035, 6, 1)),
            (Ecosystem::Rocky(9), day(2032, 5, 31), day(2032, 6, 1)),
            // Interim Ubuntu releases end on their own day (distro-info-data),
            // not at the end of the month.
            (Ecosystem::Ubuntu(2504), day(2026, 1, 15), day(2026, 1, 16)),
            (Ecosystem::Ubuntu(2510), day(2026, 7, 9), day(2026, 7, 10)),
            (Ecosystem::Ubuntu(2410), day(2025, 7, 10), day(2025, 7, 11)),
            (Ecosystem::Alma(8), day(2029, 5, 31), day(2029, 6, 1)),
        ] {
            assert_eq!(eco.past_support(last), None, "{eco:?}");
            assert_eq!(
                eco.past_support(next),
                Some(PastSupport::Since(last)),
                "{eco:?}"
            );
        }
    }

    #[test]
    fn a_release_older_than_every_date_has_ended() {
        for eco in [
            Ecosystem::Fedora(39),
            Ecosystem::Debian(6),
            Ecosystem::Ubuntu(1204),
            Ecosystem::Alpine(301),
            Ecosystem::Alpine(207),
            Ecosystem::Opensuse(1302),
            // Leap 42.3 is older than 15.0, though its number is higher.
            Ecosystem::Opensuse(4203),
            Ecosystem::Rhel(7),
            Ecosystem::Rocky(7),
            Ecosystem::Alma(7),
        ] {
            assert_eq!(
                eco.past_support(day(1970, 1, 1)),
                Some(PastSupport::OlderThanKnown),
                "{eco:?}"
            );
        }
    }

    #[test]
    fn newer_releases_and_rolling_distributions_are_not_judged_by_date() {
        for eco in [
            Ecosystem::Fedora(99),
            Ecosystem::Debian(99),
            Ecosystem::Ubuntu(9804),
            Ecosystem::Alpine(325),
            Ecosystem::Alpine(400),
            Ecosystem::Opensuse(1602),
            Ecosystem::Opensuse(9801),
            Ecosystem::Rhel(11),
            Ecosystem::Rhel(1100),
            Ecosystem::Rocky(11),
            Ecosystem::Alma(11),
            Ecosystem::Opensuse(0),
            Ecosystem::Arch,
            Ecosystem::Gentoo,
            Ecosystem::Flatpak,
            Ecosystem::Go,
            Ecosystem::Crates,
        ] {
            assert_eq!(eco.past_support(EVER), None, "{eco:?}");
        }
    }

    #[test]
    fn an_interim_ubuntu_release_ends_on_its_own_day() {
        // The day distro-info-data states, not the end of the month: 25.04
        // was covered until 2026-01-15.
        assert_eq!(Ecosystem::Ubuntu(2504).past_support(day(2026, 1, 15)), None);
        assert_eq!(
            Ecosystem::Ubuntu(2504).past_support(day(2026, 1, 16)),
            Some(PastSupport::Since(day(2026, 1, 15)))
        );
        // An interim older than every date in the table is judged by the
        // nine-month estimate.
        assert_eq!(
            Ecosystem::Ubuntu(1310).past_support(day(2026, 1, 1)),
            Some(PastSupport::Interim)
        );
    }

    #[test]
    fn every_table_is_ordered_by_release() {
        for table in [
            FEDORA,
            DEBIAN,
            UBUNTU_INTERIM,
            UBUNTU_LTS,
            ALPINE,
            LEAP,
            ENTERPRISE,
        ] {
            assert!(table.windows(2).all(|w| w[0].0 < w[1].0), "{table:?}");
        }
    }
}
