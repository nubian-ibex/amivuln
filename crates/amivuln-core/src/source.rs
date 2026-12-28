// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Source health reporting.

use core::time::Duration;

/// Identifier of a data source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceId {
    /// Arch Linux Security Tracker.
    ArchTracker,
    /// Fedora repository `updateinfo` metadata.
    FedoraUpdateinfo,
    /// The `%changelog` of the Fedora updates repository.
    FedoraChangelog,
    /// OSV.dev (Debian, Ubuntu and later the RHEL family).
    Osv,
    /// Fedora Bodhi.
    Bodhi,
    /// CISA Known Exploited Vulnerabilities.
    Kev,
    /// FIRST EPSS.
    Epss,
    /// NVD 2.0 API, for products with no distro data.
    Nvd,
    /// Gentoo Linux Security Advisories, read from the Portage tree.
    Glsa,
    /// Red Hat's CVE data, for the mitigations it publishes.
    RedHatCve,
    /// Red Hat's OVAL file with the CVEs it has not fixed.
    RedHatOval,
    /// Rocky Linux's Apollo, for the module stream of each Rocky module build.
    Apollo,
    /// `AlmaLinux`'s errata, for the module stream of each Alma module build.
    AlmaErrata,
    /// Rocky Linux's updateinfo, for the fixes OSV leaves out.
    RockyErrata,
    /// The CVEs Alpine has not fixed (ADR-0045).
    AlpineUnfixed,
    /// The upstream versions a CVE record states, read for the findings a
    /// rebase brought into a RHEL-family package (ADR-0046).
    UpstreamRange,
}

impl SourceId {
    /// Stable identifier used in output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ArchTracker => "arch-tracker",
            Self::FedoraUpdateinfo => "fedora-updateinfo",
            Self::FedoraChangelog => "fedora-changelog",
            Self::Osv => "osv",
            Self::Bodhi => "bodhi",
            Self::Kev => "kev",
            Self::Epss => "epss",
            Self::Nvd => "nvd",
            Self::Glsa => "glsa",
            Self::RedHatCve => "redhat-cve",
            Self::RedHatOval => "redhat-oval",
            Self::Apollo => "apollo",
            Self::AlmaErrata => "alma-errata",
            Self::RockyErrata => "rocky-errata",
            Self::AlpineUnfixed => "alpine-unfixed",
            Self::UpstreamRange => "upstream-range",
        }
    }
}

/// Outcome of querying a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceStatus {
    /// Fresh answer.
    Ok,
    /// Answered from cache older than the TTL but within `stale_max_age`.
    Stale,
    /// No answer and no usable cache.
    Failed(String),
    /// Deliberately not queried.
    Skipped(String),
}

impl SourceStatus {
    /// Stable label used in output.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Stale => "stale",
            Self::Failed(_) => "failed",
            Self::Skipped(_) => "skipped",
        }
    }
}

/// One entry per consulted source, present in every output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReport {
    /// Which source.
    pub source: SourceId,
    /// What happened.
    pub status: SourceStatus,
    /// Age of the data used.
    pub age: Duration,
    /// Whether an answer from this source is mandatory for a complete result.
    pub required: bool,
}

/// A result is complete unless a required source failed.
///
/// Stale data within `stale_max_age` counts as an answer; `Skipped` required
/// sources do not (skipping a required source is a degradation).
#[must_use]
pub fn is_complete(reports: &[SourceReport]) -> bool {
    reports
        .iter()
        .all(|r| !r.required || matches!(r.status, SourceStatus::Ok | SourceStatus::Stale))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(status: SourceStatus, required: bool) -> SourceReport {
        SourceReport {
            source: SourceId::Osv,
            status,
            age: Duration::ZERO,
            required,
        }
    }

    #[test]
    fn required_failure_is_incomplete() {
        assert!(!is_complete(&[report(
            SourceStatus::Failed("x".into()),
            true
        )]));
        assert!(!is_complete(&[report(
            SourceStatus::Skipped("x".into()),
            true
        )]));
    }

    #[test]
    fn optional_failure_and_stale_are_complete() {
        assert!(is_complete(&[
            report(SourceStatus::Failed("x".into()), false),
            report(SourceStatus::Stale, true),
            report(SourceStatus::Ok, true),
        ]));
        assert!(is_complete(&[]));
    }
}
