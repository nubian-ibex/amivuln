// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Red Hat's OVAL file: loading it, adding the CVEs it lists as unfixed
//! (ADR-0014) to the packages of the release it describes, and saying when a
//! RHEL module package has to do without its module builds (ADR-0023).

use std::collections::BTreeMap;

use amivuln_cache::Lookup;
use amivuln_core::{
    Finding, PackageRef, SourceId, SourceReport, SourceStatus, TargetReport, Verdict, VexStatement,
    apply_vex, is_module_build, sort_findings,
};
use amivuln_sources::http::{Response, Validators};
use amivuln_sources::redhat_oval::UnpatchedIndex;

use super::{Config, Duration, Ecosystem, Fetcher, report_of};

const REDHAT_DATA_URL: &str = "https://security.access.redhat.com";

/// Where Red Hat publishes the file for a release; none exists for release 10.
fn oval_url(base: &str, release: u16) -> String {
    let base = base.trim_end_matches('/');
    format!("{base}/data/oval/v2/RHEL{release}/rhel-{release}-including-unpatched.oval.xml.bz2")
}

fn age_of(now: i64, fetched_at: i64) -> Duration {
    Duration::from_secs(u64::try_from(now.saturating_sub(fetched_at)).unwrap_or(0))
}

/// The RHEL major release whose unfixed list covers a package: that of a RHEL
/// package or of one from a rebuild (Rocky Linux and `AlmaLinux`).
pub(super) fn release_of(eco: Ecosystem) -> Option<u16> {
    match eco {
        Ecosystem::Rhel(value) => Some(Ecosystem::rhel_release(value).0),
        Ecosystem::Rocky(major) | Ecosystem::Alma(major) => Some(major),
        _ => None,
    }
}

/// One report for the lists of several releases: a failure is told first, then
/// a release without a list, then stale data.
pub(super) fn merge_reports(a: SourceReport, b: SourceReport) -> SourceReport {
    let rank = |s: &SourceStatus| match s {
        SourceStatus::Failed(_) => 3,
        SourceStatus::Skipped(_) => 2,
        SourceStatus::Stale => 1,
        SourceStatus::Ok => 0,
    };
    let age = a.age.max(b.age);
    let required = a.required || b.required;
    let mut worst = if rank(&b.status) > rank(&a.status) {
        b
    } else {
        a
    };
    worst.age = age;
    worst.required = required;
    worst
}

/// Whether a RHEL package of `release` belongs to a module, so that its module
/// fixes need the builds Red Hat's file names.
pub(super) fn needs_builds(reports: &[TargetReport], release: u16) -> bool {
    reports.iter().any(|t| {
        matches!(t.package.ecosystem, Ecosystem::Rhel(_))
            && release_of(t.package.ecosystem) == Some(release)
            && t.package.in_module()
    })
}

/// The report of a run that has such a package and no module builds: its module
/// fixes judged nothing, which must not pass as complete.
pub(super) fn without_builds(mut report: SourceReport) -> SourceReport {
    const WHY: &str = "the module builds of Red Hat's file are not available, so the module fixes of RHEL packages are unverified and the result is not complete";
    report.status = match report.status {
        SourceStatus::Ok | SourceStatus::Stale => SourceStatus::Failed(WHY.to_owned()),
        SourceStatus::Failed(why) => SourceStatus::Failed(format!("{why}; {WHY}")),
        SourceStatus::Skipped(why) => SourceStatus::Skipped(format!("{why}; {WHY}")),
    };
    report.required = true;
    report
}

/// A package of `release` built for a module stream that no input named.
pub(super) fn stream_unknown(reports: &[TargetReport], release: u16) -> bool {
    reports.iter().any(|t| {
        release_of(t.package.ecosystem) == Some(release)
            && t.package.module_stream.is_none()
            && is_module_build(&t.package.version.to_string())
    })
}

/// Why release `release` has no list, naming each distribution among the
/// packages that is judged by it.
fn no_list(packages: &[(String, PackageRef)], release: u16) -> String {
    let rebuilds: std::collections::BTreeSet<&str> = packages
        .iter()
        .map(|(_, p)| &p.ecosystem)
        .filter(|eco| release_of(**eco) == Some(release))
        .filter_map(|eco| match eco {
            Ecosystem::Rocky(_) => Some("Rocky Linux"),
            Ecosystem::Alma(_) => Some("AlmaLinux"),
            _ => None,
        })
        .collect();
    let rebuilds: Vec<String> = rebuilds
        .iter()
        .map(|name| format!("{name} {release}"))
        .collect();
    let also = if rebuilds.is_empty() {
        String::new()
    } else {
        format!(", so none is known for {} either", rebuilds.join(" and "))
    };
    format!(
        "Red Hat publishes no list of unfixed CVEs for RHEL {release}{also}: the result is a lower bound"
    )
}

/// The index of one RHEL major release, with its report.
///
/// A rebuild ships Red Hat's sources, so a CVE Red Hat has not fixed has no fix
/// in the rebuild either, and the file of the same major release applies. The
/// reverse does not: a fix Red Hat has shipped and the rebuild has not yet is
/// not in this file and stays invisible until the rebuild's advisory exists.
///
/// The reduced index is cached under a key of its own: the 650 MB of XML is
/// read only when it is older than the cache lifetime, not on every run.
pub(super) async fn load_unpatched(
    f: &Fetcher<'_>,
    cfg: &Config,
    release: u16,
    packages: &[(String, PackageRef)],
) -> (Option<UnpatchedIndex>, SourceReport) {
    let source = &cfg.sources.rhel_unpatched;
    let report = |status: SourceStatus, age: Duration| {
        report_of(SourceId::RedHatOval, source.required, status, age)
    };
    if !source.enabled {
        return (
            None,
            report(SourceStatus::Skipped("disabled".into()), Duration::ZERO),
        );
    }
    if !matches!(release, 8 | 9) {
        let why = no_list(packages, release);
        return (None, report(SourceStatus::Skipped(why), Duration::ZERO));
    }
    let key = format!("redhat-oval-index:v3:{release}");
    // What earlier versions cached, under their own keys: 1.9.0 and earlier
    // without the fixed builds, 1.3.1 and earlier without the module builds
    // either. Better than nothing when no other answers.
    let old_keys = [
        format!("redhat-oval-index:v2:{release}"),
        format!("redhat-oval-index:{release}"),
    ];
    let cached = f.cache.get(&key, f.now, f.policy).ok();
    let reduced = |body: &[u8]| UnpatchedIndex::from_reduced(body).map_err(|e| e.to_string());
    let from_cache = |e: &amivuln_cache::Entry, status: SourceStatus| {
        reduced(&e.body)
            .map(|i| (Some(i), report(status, age_of(f.now, e.fetched_at))))
            .map_err(|why| format!("the cached index is unreadable: {why}"))
    };
    if let Some(Lookup::Fresh(e)) = &cached
        && let Ok(found) = from_cache(e, SourceStatus::Ok)
    {
        return found;
    }
    let usable = |c: Option<Lookup>| match c {
        Some(Lookup::Stale(e)) => Some(e),
        _ => None,
    };
    // As for every other source, the last resort is the installed offline
    // database, which is only open on an offline run.
    let installed = |key: &str| match f.offline_db?.get(key, f.now, f.policy).ok()? {
        Lookup::Fresh(e) | Lookup::Stale(e) | Lookup::Expired(e) => Some(e),
        Lookup::Miss => None,
    };
    let old = |key: &String| match f.cache.get(key, f.now, f.policy).ok()? {
        Lookup::Fresh(e) => from_cache(&e, SourceStatus::Ok).ok(),
        Lookup::Stale(e) => from_cache(&e, SourceStatus::Stale).ok(),
        _ => None,
    };
    let stale = |e: amivuln_cache::Entry| from_cache(&e, SourceStatus::Stale).ok();
    let fail = |why: String, c: Option<Lookup>| {
        usable(c)
            .and_then(stale)
            .or_else(|| installed(&key).and_then(stale))
            .or_else(|| old_keys.iter().find_map(old))
            .or_else(|| old_keys.iter().find_map(|k| installed(k).and_then(stale)))
            .unwrap_or_else(|| (None, report(SourceStatus::Failed(why), Duration::ZERO)))
    };
    if f.offline {
        return fail(
            "offline and no cached index within the allowed age".into(),
            cached,
        );
    }
    let base = source.url.as_deref().unwrap_or(REDHAT_DATA_URL);
    let body = match f
        .http
        .get(&oval_url(base, release), &Validators::default())
        .await
    {
        Ok(Response::Fresh { body, .. }) => body,
        Ok(Response::NotModified) => {
            return fail("unexpected 304 answer".into(), cached);
        }
        Err(e) => return fail(e.to_string(), cached),
    };
    // Reading the XML takes seconds of CPU: on a thread of its own, the
    // other sources are fetched meanwhile.
    let parsed = tokio::task::spawn_blocking(move || UnpatchedIndex::parse_bz2(&body)).await;
    let index = match parsed {
        Ok(Ok(i)) => i,
        Ok(Err(e)) => return fail(e.to_string(), cached),
        Err(e) => return fail(e.to_string(), cached),
    };
    // A cache that cannot be written only costs the next run a re-read.
    let _ = f.cache.put(&key, &index.to_reduced(), None, None, f.now);
    (Some(index), report(SourceStatus::Ok, Duration::ZERO))
}

/// Adds to each package of `release` (RHEL, Rocky Linux or `AlmaLinux`) the
/// CVEs Red Hat lists as unfixed for it. A CVE the package already has an answer
/// for, open or settled, keeps it; the ones it cannot show are added as affected
/// with no fix, and an unverified one becomes that too when the entry is about
/// this package. What was answered for another package says nothing:
/// the same CVE can be fixed in one and not in the other.
///
/// A package of a module stream also gets what Red Hat lists for that stream
/// (`nodejs:22/nodejs`). Such an entry reopens a CVE read as patched, since the
/// fix that settled it can be that of another stream (ADR-0020).
pub(super) fn add_unpatched(
    reports: &mut [TargetReport],
    release: u16,
    index: &UnpatchedIndex,
    vex: &[VexStatement],
) {
    for target in reports {
        if release_of(target.package.ecosystem) != Some(release) {
            continue;
        }
        let mut added = false;
        // Red Hat names a component by binary or by source package.
        let names = [
            Some(target.package.name.as_str()),
            target.package.source_name.as_deref(),
        ];
        let names: Vec<&str> = names.into_iter().flatten().collect();
        let of_stream: Vec<_> = target
            .package
            .module_stream
            .iter()
            .flat_map(|stream| names.iter().map(move |n| format!("{stream}/{n}")))
            .flat_map(|component| index.for_component(&component))
            .collect();
        target
            .resolved
            .retain(|f| f.verdict != Verdict::Patched || !of_stream.iter().any(|u| u.cve == f.id));
        // The stream's own entry comes first, so its state is the one kept.
        let mut unfixed: Vec<_> = of_stream
            .into_iter()
            .map(|u| (false, u))
            .chain(
                names
                    .iter()
                    .flat_map(|n| index.for_component(n))
                    .map(|u| (true, u)),
            )
            .collect();
        unfixed.sort_by(|(a_plain, a), (b_plain, b)| {
            (&a.cve, a_plain, a.state).cmp(&(&b.cve, b_plain, b.state))
        });
        unfixed.dedup_by(|(_, a), (_, b)| a.cve == b.cve);
        let in_module = target.package.in_module();
        // What the package already says about each CVE: the place of an
        // unverified finding, or nothing for an answer. Built once, as a kernel
        // package has thousands of both entries and findings. Each CVE comes up
        // once below, so what is added needs no entry here.
        let mut known: BTreeMap<String, Option<usize>> = target
            .resolved
            .iter()
            .map(|f| (f.id.clone(), None))
            .collect();
        for (place, f) in target.findings.iter().enumerate() {
            let unverified = (f.verdict == Verdict::Unverified).then_some(place);
            let entry = known.entry(f.id.clone()).or_default();
            *entry = entry.or(unverified);
        }
        for (plain, u) in unfixed {
            // An unverified CVE is not an answer: Red Hat's statement that the
            // package has no fix replaces it. On a module package only the
            // entry of its stream states that; the plain name is the package
            // outside the module.
            let unverified = match known.get(&u.cve) {
                None => None,
                Some(&Some(place)) if !(plain && in_module) => Some(place),
                Some(_) => continue,
            };
            let mut verdict = Verdict::Affected { fixed_in: None };
            apply_vex(&mut verdict, vex, &u.cve);
            let mut finding = Finding::new(u.cve.clone(), u.severity, verdict);
            finding.vendor_state = Some(u.state.as_str().to_owned());
            match unverified.and_then(|i| target.findings.get_mut(i)) {
                Some(old) => {
                    finding.severity = finding.severity.max(old.severity);
                    *old = finding;
                }
                None => target.findings.push(finding),
            }
            added = true;
        }
        if added {
            sort_findings(&mut target.findings);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amivuln_core::{PackageRef, Provenance, Severity, Version};

    fn index() -> UnpatchedIndex {
        UnpatchedIndex::parse_bz2(include_bytes!(
            "../../../../tests/fixtures/redhat-oval/small.oval.xml.bz2"
        ))
        .unwrap()
    }

    /// A package list that names a rebuild of the release, as the skip
    /// message's detail does.
    fn packages_rocky(release: u16) -> Vec<(String, amivuln_core::PackageRef)> {
        vec![("c:openssl".to_owned(), {
            let mut p = amivuln_resolve::from_name_version(
                Ecosystem::Rocky(release),
                "openssl",
                "1:3.0.7-1.el9",
            )
            .unwrap();
            amivuln_resolve::set_source(&mut p, "openssl", None);
            p
        })]
    }

    fn target(name: &str, eco: Ecosystem, findings: Vec<Finding>) -> TargetReport {
        TargetReport {
            input: name.to_owned(),
            package: PackageRef {
                module_stream: None,
                source_vr: None,
                name: name.to_owned(),
                source_name: None,
                version: Version::Rpm("1-1.el9".parse().unwrap()),
                arch: None,
                upstream: None,
                ecosystem: eco,
                provenance: Provenance::PackageDb,
                slot: None,
            },
            findings,
            resolved: Vec::new(),
            running_kernel: false,
        }
    }

    #[tokio::test]
    async fn offline_the_installed_database_answers_for_the_unfixed_list() {
        let policy = amivuln_cache::Policy {
            ttl: 1,
            stale_max_age: 1,
        };
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let installed = amivuln_cache::Cache::in_memory().unwrap();
        installed
            .put(
                "redhat-oval-index:v2:9",
                &index().to_reduced(),
                None,
                None,
                0,
            )
            .unwrap();
        let http =
            amivuln_sources::http::HttpClient::new(amivuln_sources::http::HttpConfig::default())
                .unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now: 1000,
            policy,
            offline: true,
            offline_db: Some(&installed),
            nvd_http: None,
        };
        let (found, report) =
            load_unpatched(&fetcher, &Config::default(), 9, &packages_rocky(9)).await;
        assert_eq!(found, Some(index()));
        assert_eq!(report.status, SourceStatus::Stale);
        assert_eq!(report.age, Duration::from_secs(1000));
    }

    #[tokio::test]
    async fn what_an_older_version_cached_still_lists_the_unfixed_cves() {
        let policy = amivuln_cache::Policy {
            ttl: 10,
            stale_max_age: 100,
        };
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        cache
            .put(
                "redhat-oval-index:9",
                b"CVE-2024-0001\tAffected\tImportant\topenssl\n",
                None,
                None,
                0,
            )
            .unwrap();
        let http =
            amivuln_sources::http::HttpClient::new(amivuln_sources::http::HttpConfig::default())
                .unwrap();
        let at = |now| Fetcher {
            http: &http,
            cache: &cache,
            now,
            policy,
            offline: true,
            offline_db: None,
            nvd_http: None,
        };
        for (now, expected) in [(5, SourceStatus::Ok), (50, SourceStatus::Stale)] {
            let (found, report) =
                load_unpatched(&at(now), &Config::default(), 9, &packages_rocky(9)).await;
            let found = found.unwrap();
            assert_eq!(found.for_component("openssl").count(), 1);
            // It has no module builds, which the caller reports.
            assert!(found.module_builds().is_none());
            assert_eq!(report.status, expected);
        }
        let (found, report) =
            load_unpatched(&at(500), &Config::default(), 9, &packages_rocky(9)).await;
        assert!(found.is_none());
        assert!(matches!(report.status, SourceStatus::Failed(_)));
    }

    #[test]
    fn the_url_names_the_release_and_has_none_for_rhel_10() {
        assert_eq!(
            oval_url("https://security.access.redhat.com/", 9),
            "https://security.access.redhat.com/data/oval/v2/RHEL9/rhel-9-including-unpatched.oval.xml.bz2"
        );
    }

    #[test]
    fn an_unfixed_cve_is_added_as_affected_with_no_fix() {
        let mut reports = vec![target("openssl", Ecosystem::Rhel(9), Vec::new())];
        add_unpatched(&mut reports, 9, &index(), &[]);
        let f = &reports[0].findings;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "CVE-2024-0001");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].verdict, Verdict::Affected { fixed_in: None });
        // Red Hat's own state is kept for the output.
        assert!(f[0].vendor_state.is_some(), "{:?}", f[0]);
    }

    #[test]
    fn rocky_and_alma_get_the_unfixed_cves_of_their_rhel() {
        let mut reports = vec![
            target("openssl", Ecosystem::Rocky(9), Vec::new()),
            target("openssl", Ecosystem::Alma(9), Vec::new()),
        ];
        add_unpatched(&mut reports, 9, &index(), &[]);
        for r in &reports {
            assert_eq!(r.findings.len(), 1, "{:?}", r.package.ecosystem);
            assert_eq!(r.findings[0].id, "CVE-2024-0001");
            assert_eq!(r.findings[0].verdict, Verdict::Affected { fixed_in: None });
        }
    }

    #[test]
    fn the_source_package_name_is_tried_too() {
        let mut t = target("openssl-libs", Ecosystem::Rhel(9), Vec::new());
        t.package.source_name = Some("openssl".into());
        let mut reports = vec![t];
        add_unpatched(&mut reports, 9, &index(), &[]);
        assert_eq!(reports[0].findings.len(), 1);
    }

    #[test]
    fn a_module_package_gets_the_unfixed_cves_of_its_stream() {
        let line =
            |cve: &str, component: &str| format!("{cve}\tFix deferred\tImportant\t{component}\n");
        let index = UnpatchedIndex::from_reduced(
            [
                line("CVE-2099-0001", "nodejs:22/nodejs"),
                line("CVE-2099-0002", "nodejs:20/nodejs"),
                line("CVE-2099-0003", "nodejs"),
                line("CVE-2099-0004", "nodejs:22/nodejs"),
                line("CVE-2099-0005", "nodejs:22/nodejs"),
            ]
            .concat()
            .as_bytes(),
        )
        .unwrap();
        let mut report = target("nodejs", Ecosystem::Rhel(8), Vec::new());
        report.package.module_stream = Some("nodejs:22".into());
        // 0004 read as patched by the fix of another stream; 0005 is open with
        // such a fix and keeps it.
        report.resolved = vec![Finding::new(
            "CVE-2099-0004",
            Severity::High,
            Verdict::Patched,
        )];
        report.findings = vec![Finding::new(
            "CVE-2099-0005",
            Severity::High,
            Verdict::Affected {
                fixed_in: Some(report.package.version.clone()),
            },
        )];
        let mut reports = vec![report];
        add_unpatched(&mut reports, 8, &index, &[]);
        let found: Vec<_> = reports[0]
            .findings
            .iter()
            .map(|f| (f.id.as_str(), f.vendor_state.is_some()))
            .collect();
        assert_eq!(
            found,
            [
                ("CVE-2099-0001", true),
                ("CVE-2099-0003", true),
                ("CVE-2099-0004", true),
                ("CVE-2099-0005", false),
            ]
        );
        assert!(reports[0].resolved.is_empty(), "{:?}", reports[0].resolved);
    }

    #[test]
    fn a_satisfied_source_advisory_does_not_hide_the_unfixed_entry() {
        // Only the question for the source returns it, so the subpackage has no
        // answer for the CVE, as the source package has none: Red Hat's entry
        // is shown on both.
        let advisory = serde_json::json!({
            "id": "RLSA-2099:0001",
            "upstream": ["CVE-2024-0001"],
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "1:1-1.el9"}
                ]}]
            }]
        });
        let osv = amivuln_sources::osv::OsvData::parse_advisory(
            advisory.to_string().as_bytes(),
            "Rocky Linux:9",
        )
        .unwrap();
        let mut report = target("openssl-libs", Ecosystem::Rocky(9), Vec::new());
        report.package.source_name = Some("openssl".into());
        report.package.source_vr = Some("2-1.el9".into());
        report.package.version = Version::Rpm("1:2-1.el9".parse().unwrap());
        let assessed = crate::pipeline::osv_assess(&report.package, &osv, None, &[]);
        report.findings = assessed.findings;
        report.resolved = assessed.resolved;
        let mut reports = vec![report];
        add_unpatched(&mut reports, 9, &index(), &[]);
        let f = &reports[0].findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].verdict, Verdict::Affected { fixed_in: None });
        assert_eq!(reports[0].resolved, []);
    }

    #[test]
    fn an_unfixed_entry_upgrades_an_unverified_cve() {
        // Unverified is not an answer: only another stream's fix matched, and
        // Red Hat says this package has none.
        let mut report = target("openssl", Ecosystem::Rhel(9), Vec::new());
        report.findings = vec![Finding::new(
            "CVE-2024-0001",
            Severity::Unknown,
            Verdict::Unverified,
        )];
        let mut reports = vec![report];
        add_unpatched(&mut reports, 9, &index(), &[]);
        let f = &reports[0].findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].verdict, Verdict::Affected { fixed_in: None });
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].vendor_state.is_some(), "{f:?}");
    }

    #[test]
    fn on_a_module_package_only_its_stream_upgrades_an_unverified_cve() {
        // The plain name is the package outside the module, which says nothing
        // about whether the stream already holds the fix.
        let index = UnpatchedIndex::from_reduced(
            b"CVE-2099-0001\tFix deferred\tLow\tnodejs:22/nodejs\n\
              CVE-2099-0002\tFix deferred\tLow\tnodejs\n",
        )
        .unwrap();
        let mut report = target("nodejs", Ecosystem::Rhel(8), Vec::new());
        report.package.module_stream = Some("nodejs:22".into());
        report.findings = ["CVE-2099-0001", "CVE-2099-0002"]
            .map(|id| Finding::new(id, Severity::Low, Verdict::Unverified))
            .into();
        let mut reports = vec![report];
        add_unpatched(&mut reports, 8, &index, &[]);
        let found: Vec<_> = reports[0]
            .findings
            .iter()
            .map(|f| (f.id.as_str(), f.verdict == Verdict::Unverified))
            .collect();
        assert_eq!(found, [("CVE-2099-0001", false), ("CVE-2099-0002", true)]);
    }

    #[test]
    fn a_package_with_thousands_of_cves_is_matched_without_rescanning_them() {
        // As many as a few kernel packages have between them: looking through
        // the findings for every entry takes several seconds here.
        const MANY: usize = 30_000;
        let id = |i: usize| format!("CVE-2099-{i:06}");
        let lines: String = (0..MANY)
            .map(|i| format!("{}\tAffected\tLow\topenssl\n", id(i)))
            .collect::<Vec<_>>()
            .concat();
        let index = UnpatchedIndex::from_reduced(lines.as_bytes()).unwrap();
        let finding = |i, verdict| Finding::new(id(i), Severity::Low, verdict);
        let mut report = target("openssl", Ecosystem::Rhel(9), Vec::new());
        // A third unverified, a third settled, a third new.
        report.findings = (0..MANY / 3)
            .map(|i| finding(i, Verdict::Unverified))
            .collect();
        report.resolved = (MANY / 3..2 * MANY / 3)
            .map(|i| finding(i, Verdict::Patched))
            .collect();
        let mut reports = vec![report];
        let started = std::time::Instant::now();
        add_unpatched(&mut reports, 9, &index, &[]);
        let took = started.elapsed();
        assert_eq!(reports[0].findings.len(), 2 * MANY / 3);
        assert!(
            reports[0]
                .findings
                .iter()
                .all(|f| f.verdict == Verdict::Affected { fixed_in: None })
        );
        assert_eq!(reports[0].resolved.len(), MANY / 3);
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    }

    #[test]
    fn a_cve_settled_for_the_package_is_not_added_again() {
        let settled = Finding::new("CVE-2024-0001", Severity::High, Verdict::Patched);
        let mut report = target("openssl", Ecosystem::Rhel(9), Vec::new());
        report.resolved = vec![settled];
        let mut reports = vec![report];
        add_unpatched(&mut reports, 9, &index(), &[]);
        assert!(reports[0].findings.is_empty(), "{:?}", reports[0]);
    }

    #[test]
    fn a_cve_already_judged_keeps_its_verdict_and_other_hosts_are_untouched() {
        let patched = Finding::new("CVE-2024-0001", Severity::High, Verdict::Patched);
        let mut reports = vec![
            target("openssl", Ecosystem::Rhel(9), vec![patched.clone()]),
            target("openssl", Ecosystem::Debian(12), Vec::new()),
            target("nginx", Ecosystem::Rhel(9), Vec::new()),
        ];
        add_unpatched(&mut reports, 9, &index(), &[]);
        assert_eq!(reports[0].findings, vec![patched]);
        assert!(reports[1].findings.is_empty());
        assert!(reports[2].findings.is_empty());
    }
}
