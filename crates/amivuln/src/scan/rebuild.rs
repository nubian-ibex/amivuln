// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fixes of the rebuilds that OSV leaves out: those Red Hat made in the
//! sources Rocky Linux and `AlmaLinux` rebuild (ADR-0040, ADR-0043), and on
//! Rocky Linux those of its own updateinfo.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use amivuln_cache::Lookup;
use amivuln_core::{
    Ecosystem, Finding, PackageRef, Severity, SourceId, SourceReport, SourceStatus, TargetReport,
    Verdict, Version, VexStatement, apply_vex, is_module_build, sort_findings,
};
use amivuln_sources::apollo::BASE_URL;
use amivuln_sources::fixes::VendorFixes;
use amivuln_sources::rocky::{ARCHES, REPOSITORIES, add_updateinfo, updateinfo_url};
use futures_util::future::join_all;

use super::{Config, Fetcher, Unfixed, report_of, worse};
use crate::pipeline::{restore_epoch, rpm_version};

/// The Rocky Linux releases and architectures of the packages in the run.
fn releases_of(resolved: &[(String, PackageRef)]) -> BTreeSet<(u16, &'static str)> {
    let rocky = |p: &PackageRef| match p.ecosystem {
        Ecosystem::Rocky(major) => Some(major),
        _ => None,
    };
    let known = |arch: &str| ARCHES.into_iter().find(|a| *a == arch);
    let mut found = BTreeSet::new();
    let majors: BTreeSet<u16> = resolved.iter().filter_map(|(_, p)| rocky(p)).collect();
    for major in majors {
        let mut arches: BTreeSet<&'static str> = resolved
            .iter()
            .filter(|(_, p)| rocky(p) == Some(major))
            .filter_map(|(_, p)| known(p.arch.as_deref()?))
            .collect();
        // A list without architectures, or of noarch packages alone.
        if arches.is_empty() {
            arches.insert(known(std::env::consts::ARCH).unwrap_or("x86_64"));
        }
        found.extend(arches.into_iter().map(|a| (major, a)));
    }
    found
}

/// The fixes of one release and architecture: the reduced form of the cache
/// while it is fresh, else the files again, else an older copy or what the
/// offline database holds.
async fn load_release(
    f: &Fetcher<'_>,
    base: &str,
    major: u16,
    arch: &str,
) -> Result<(VendorFixes, SourceStatus, Duration), String> {
    let key = format!("rocky-errata:v1:{major}:{arch}");
    let age_of = |fetched_at: i64| {
        Duration::from_secs(u64::try_from(f.now.saturating_sub(fetched_at)).unwrap_or(0))
    };
    let read = |entry: &amivuln_cache::Entry, status: SourceStatus| {
        VendorFixes::from_reduced(&entry.body)
            .map(|x| (x, status, age_of(entry.fetched_at)))
            .ok_or_else(|| "the cached index is unreadable".to_owned())
    };
    let cached = f.cache.get(&key, f.now, f.policy).ok();
    if let Some(Lookup::Fresh(entry)) = &cached
        && let Ok(found) = read(entry, SourceStatus::Ok)
    {
        return Ok(found);
    }
    let fallback = |why: String| {
        let older = match &cached {
            Some(Lookup::Stale(e)) => Some(e.clone()),
            _ => None,
        };
        let installed = || match f.offline_db?.get(&key, f.now, f.policy).ok()? {
            Lookup::Fresh(e) | Lookup::Stale(e) | Lookup::Expired(e) => Some(e),
            Lookup::Miss => None,
        };
        older
            .or_else(installed)
            .and_then(|e| read(&e, SourceStatus::Stale).ok())
            .ok_or(why)
    };
    if f.offline {
        return fallback("offline and no cached index within the allowed age".into());
    }
    // At the same time: the service writes each file as it is asked for it,
    // and the largest takes half a minute.
    let downloads = join_all(REPOSITORIES.map(|repository| async move {
        let mut body = Vec::new();
        let url = updateinfo_url(base, major, repository, arch);
        match f.http.download(&url, &mut body).await {
            Ok(_) => Ok((repository, body)),
            Err(e) => Err(format!("{repository}: {e}")),
        }
    }))
    .await;
    let mut fixes = VendorFixes::default();
    for download in downloads {
        match download {
            Ok((repository, body)) => {
                if let Err(e) = add_updateinfo(&body, &mut fixes) {
                    return fallback(format!("{repository}: {e}"));
                }
            }
            Err(why) => return fallback(why),
        }
    }
    // A cache that cannot be written only costs the next run a download.
    let _ = f
        .cache
        .put(&key, fixes.to_reduced().as_bytes(), None, None, f.now);
    Ok((fixes, SourceStatus::Ok, Duration::ZERO))
}

/// Rocky's own fixes for every release in the run, and the report of the
/// source.
async fn load_errata(
    f: &Fetcher<'_>,
    cfg: &Config,
    wanted: &BTreeSet<(u16, &'static str)>,
) -> (BTreeMap<u16, VendorFixes>, SourceReport) {
    let source = &cfg.sources.rocky_errata;
    let report = |status: SourceStatus, age: Duration| {
        report_of(SourceId::RockyErrata, source.required, status, age)
    };
    let mut fixes: BTreeMap<u16, VendorFixes> = BTreeMap::new();
    if !source.enabled {
        let why = "disabled, so a fix OSV leaves out of a Rocky Linux advisory is not seen";
        return (
            fixes,
            report(SourceStatus::Skipped(why.into()), Duration::ZERO),
        );
    }
    let base = source.url.as_deref().unwrap_or(BASE_URL);
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    for &(major, arch) in wanted {
        match load_release(f, base, major, arch).await {
            Ok((found, s, a)) => {
                fixes.entry(major).or_default().merge(&found);
                status = worse(status, s);
                age = age.max(a);
            }
            Err(why) => {
                let why = format!("the advisories of Rocky Linux {major} ({arch}): {why}");
                status = worse(status, SourceStatus::Failed(why));
            }
        }
    }
    (fixes, report(status, age))
}

/// The first build that fixes each CVE of `name`, across both sources.
fn first_fixes(
    pkg: &PackageRef,
    sources: &[&VendorFixes],
) -> BTreeMap<String, (Version, Severity)> {
    let mut first: BTreeMap<String, (Version, Severity)> = BTreeMap::new();
    for fixes in sources {
        for (cve, build, severity) in fixes.for_package(&pkg.name) {
            // Rocky's files can cut a two-digit epoch as OSV does (ADR-0018).
            let fix = rpm_version(&restore_epoch(pkg, build));
            match first.get_mut(cve) {
                None => {
                    first.insert(cve.to_owned(), (fix, severity));
                }
                Some((earliest, rated)) => {
                    if fix.compare(earliest) == Some(Ordering::Less) {
                        *earliest = fix;
                    }
                    *rated = (*rated).max(severity);
                }
            }
        }
    }
    first
}

/// Adds the CVEs a package is below the fix of and has no answer for. What OSV
/// says about a CVE, open or settled, stands: these only fill its gaps.
fn judge(target: &mut TargetReport, sources: &[&VendorFixes], vex: &[VexStatement]) {
    // Which stream a module build belongs to decides what fixes it; the module
    // sources judge those (ADR-0035).
    if target.package.in_module() || is_module_build(&target.package.version.to_string()) {
        return;
    }
    let known: BTreeSet<&str> = target
        .findings
        .iter()
        .chain(&target.resolved)
        .map(|f| f.id.as_str())
        .collect();
    let added: Vec<Finding> = first_fixes(&target.package, sources)
        .into_iter()
        .filter(|(cve, _)| !known.contains(cve.as_str()))
        .filter(|(_, (fix, _))| target.package.version.compare(fix) == Some(Ordering::Less))
        .map(|(cve, (fix, severity))| {
            let mut verdict = Verdict::Affected {
                fixed_in: Some(fix),
            };
            apply_vex(&mut verdict, vex, &cve);
            Finding::new(cve, severity, verdict)
        })
        .collect();
    if !added.is_empty() {
        target.findings.extend(added);
        sort_findings(&mut target.findings);
    }
}

/// Judges every `AlmaLinux` package by the fixes of Red Hat's file too: its
/// errata leave some out (ADR-0043).
fn add_alma_fixes(reports: &mut [TargetReport], redhat: &Unfixed, vex: &[VexStatement]) {
    for target in reports {
        let Ecosystem::Alma(major) = target.package.ecosystem else {
            continue;
        };
        if let Some(index) = redhat.get(&major).and_then(|(i, _)| i.as_ref()) {
            judge(target, &[index.fixes()], vex);
        }
    }
}

/// Rocky's own fixes, fetched while the advisories are.
pub(super) struct Errata {
    wanted: BTreeSet<(u16, &'static str)>,
    fixes: BTreeMap<u16, VendorFixes>,
    report: SourceReport,
}

/// The updateinfo of the releases among the packages; none when no Rocky Linux
/// package is in the run.
pub(super) async fn fetch_errata(
    f: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> Option<Errata> {
    let wanted = releases_of(resolved);
    if wanted.is_empty() {
        return None;
    }
    let (fixes, report) = load_errata(f, cfg, &wanted).await;
    Some(Errata {
        wanted,
        fixes,
        report,
    })
}

/// Fills the gaps of OSV for every Rocky Linux and `AlmaLinux` package, and
/// returns the report of Rocky's updateinfo.
pub(super) fn add_fixes(
    errata: Option<Errata>,
    reports: &mut [TargetReport],
    redhat: &Unfixed,
    vex: &[VexStatement],
) -> Option<SourceReport> {
    add_alma_fixes(reports, redhat, vex);
    let Errata {
        wanted,
        fixes: errata,
        mut report,
    } = errata?;
    for target in reports.iter_mut() {
        let Ecosystem::Rocky(major) = target.package.ecosystem else {
            continue;
        };
        let hat = redhat
            .get(&major)
            .and_then(|(index, _)| index.as_ref())
            .map(amivuln_sources::redhat_oval::UnpatchedIndex::fixes);
        let sources: Vec<&VendorFixes> = errata.get(&major).into_iter().chain(hat).collect();
        judge(target, &sources, vex);
    }
    // An index cached by an earlier version has no fixed builds: most of what
    // OSV leaves out is only there.
    let without_fixes = wanted.iter().any(|(major, _)| {
        redhat
            .get(major)
            .and_then(|(index, _)| index.as_ref())
            .is_some_and(|i| i.fixes().is_empty())
    });
    if without_fixes {
        let why = "Red Hat's file was read without its fixed builds, so a Rocky Linux fix that only it names is not seen";
        report.status = worse(report.status, SourceStatus::Failed(why.to_owned()));
    }
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use amivuln_core::Provenance;

    fn target(version: &str) -> TargetReport {
        let mut package =
            amivuln_resolve::from_name_version(Ecosystem::Rocky(9), "openssl", version).unwrap();
        package.provenance = Provenance::PackageDb;
        TargetReport {
            input: "openssl".to_owned(),
            package,
            findings: Vec::new(),
            resolved: Vec::new(),
            running_kernel: false,
        }
    }

    fn fixes(cve: &str, build: &str) -> VendorFixes {
        let mut found = VendorFixes::default();
        found.add(Severity::High, &[cve.to_owned()], [("openssl", build)]);
        found
    }

    fn fixed_in(t: &TargetReport) -> Vec<(String, String)> {
        t.findings
            .iter()
            .map(|f| match &f.verdict {
                Verdict::Affected { fixed_in: Some(v) } => (f.id.clone(), v.to_string()),
                other => (f.id.clone(), format!("{other:?}")),
            })
            .collect()
    }

    #[test]
    fn the_first_build_of_either_source_decides() {
        let own = fixes("CVE-2024-0001", "1:3.0.7-43.el9");
        let hat = fixes("CVE-2024-0001", "1:3.0.7-29.el9_4");
        // Below both: the earlier build is the fix.
        let mut old = target("1:3.0.7-24.el9");
        judge(&mut old, &[&own, &hat], &[]);
        assert_eq!(
            fixed_in(&old),
            [("CVE-2024-0001".to_owned(), "1:3.0.7-29.el9_4".to_owned())]
        );
        // At or above either one: nothing is added.
        let mut between = target("1:3.0.7-30.el9");
        judge(&mut between, &[&own, &hat], &[]);
        assert!(between.findings.is_empty());
    }

    #[test]
    fn what_osv_said_stands_and_module_builds_are_left_alone() {
        let hat = fixes("CVE-2024-0001", "1:3.0.7-29.el9_4");
        let mut answered = target("1:3.0.7-24.el9");
        answered.resolved.push(Finding::new(
            "CVE-2024-0001".to_owned(),
            Severity::Low,
            Verdict::Patched,
        ));
        judge(&mut answered, &[&hat], &[]);
        assert!(answered.findings.is_empty());
        let mut module = target("1:3.0.7-24.module+el9.4.0+1+aaaa");
        judge(&mut module, &[&hat], &[]);
        assert!(module.findings.is_empty());
    }

    #[test]
    fn almalinux_takes_the_fixes_of_red_hat_too() {
        // The reduced form of Red Hat's file, as the cache holds it.
        let reduced = b"CVE-2020-0001\tAffected\tLow\tlame\nfix\timportant\tCVE-2024-0001\topenssl=1:3.0.7-29.el9_4\n";
        let index = amivuln_sources::redhat_oval::UnpatchedIndex::from_reduced(reduced).unwrap();
        let report = report_of(SourceId::RedHatOval, true, SourceStatus::Ok, Duration::ZERO);
        let redhat = Unfixed::from([(9, (Some(index), report))]);
        let mut alma = target("1:3.0.7-24.el9");
        alma.package.ecosystem = Ecosystem::Alma(9);
        let mut patched = alma.clone();
        patched.package.version = Version::Rpm(
            "1:3.0.7-29.el9_4.alma.1"
                .parse()
                .unwrap_or_else(|n| match n {}),
        );
        let mut reports = [alma, patched, target("1:3.0.7-24.el9")];
        add_alma_fixes(&mut reports, &redhat, &[]);
        assert_eq!(
            fixed_in(&reports[0]),
            [("CVE-2024-0001".to_owned(), "1:3.0.7-29.el9_4".to_owned())]
        );
        assert!(reports[1].findings.is_empty());
        // Rocky Linux is judged apart, with its own updateinfo.
        assert!(reports[2].findings.is_empty());
    }
}
