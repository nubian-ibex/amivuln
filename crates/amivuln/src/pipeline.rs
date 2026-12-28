// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Turning distro data into findings. Pure functions: no I/O, no clock.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use amivuln_core::{
    DistroStatus, Ecosystem, EpssInfo, Finding, KevInfo, PackageRef, Severity, Verdict, Version,
    VexStatement, apply_vex, classify, is_module_build, sort_findings,
};
use amivuln_sources::arch::{ArchEntry, ArchTracker};
use amivuln_sources::epss::EpssScores;
use amivuln_sources::fedora::Updateinfo;
use amivuln_sources::glsa::GlsaData;
use amivuln_sources::kev::Kev;
use amivuln_sources::osv::OsvData;
use amivuln_sources::redhat_oval::ModuleBuilds;

/// How serious a verdict is, so statements about one CVE can be merged.
fn rank(v: &Verdict) -> u8 {
    match v {
        Verdict::Affected { .. } => 3,
        Verdict::Unverified => 2,
        Verdict::NotAffected(_) | Verdict::Patched => 1,
        Verdict::Informational => 0,
    }
}

/// The higher fixed version, when both are comparable.
fn later(a: Option<Version>, b: Option<Version>) -> Option<Version> {
    match (a, b) {
        (Some(x), Some(y)) => match x.compare(&y) {
            Some(core::cmp::Ordering::Less) => Some(y),
            _ => Some(x),
        },
        (x, None) | (None, x) => x,
    }
}

/// Merges per-statement verdicts for one CVE: affected beats unverified beats
/// patched. When several statements say affected, the fix that closes all of
/// them is the highest fixed version.
fn merge(a: (Verdict, Severity), b: (Verdict, Severity)) -> (Verdict, Severity) {
    let severity = a.1.max(b.1);
    let (ra, rb) = (rank(&a.0), rank(&b.0));
    let verdict = match ra.cmp(&rb) {
        core::cmp::Ordering::Equal => match (a.0, b.0) {
            (Verdict::Affected { fixed_in: x }, Verdict::Affected { fixed_in: y }) => {
                Verdict::Affected {
                    fixed_in: later(x, y),
                }
            }
            (first, _) => first,
        },
        core::cmp::Ordering::Greater => a.0,
        core::cmp::Ordering::Less => b.0,
    };
    (verdict, severity)
}

/// The version without its package release: `1.7.0-2` gives `1.7.0`.
fn upstream(v: &Version) -> String {
    let text = v.to_string();
    text.rsplit_once('-')
        .map_or_else(|| text.clone(), |(up, _)| up.to_owned())
}

fn same_upstream(a: &Version, b: &Version) -> bool {
    let (a, b) = (upstream(a), upstream(b));
    amivuln_version::pacman_vercmp(&a, &b) == core::cmp::Ordering::Equal
}

fn one_arch_entry(installed: &Version, e: &ArchEntry) -> Option<Verdict> {
    // A group covers [affected_since, fixed). Older installs are outside it.
    if let (Some(since), DistroStatus::Fixed(_) | DistroStatus::Affected) =
        (&e.affected_since, &e.status)
        && installed.compare(since) == Some(core::cmp::Ordering::Less)
    {
        return None;
    }
    // "Vulnerable" with no fixed version describes the build that was current
    // when the tracker entry was written. A rebuild of that same upstream
    // version is still affected; a newer upstream version may or may not be
    // (the entry can be years stale), so it is reported as unverified instead
    // of affected. A false positive here would erode trust in every result.
    if let (DistroStatus::Affected, Some(since)) = (&e.status, &e.affected_since)
        && !same_upstream(installed, since)
    {
        return Some(Verdict::Unverified);
    }
    Some(classify(installed, &e.status))
}

/// What a package's advisories amount to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Assessment {
    /// The CVEs to report: affected or not verifiable.
    pub findings: Vec<Finding>,
    /// The CVEs already settled (patched, or declared not affecting this
    /// version). Not reported, but a VEX document states them.
    pub resolved: Vec<Finding>,
}

/// Findings for an Arch package from the Security Tracker.
///
/// Patched and not-affected CVEs are not reported.
#[must_use]
pub fn arch_findings(
    pkg: &PackageRef,
    tracker: &ArchTracker,
    vex: &[VexStatement],
) -> Vec<Finding> {
    arch_assess(pkg, tracker, vex).findings
}

/// Like [`arch_findings`], keeping the settled CVEs too.
#[must_use]
pub fn arch_assess(pkg: &PackageRef, tracker: &ArchTracker, vex: &[VexStatement]) -> Assessment {
    let mut by_cve: BTreeMap<String, (Verdict, Severity)> = BTreeMap::new();
    for e in tracker.entries_for(&pkg.name) {
        let Some(verdict) = one_arch_entry(&pkg.version, &e) else {
            continue;
        };
        let item = (verdict, e.severity);
        match by_cve.remove(&e.cve) {
            Some(prev) => by_cve.insert(e.cve, merge(prev, item)),
            None => by_cve.insert(e.cve, item),
        };
    }
    finish(by_cve, vex)
}

/// Findings for a Gentoo package from the GLSAs.
///
/// An advisory affects the installed version when a `vulnerable` range holds
/// it and no `unaffected` range does (a range limited to a slot only applies to
/// a package in that slot). A package an advisory names, in a slot it covers,
/// outside every vulnerable range is patched. An advisory that names no CVE is
/// reported under its own id, so a fix without one is not lost.
#[must_use]
pub fn glsa_assess(pkg: &PackageRef, glsa: &GlsaData, vex: &[VexStatement]) -> Assessment {
    let (Version::Gentoo(installed), slot) = (&pkg.version, pkg.slot.as_deref()) else {
        return Assessment::default();
    };
    let installed = installed.as_str();
    let mut by_cve: BTreeMap<String, (Verdict, Severity)> = BTreeMap::new();
    for advisory in glsa.for_package(&pkg.name) {
        for entry in advisory.packages.iter().filter(|p| p.name == pkg.name) {
            let covered = entry
                .vulnerable
                .iter()
                .chain(&entry.unaffected)
                .any(|r| r.covers_slot(slot));
            if !covered {
                continue;
            }
            let hit = |ranges: &[amivuln_sources::glsa::Range]| {
                ranges.iter().any(|r| r.matches(installed, slot))
            };
            let verdict = if hit(&entry.vulnerable) && !hit(&entry.unaffected) {
                Verdict::Affected {
                    fixed_in: amivuln_sources::glsa::fixed_version(
                        &entry.unaffected,
                        installed,
                        slot,
                    )
                    .and_then(|v| v.parse().ok())
                    .map(Version::Gentoo),
                }
            } else {
                Verdict::Patched
            };
            let ids: Vec<String> = if advisory.cves.is_empty() {
                vec![format!("GLSA-{}", advisory.id)]
            } else {
                advisory.cves.clone()
            };
            for id in ids {
                let item = (verdict.clone(), advisory.severity);
                match by_cve.remove(&id) {
                    Some(prev) => by_cve.insert(id, merge(prev, item)),
                    None => by_cve.insert(id, item),
                };
            }
        }
    }
    finish(by_cve, vex)
}

/// Findings for a component known by its upstream version, from the NVD.
///
/// The NVD says which CVEs apply to the upstream version. The builder's own
/// statements decide the rest, the way a distribution's data does: a CVE the
/// build patched is settled (`Patched`), and one it declares does not apply is
/// `NotAffected` with that reason. Neither is reported as a finding. What is
/// left has no fixed version to name: the fix is a newer build.
#[must_use]
pub fn upstream_assess(
    pkg: &PackageRef,
    entries: &[amivuln_sources::nvd::NvdEntry2],
    vex: &[VexStatement],
) -> Assessment {
    let (patched, ignored) = pkg
        .upstream
        .as_ref()
        .map_or((&[][..], &[][..]), |u| (&u.patched[..], &u.ignored[..]));
    let mut by_cve: BTreeMap<String, (Verdict, Severity)> = BTreeMap::new();
    for e in entries {
        let severity = nvd_severity(e.severity.as_deref());
        let verdict = if patched.contains(&e.id) {
            Verdict::Patched
        } else if ignored.contains(&e.id) {
            Verdict::NotAffected("ignored by the builder of the runtime".to_owned())
        } else {
            Verdict::Affected { fixed_in: None }
        };
        by_cve.insert(e.id.clone(), (verdict, severity));
    }
    finish(by_cve, vex)
}

/// The severity an NVD label stands for.
#[must_use]
pub fn nvd_severity(text: Option<&str>) -> Severity {
    match text {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("MEDIUM" | "MODERATE") => Severity::Medium,
        Some("LOW") => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// Findings for a Fedora package from `updateinfo`.
///
/// updateinfo lists the CVEs an update fixed. A fix newer than the installed
/// build means the installed build is affected and names the version that
/// closes it. CVEs without a published Fedora fix are not visible here (see
/// ADR-0007): the result states what Fedora has fixed, not that nothing else
/// applies.
#[must_use]
pub fn fedora_findings(pkg: &PackageRef, info: &Updateinfo, vex: &[VexStatement]) -> Vec<Finding> {
    fedora_assess(pkg, info, vex).findings
}

/// Like [`fedora_findings`], keeping the settled CVEs too.
#[must_use]
pub fn fedora_assess(pkg: &PackageRef, info: &Updateinfo, vex: &[VexStatement]) -> Assessment {
    let mut names = vec![pkg.name.as_str()];
    if let Some(src) = pkg.source_name.as_deref().filter(|s| *s != pkg.name) {
        names.push(src);
    }
    let mut cves: Vec<&str> = names
        .iter()
        .flat_map(|n| info.fixes_for(n))
        .map(|f| f.cve.as_str())
        .collect();
    cves.sort_unstable();
    cves.dedup();

    let mut by_cve = BTreeMap::new();
    for cve in cves {
        let Some((status, severity)) = info.status_for(&names, cve) else {
            continue;
        };
        by_cve.insert(cve.to_owned(), (classify(&pkg.version, &status), severity));
    }
    finish(by_cve, vex)
}

/// Findings for a Debian or Ubuntu package from OSV.
///
/// OSV states the version that fixed each issue. A fix newer than the
/// installed build means the build is affected. An advisory that matched this
/// version but records no fix at all is an open issue: affected, with no
/// version to move to.
///
/// A RHEL module fix judges nothing here: see [`osv_assess`].
#[must_use]
pub fn osv_findings(pkg: &PackageRef, osv: &OsvData, vex: &[VexStatement]) -> Vec<Finding> {
    osv_assess(pkg, osv, None, vex).findings
}

/// Like [`osv_findings`], keeping the settled CVEs too. `builds` are the module
/// streams of Red Hat's module builds, which tell whether a module fix applies
/// to a RHEL package (ADR-0023); without them none does.
#[must_use]
pub fn osv_assess(
    pkg: &PackageRef,
    osv: &OsvData,
    builds: Option<&ModuleBuilds>,
    vex: &[VexStatement],
) -> Assessment {
    if let Version::Semver(installed) = &pkg.version {
        return osv_language_assessment(pkg, installed, osv, vex);
    }
    let mut by_cve: BTreeMap<String, Verdict> = BTreeMap::new();
    let mut cves: Vec<String> = osv.ids();
    cves.sort_unstable();
    cves.dedup();
    for cve in cves {
        let Some(mut verdict) = judge(pkg, osv, builds, &cve) else {
            continue;
        };
        // Named by an advisory of several releases that the CVE's own record
        // does not confirm for this one (ADR-0042).
        if osv.is_doubted(&cve) && matches!(verdict, Verdict::Affected { .. }) {
            verdict = Verdict::Unverified;
        }
        apply_vex(&mut verdict, vex, &cve);
        by_cve.insert(cve, verdict);
    }
    let (open, settled): (Vec<_>, Vec<_>) = by_cve
        .into_iter()
        .partition(|(_, v)| matches!(v, Verdict::Affected { .. } | Verdict::Unverified));
    let make = |(id, verdict): (String, Verdict)| {
        let severity = osv_severity(osv.severity_for(&id, pkg.osv_name()));
        Finding::new(id, severity, verdict)
    };
    let mut assessment = Assessment {
        findings: open.into_iter().map(make).collect(),
        resolved: settled.into_iter().map(make).collect(),
    };
    sort_findings(&mut assessment.findings);
    sort_findings(&mut assessment.resolved);
    assessment
}

/// How Rocky Linux's errata write an rpm version whose epoch has two or more
/// digits: only the last one is kept (`bind` has epoch 32 and its fixes say 2,
/// `libpcap` 14 and 4), on releases 8, 9 and 10. Returns the whole epoch and the
/// version as the errata would write it (ADR-0018).
pub(crate) fn rocky_cut_epoch(eco: Ecosystem, version: &str) -> Option<(&str, String)> {
    let (epoch, rest) = version.split_once(':')?;
    if !matches!(eco, Ecosystem::Rocky(_))
        || epoch.len() < 2
        || !epoch.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let last = epoch.get(epoch.len() - 1..)?;
    Some((epoch, format!("{last}:{rest}")))
}

/// `fix` with the epoch of `pkg` where the errata cut it: compared as written,
/// every old build would read as patched.
pub(crate) fn restore_epoch(pkg: &PackageRef, fix: &str) -> String {
    let installed = pkg.version.to_string();
    let Some((epoch, written)) = rocky_cut_epoch(pkg.ecosystem, &installed) else {
        return fix.to_owned();
    };
    match (written.split_once(':'), fix.split_once(':')) {
        (Some((cut, _)), Some((stated, rest))) if cut == stated => format!("{epoch}:{rest}"),
        _ => fix.to_owned(),
    }
}

pub(crate) fn rpm_version(text: &str) -> Version {
    Version::Rpm(text.parse().unwrap_or_else(|never| match never {}))
}

/// Whether the package's version and release are its source's: stated as such,
/// or not stated apart.
fn has_source_release(pkg: &PackageRef) -> bool {
    let Version::Rpm(installed) = &pkg.version else {
        return false;
    };
    let own = match installed.release() {
        Some(release) => format!("{}-{release}", installed.version()),
        None => installed.version().to_owned(),
    };
    pkg.source_vr.as_ref().is_none_or(|source| *source == own)
}

/// Whether a fix filed under the source of a Rocky Linux package is compared
/// with it epochs and all, as OSV compares them. A subpackage with an epoch of
/// its own has none or its source has none (`perl-doc`, `mod_ssl`), so two
/// stated epochs are two of one history (`skopeo` went from 2 to 3). And the
/// two are of different lines when one is a module build and the other not, or
/// both are module builds of different versions (`numpy` of the python38 module
/// beside the python27 one).
fn keeps_epochs(pkg: &PackageRef, fix: &Version) -> bool {
    let (Ecosystem::Rocky(_), Version::Rpm(installed), Version::Rpm(fix)) =
        (pkg.ecosystem, &pkg.version, fix)
    else {
        return false;
    };
    // A source of another release has a version of its own to compare.
    if !has_source_release(pkg) || fix.epoch() == installed.epoch() {
        return false;
    }
    let both_stated = installed.epoch() != "0" && fix.epoch() != "0";
    match (
        is_module_build(&installed.to_string()),
        is_module_build(&fix.to_string()),
    ) {
        (false, false) => both_stated,
        (true, true) => both_stated || installed.version() != fix.version(),
        _ => true,
    }
}

/// The two sides of comparing a package with a fix filed under its source: the
/// source's release and the fix's, without epochs, as the source's is not
/// known (ADR-0018); both whole where `keeps_epochs`.
fn source_pair(pkg: &PackageRef, fix: &str) -> (Version, Version) {
    let whole = rpm_version(fix);
    if keeps_epochs(pkg, &whole) {
        return (pkg.version.clone(), whole);
    }
    let release = |text: &str| rpm_version(text.split_once(':').map_or(text, |(_, rest)| rest));
    let installed = pkg
        .source_vr
        .clone()
        .unwrap_or_else(|| pkg.version.to_string());
    (release(&installed), release(fix))
}

/// Where a package stands against one advisory.
#[derive(Clone, Copy, PartialEq)]
enum Standing {
    /// A fix can judge it and the build is below one of the advisory's, so OSV
    /// returns the advisory when the comparison is right.
    Open,
    /// A fix can judge it and the build is below none.
    Held,
    /// The advisory has no fix that can judge it.
    Silent,
}

/// Where a Rocky Linux package stands against the fixes of one advisory: its
/// own when the advisory names it, otherwise its source's. Beside a source of
/// another stream, a fix a package of its own version holds settles nothing, as
/// in `source_release_verdict`.
fn standing(pkg: &PackageRef, fixes: &[(String, String)]) -> Standing {
    // The two sides of each fix filed under `wanted`, when one can judge.
    let judging = |wanted: &str, own: bool| {
        let named: Vec<_> = fixes
            .iter()
            .filter(|(name, _)| name == wanted)
            .map(|(_, fix)| restore_epoch(pkg, fix))
            .collect();
        named
            .iter()
            .any(|fix| !another_world(pkg, &rpm_version(fix), None))
            .then(|| {
                named
                    .iter()
                    .map(|fix| {
                        if own {
                            (pkg.version.clone(), rpm_version(fix))
                        } else {
                            source_pair(pkg, fix)
                        }
                    })
                    .collect::<Vec<_>>()
            })
    };
    let source = pkg.source_name.as_deref();
    let foreign_source = !has_source_release(pkg)
        && fixes.iter().any(|(name, _)| Some(name.as_str()) == source)
        && source.and_then(|source| judging(source, false)).is_none();
    let pairs =
        judging(&pkg.name, true).or_else(|| source.and_then(|source| judging(source, false)));
    match pairs {
        None => Standing::Silent,
        Some(pairs)
            if pairs
                .iter()
                .any(|(installed, fix)| installed.compare(fix) == Some(Ordering::Less)) =>
        {
            Standing::Open
        }
        Some(_) if foreign_source => Standing::Silent,
        Some(_) => Standing::Held,
    }
}

/// Whether OSV, asked about the installed version itself, returns an advisory
/// with these fixes: it names no fix for the package or its source, or the
/// version asked is below one. A source of another release than the package is
/// asked from epoch 0 on (ADR-0018). What OSV returned for a package asked
/// about no other version counts as it is.
fn returned_for_installed(pkg: &PackageRef, fixes: &[(String, String)]) -> bool {
    let subpackage = pkg
        .source_name
        .as_ref()
        .is_some_and(|source| *source != pkg.name);
    if !subpackage && rocky_cut_epoch(pkg.ecosystem, &pkg.version.to_string()).is_none() {
        return true;
    }
    let own_release = has_source_release(pkg);
    let mut named = false;
    for (name, fix) in fixes {
        let of_source = *name != pkg.name && Some(name) == pkg.source_name.as_ref();
        if *name != pkg.name && !of_source {
            continue;
        }
        named = true;
        let below = match &pkg.source_vr {
            Some(source) if of_source && !own_release => {
                rpm_version(&format!("0:{source}")).compare(&rpm_version(fix))
            }
            _ => pkg.version.compare(&rpm_version(&restore_epoch(pkg, fix))),
        };
        if below == Some(Ordering::Less) {
            return true;
        }
    }
    !named
}

/// The fixes a CVE is judged by, or `None` when nothing says anything about it.
///
/// Rocky Linux is asked wider questions than the installed version: a
/// subpackage's source from epoch 0 on, and a cut epoch (ADR-0018). They bring
/// back advisories the build already satisfies and fixes of other module
/// streams, which OSV leaves out otherwise, and they must change nothing. Only
/// the advisories open for the build count: an earlier minor's fix says nothing
/// about a later one. A satisfied one is no answer, as it is none for the
/// source package: Red Hat's unfixed entry is still shown (ADR-0014). Without
/// an open or a satisfied one the installed version returns, those that cannot
/// judge the build and that it returns leave the CVE unknown.
fn fixes_to_judge(pkg: &PackageRef, osv: &OsvData, cve: &str) -> Option<Vec<(String, String)>> {
    if !matches!(
        (pkg.ecosystem, &pkg.version),
        (Ecosystem::Rocky(_), Version::Rpm(_))
    ) {
        return Some(osv.fixes_for(cve));
    }
    let advisories: Vec<_> = osv
        .fixes_by_advisory(cve)
        .map(|fixes| (standing(pkg, fixes), fixes))
        .collect();
    fixes_where(&advisories, |at, _| at == Standing::Open).or_else(|| {
        let settled = advisories
            .iter()
            .any(|(at, fixes)| *at == Standing::Held && returned_for_installed(pkg, fixes));
        if settled {
            return None;
        }
        fixes_where(&advisories, |at, fixes| {
            at == Standing::Silent && returned_for_installed(pkg, fixes)
        })
    })
}

/// The fixes of the advisories `counts` accepts, when it accepts any.
fn fixes_where(
    advisories: &[(Standing, &[(String, String)])],
    counts: impl Fn(Standing, &[(String, String)]) -> bool,
) -> Option<Vec<(String, String)>> {
    let counted: Vec<_> = advisories
        .iter()
        .filter(|(at, fixes)| counts(*at, fixes))
        .collect();
    (!counted.is_empty()).then(|| {
        counted
            .iter()
            .flat_map(|(_, fixes)| fixes.iter().cloned())
            .collect()
    })
}

/// The verdict of a Rocky Linux subpackage for a CVE filed under the source
/// name alone: the fix compares against the source's release. The epoch is left
/// out of both, as the source's is not known and the subpackage's may differ
/// from it (ADR-0018, `source_pair`).
fn source_release_verdict(
    pkg: &PackageRef,
    published: &[(String, String)],
    builds: Option<&ModuleBuilds>,
) -> Option<Verdict> {
    let (Ecosystem::Rocky(_), Some(source), Some(_)) =
        (pkg.ecosystem, &pkg.source_name, &pkg.source_vr)
    else {
        return None;
    };
    let mut fixes = published.to_vec();
    let source_fixes = fixes.iter().filter(|(name, _)| name == source).count();
    fixes.retain(|(_, fix)| !another_world(pkg, &rpm_version(&restore_epoch(pkg, fix)), builds));
    let source_left = fixes.iter().filter(|(name, _)| name == source).count();
    let names_it = fixes.iter().any(|(name, _)| *name == pkg.name);
    // A fix naming a binary of the source's release wins.
    if names_it && has_source_release(pkg) {
        return None;
    }
    // Every fix of the source package was built for another stream (ADR-0021):
    // beside them, a binary of its own version is of that stream too.
    if source_fixes > 0 && source_left == 0 {
        return Some(Verdict::Unverified);
    }
    if names_it {
        return None;
    }
    let mut lowest: Option<(Version, &str)> = None;
    for (_, fix) in fixes.iter().filter(|(name, _)| name == source) {
        let (installed, against) = source_pair(pkg, &restore_epoch(pkg, fix));
        if classify(&installed, &DistroStatus::Fixed(against.clone())) == Verdict::Patched {
            return Some(Verdict::Patched);
        }
        if lowest
            .as_ref()
            .is_none_or(|(low, _)| against.compare(low) == Some(Ordering::Less))
        {
            lowest = Some((against, fix));
        }
    }
    lowest.map(|(_, fix)| Verdict::Affected {
        fixed_in: Some(rpm_version(&restore_epoch(pkg, fix))),
    })
}

/// A fix filed under the source, as it judges an rpm package, when it does.
///
/// With no fix naming the package it counts, except for a Rocky Linux
/// subpackage, which compares it by release (`source_release_verdict`). Beside
/// one naming the package it counts only where it cannot settle what that one
/// leaves open, so the lowest build that fixes the package is reported: the
/// package has its source's release, and either the epochs match, or the
/// package is below the fix as written. A Rocky Linux subpackage's epoch may be
/// its own (`mod_ssl`), and then the source's fix is read with it.
fn beside_source(pkg: &PackageRef, names_it: bool, fix: Version) -> Option<Version> {
    let rocky = matches!(pkg.ecosystem, Ecosystem::Rocky(_));
    if !names_it {
        return (!(rocky && pkg.source_vr.is_some())).then_some(fix);
    }
    if !has_source_release(pkg) {
        return None;
    }
    let (Version::Rpm(installed), Version::Rpm(evr)) = (&pkg.version, &fix) else {
        return None;
    };
    if evr.epoch() == installed.epoch() {
        return Some(fix);
    }
    if rocky && !keeps_epochs(pkg, &fix) {
        let release = evr.release()?;
        return Some(rpm_version(&format!(
            "{}:{}-{release}",
            installed.epoch(),
            evr.version()
        )));
    }
    (pkg.version.compare(&fix) == Some(Ordering::Less)).then_some(fix)
}

/// The product line an rpm version is of: the first component of the version
/// (`22` of `1:22.23.4`), which a module stream pins.
fn product_line(version: &Version) -> &str {
    match version {
        Version::Rpm(evr) => evr.version().split('.').next().unwrap_or_default(),
        _ => "",
    }
}

/// Whether a fix was built for another world than the package's: a module
/// build cannot judge a package outside a module (ADR-0018), a build outside a
/// module cannot judge a module package, and on a module package a module fix
/// must be of its stream. Such a fix neither settles nor shapes the verdict.
///
/// On RHEL the stream of a module fix is the one Red Hat's build id belongs to,
/// and a build no data names cannot judge (ADR-0023). Rocky Linux's build ids
/// are its own: its advisories name the stream of each (ADR-0035), and the rule
/// is the same. Without them, and on `AlmaLinux`, whose ids no source gives, a
/// fix of another product line belongs to another stream (ADR-0021).
fn another_world(pkg: &PackageRef, fix: &Version, builds: Option<&ModuleBuilds>) -> bool {
    if !matches!(
        pkg.ecosystem,
        Ecosystem::Rhel(_) | Ecosystem::Rocky(_) | Ecosystem::Alma(_)
    ) {
        return false;
    }
    let Version::Rpm(evr) = fix else {
        return false;
    };
    let Version::Rpm(installed) = &pkg.version else {
        return is_module_build(evr.to_string().as_str());
    };
    if !is_module_build(evr.to_string().as_str()) {
        return pkg.in_module();
    }
    if !pkg.in_module() {
        return true;
    }
    // Rocky Linux's and AlmaLinux's own build ids are read from their advisories
    // (ADR-0035, ADR-0036); with none loaded it falls back to the product line
    // below.
    if matches!(pkg.ecosystem, Ecosystem::Rhel(_))
        || (matches!(pkg.ecosystem, Ecosystem::Rocky(_) | Ecosystem::Alma(_)) && builds.is_some())
    {
        return !matches!(
            (&pkg.module_stream, builds),
            (Some(stream), Some(builds)) if builds.built_for(&evr.to_string(), stream)
        );
    }
    // A module stream pins the product's major version, so another major is
    // another stream's build.
    product_line(&Version::Rpm(installed.clone())) != product_line(&Version::Rpm(evr.clone()))
}

/// The verdict of one CVE for `pkg`, from the fixes the matched advisories
/// name for it; `None` when they say nothing about it ([`fixes_to_judge`]).
///
/// - No fix named for this package: `querybatch` already matched this version
///   against the advisory's ranges, so this is an open issue: affected, with
///   nothing to move to.
/// - Every fix named for it was built for another world, such as another module
///   stream, or for a stream nothing tells (ADR-0021, ADR-0023): whether the
///   package is affected is unknown. Red Hat's unfixed entry for it still
///   reports it as affected.
/// - Otherwise: at or above any published fix of its own world is patched,
///   otherwise the lowest one is the fix to move to.
fn judge(
    pkg: &PackageRef,
    osv: &OsvData,
    builds: Option<&ModuleBuilds>,
    cve: &str,
) -> Option<Verdict> {
    let installed = pkg.advisory_version();
    let parse = |fix: &str| match &pkg.version {
        Version::Rpm(_) => Version::Rpm(
            restore_epoch(pkg, fix)
                .parse()
                .unwrap_or_else(|never| match never {}),
        ),
        Version::Apk(_) => Version::Apk(fix.parse().unwrap_or_else(|never| match never {})),
        _ => Version::Deb(fix.parse().unwrap_or_else(|never| match never {})),
    };
    // A Rocky Linux subpackage with its own version never compares it with a
    // fix filed under the source: `source_release_verdict` does that.
    let own_version = matches!(pkg.ecosystem, Ecosystem::Rocky(_)) && pkg.source_vr.is_some();
    let published = fixes_to_judge(pkg, osv, cve)?;
    // Once a fix that can judge an rpm names it, the source's counts only where
    // it compares: its lower epoch (`httpd` beside `mod_ssl`) would read an old
    // build as patched.
    let names_it = published
        .iter()
        .any(|(name, fix)| *name == pkg.name && !another_world(pkg, &parse(fix), builds));
    let fixes: Vec<Version> = published
        .iter()
        .filter_map(|(name, fix)| {
            if name.is_empty() || name == pkg.osv_name() {
                Some(parse(fix))
            } else if matches!(pkg.version, Version::Rpm(_))
                && Some(name) == pkg.source_name.as_ref()
            {
                beside_source(pkg, names_it, parse(fix))
            } else {
                None
            }
        })
        .collect();
    let mut in_world: Vec<&Version> = Vec::new();
    for fix in &fixes {
        if !another_world(pkg, fix, builds) {
            in_world.push(fix);
        }
    }
    let Some(first) = in_world.first() else {
        // No fix could judge: whether the package is affected is unknown.
        if fixes.is_empty() && own_version {
            // A Rocky Linux subpackage is judged by its source's release,
            // which may say unverified when every source fix is of another
            // stream.
            return source_release_verdict(pkg, &published, builds)
                .or(Some(Verdict::Affected { fixed_in: None }));
        }
        return Some(if fixes.is_empty() {
            Verdict::Affected { fixed_in: None }
        } else {
            Verdict::Unverified
        });
    };
    let chosen = match in_world.iter().find(|f| {
        matches!(
            installed.compare(f),
            Some(Ordering::Greater | Ordering::Equal)
        )
    }) {
        Some(f) => f,
        // Not empty, so the lowest is always found.
        None => in_world
            .iter()
            .min_by(|a, b| a.compare(b).unwrap_or(Ordering::Equal))
            .unwrap_or(first),
    };
    source_release_verdict(pkg, &published, builds).or_else(|| {
        Some(classify(
            &installed,
            &DistroStatus::Fixed((*chosen).clone()),
        ))
    })
}

/// Maps the textual severity of an advisory database to a [`Severity`].
pub(crate) fn osv_severity(text: Option<&str>) -> Severity {
    match text {
        Some("CRITICAL") => Severity::Critical,
        // Red Hat's "Important" is its second level.
        Some("HIGH" | "IMPORTANT") => Severity::High,
        Some("MODERATE" | "MEDIUM") => Severity::Medium,
        Some("LOW") => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// Findings for a Go module or Rust crate from OSV.
///
/// `querybatch` already answered for this exact version, so every advisory it
/// returned affects it. The fix to report is the lowest fixed version above
/// the installed one among the ranges that name this package; none means no
/// fix is published.
fn osv_language_assessment(
    pkg: &PackageRef,
    installed: &amivuln_version::SemverVersion,
    osv: &OsvData,
    vex: &[VexStatement],
) -> Assessment {
    let mut out = Assessment::default();
    for cve in osv.ids() {
        let fixed_in = osv
            .fixes_for(&cve)
            .into_iter()
            .filter(|(name, _)| *name == pkg.name)
            .filter_map(|(_, fix)| amivuln_version::SemverVersion::parse(&fix).ok())
            .filter(|fix| fix > installed)
            .min()
            .map(Version::Semver);
        let mut verdict = if osv.is_informational(&cve) {
            Verdict::Informational
        } else {
            Verdict::Affected { fixed_in }
        };
        apply_vex(&mut verdict, vex, &cve);
        let severity = osv_severity(osv.severity_for(&cve, &pkg.name));
        if matches!(verdict, Verdict::Patched | Verdict::NotAffected(_)) {
            out.resolved.push(Finding::new(cve, severity, verdict));
        } else {
            out.findings.push(Finding::new(cve, severity, verdict));
        }
    }
    sort_findings(&mut out.findings);
    sort_findings(&mut out.resolved);
    out
}

fn finish(by_cve: BTreeMap<String, (Verdict, Severity)>, vex: &[VexStatement]) -> Assessment {
    let (open, settled): (Vec<_>, Vec<_>) = by_cve
        .into_iter()
        .partition(|(_, (v, _))| matches!(v, Verdict::Affected { .. } | Verdict::Unverified));
    let mut assessment = Assessment {
        findings: open
            .into_iter()
            .map(|(id, (verdict, severity))| {
                let mut verdict = verdict;
                apply_vex(&mut verdict, vex, &id);
                Finding::new(id, severity, verdict)
            })
            .collect(),
        resolved: settled
            .into_iter()
            .map(|(id, (verdict, severity))| Finding::new(id, severity, verdict))
            .collect(),
    };
    sort_findings(&mut assessment.findings);
    sort_findings(&mut assessment.resolved);
    assessment
}

/// Attaches KEV and EPSS data. Missing sources simply leave fields empty; the
/// run report states which sources failed.
pub fn enrich(findings: &mut [Finding], kev: Option<&Kev>, epss: Option<&EpssScores>) {
    for f in findings {
        if let Some(k) = kev.and_then(|k| k.get(&f.id)) {
            f.kev = Some(KevInfo {
                added: k.added.clone(),
                ransomware: k.ransomware,
            });
        }
        if let Some(e) = epss.and_then(|e| e.get(&f.id)) {
            f.epss = Some(EpssInfo {
                score: e.score,
                percentile: e.percentile,
                date: e.date.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amivuln_core::{Ecosystem, Provenance, VexStatement};
    use amivuln_sources::glsa::GlsaData;

    const ARCH: &[u8] =
        include_bytes!("../../../tests/fixtures/http/arch-tracker/2026-11-07/all.json");
    const FEDORA: &[u8] =
        include_bytes!("../../../tests/fixtures/http/fedora-updateinfo/2026-11-07/updateinfo.xml");

    fn arch_pkg(name: &str, version: &str) -> PackageRef {
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: Ecosystem::Arch,
            name: name.into(),
            source_name: None,
            version: Version::Pacman(version.parse().unwrap_or_else(|n| match n {})),
            arch: None,
            slot: None,
            upstream: None,
            provenance: Provenance::PackageDb,
        }
    }

    fn no_vex() -> Vec<VexStatement> {
        Vec::new()
    }

    fn fedora_pkg(name: &str, source: Option<&str>, version: &str) -> PackageRef {
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: Ecosystem::Fedora(43),
            name: name.into(),
            source_name: source.map(str::to_owned),
            version: Version::Rpm(version.parse().unwrap_or_else(|n| match n {})),
            arch: None,
            slot: None,
            upstream: None,
            provenance: Provenance::PackageDb,
        }
    }

    /// One advisory for two source packages of which only `klibc` has a fix,
    /// the shape of UBUNTU-CVE-2016-9843.
    fn two_packages_one_fix() -> OsvData {
        let affected = |name: &str, events: serde_json::Value| {
            serde_json::json!({
                "package": {"name": name, "ecosystem": "Ubuntu:24.04:LTS"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}]
            })
        };
        let doc = serde_json::json!({
            "id": "UBUNTU-CVE-2016-9843",
            "upstream": ["CVE-2016-9843"],
            "affected": [
                affected("klibc", serde_json::json!([
                    {"introduced": "0"}, {"fixed": "2.0.13-4ubuntu0.2"}
                ])),
                affected("zsync", serde_json::json!([{"introduced": "0"}])),
            ]
        });
        OsvData::parse_advisory(doc.to_string().as_bytes(), "Ubuntu:24.04:LTS").unwrap()
    }

    fn ubuntu_pkg(name: &str, source: &str, version: &str) -> PackageRef {
        PackageRef {
            ecosystem: Ecosystem::Ubuntu(2404),
            source_name: Some(source.to_owned()),
            version: Version::Deb(version.parse().unwrap_or_else(|n| match n {})),
            ..arch_pkg(name, "0")
        }
    }

    #[test]
    fn a_fix_of_another_package_is_never_applied() {
        let osv = two_packages_one_fix();
        // Below and above the other package's fix: affected, nothing to
        // upgrade to, and never settled.
        for version in ["0.6.2-5build1", "2.0.14-1"] {
            let a = osv_assess(
                &ubuntu_pkg("zsync", "zsync", version),
                &osv,
                None,
                &no_vex(),
            );
            assert_eq!(a.resolved, [], "{version}");
            assert_eq!(a.findings.len(), 1, "{version}");
            assert_eq!(
                a.findings[0].verdict,
                Verdict::Affected { fixed_in: None },
                "{version}"
            );
        }
    }

    #[test]
    fn a_binary_package_takes_the_fix_of_its_source_package() {
        let osv = two_packages_one_fix();
        let pkg = ubuntu_pkg("klibc-utils", "klibc", "2.0.13-4ubuntu0.1");
        let found = osv_findings(&pkg, &osv, &no_vex());
        assert!(
            matches!(&found[0].verdict, Verdict::Affected { fixed_in: Some(v) } if v.to_string() == "2.0.13-4ubuntu0.2"),
            "{found:?}"
        );
        // A binary that happens to carry another source package's name is
        // judged by its own source.
        let odd = ubuntu_pkg("klibc", "zsync", "0.6.2-5build1");
        assert_eq!(
            osv_findings(&odd, &osv, &no_vex())[0].verdict,
            Verdict::Affected { fixed_in: None }
        );
    }

    #[test]
    fn arch_older_than_fix_is_affected_with_fix_version() {
        let t = ArchTracker::parse(ARCH).unwrap();
        let f = arch_findings(&arch_pkg("djvulibre", "3.5.28-6"), &t, &no_vex());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "CVE-2025-53367");
        assert_eq!(f[0].severity, Severity::High);
        assert!(
            matches!(&f[0].verdict, Verdict::Affected { fixed_in: Some(v) } if v.to_string() == "3.5.30-1")
        );
    }

    #[test]
    fn arch_fixed_or_newer_is_clean() {
        let t = ArchTracker::parse(ARCH).unwrap();
        assert!(arch_findings(&arch_pkg("djvulibre", "3.5.30-1"), &t, &no_vex()).is_empty());
        assert!(arch_findings(&arch_pkg("djvulibre", "3.6.0-1"), &t, &no_vex()).is_empty());
    }

    #[test]
    fn arch_install_older_than_the_group_is_not_reported() {
        let t = ArchTracker::parse(ARCH).unwrap();
        // The AVG starts at 3.5.28-6; an older build is outside its range.
        assert!(arch_findings(&arch_pkg("djvulibre", "3.5.20-1"), &t, &no_vex()).is_empty());
    }

    #[test]
    fn arch_vulnerable_entry_for_an_older_upstream_version_is_only_unverified() {
        let t = ArchTracker::parse(ARCH).unwrap();
        // The tracker recorded pam 1.7.0-2 as vulnerable and never published a
        // fix. A newer upstream version must not be claimed as affected.
        let newer = arch_findings(&arch_pkg("pam", "1.8.0-1"), &t, &no_vex());
        assert_eq!(newer.len(), 1);
        assert_eq!(newer[0].verdict, Verdict::Unverified);
        // A rebuild of the same upstream version is still affected.
        let rebuild = arch_findings(&arch_pkg("pam", "1.7.0-3"), &t, &no_vex());
        assert!(matches!(rebuild[0].verdict, Verdict::Affected { .. }));
        // An install older than the recorded build is outside the entry.
        assert!(arch_findings(&arch_pkg("pam", "1.6.0-1"), &t, &no_vex()).is_empty());
    }

    #[test]
    fn arch_vulnerable_without_fix_and_unknown_stay_apart() {
        let t = ArchTracker::parse(ARCH).unwrap();
        let pam = arch_findings(&arch_pkg("pam", "1.7.0-2"), &t, &no_vex());
        assert!(matches!(
            pam[0].verdict,
            Verdict::Affected { fixed_in: None }
        ));
        let vim = arch_findings(&arch_pkg("vim", "9.0.1224-1"), &t, &no_vex());
        assert!(!vim.is_empty());
        assert!(
            vim.iter().all(|f| f.verdict == Verdict::Unverified
                || matches!(f.verdict, Verdict::Affected { .. }))
        );
        // not-affected is suppressed
        assert!(
            arch_findings(&arch_pkg("gnome-remote-desktop", "42.1-1"), &t, &no_vex()).is_empty()
        );
    }

    #[test]
    fn fedora_pending_update_is_affected_and_applied_update_is_clean() {
        let i = Updateinfo::parse(FEDORA).unwrap();
        let old = fedora_findings(
            &fedora_pkg(
                "python3-multipart",
                Some("python-multipart"),
                "0:1.3.0-1.fc43",
            ),
            &i,
            &no_vex(),
        );
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].id, "CVE-2026-28356");
        assert!(
            matches!(&old[0].verdict, Verdict::Affected { fixed_in: Some(v) } if v.to_string() == "1.3.1-1.fc43")
        );
        let new = fedora_findings(
            &fedora_pkg(
                "python3-multipart",
                Some("python-multipart"),
                "0:1.3.1-1.fc43",
            ),
            &i,
            &no_vex(),
        );
        assert!(new.is_empty());
        assert!(
            fedora_findings(&fedora_pkg("nginx", None, "0:1.0-1.fc43"), &i, &no_vex()).is_empty()
        );
    }

    #[test]
    fn fedora_epoch_bump_counts() {
        let i = Updateinfo::parse(FEDORA).unwrap();
        let no_epoch = fedora_findings(
            &fedora_pkg("python3-wheel", None, "0.45.1-20.fc43"),
            &i,
            &no_vex(),
        );
        assert_eq!(no_epoch.len(), 1);
        let with = fedora_findings(
            &fedora_pkg("python3-wheel", None, "1:0.45.1-20.fc43"),
            &i,
            &no_vex(),
        );
        assert!(with.is_empty());
    }

    #[test]
    fn merging_prefers_affected_then_the_highest_fix() {
        let ver = |text: &str| Version::Pacman(text.parse().unwrap_or_else(|never| match never {}));
        let fix = |text: &str| Verdict::Affected {
            fixed_in: Some(ver(text)),
        };
        let (merged, sev) = merge((fix("2-1"), Severity::Low), (fix("3-1"), Severity::High));
        assert_eq!(sev, Severity::High);
        assert!(
            matches!(merged, Verdict::Affected { fixed_in: Some(ref x) } if x.to_string() == "3-1")
        );
        let (merged, _) = merge(
            (Verdict::Patched, Severity::Low),
            (fix("2-1"), Severity::Low),
        );
        assert!(matches!(merged, Verdict::Affected { .. }));
        let (merged, _) = merge(
            (fix("2-1"), Severity::Low),
            (Verdict::Unverified, Severity::Low),
        );
        assert!(matches!(merged, Verdict::Affected { .. }));
        let (merged, _) = merge(
            (Verdict::Unverified, Severity::Low),
            (Verdict::Patched, Severity::Low),
        );
        assert_eq!(merged, Verdict::Unverified);
    }

    #[test]
    fn enrichment_attaches_kev_and_epss() {
        let kev = Kev::parse(include_bytes!(
            "../../../tests/fixtures/http/kev/2026-11-08/known_exploited_vulnerabilities.json"
        ))
        .unwrap();
        let epss = EpssScores::parse(include_bytes!(
            "../../../tests/fixtures/http/epss/2026-11-08/epss.json"
        ))
        .unwrap();
        let mut f = vec![
            Finding::new("CVE-2026-59310", Severity::High, Verdict::Unverified),
            Finding::new("CVE-2024-6387", Severity::High, Verdict::Unverified),
            Finding::new("CVE-0000-0001", Severity::Low, Verdict::Unverified),
        ];
        enrich(&mut f, Some(&kev), Some(&epss));
        assert!(f[0].kev.as_ref().is_some_and(|k| k.ransomware));
        assert!(f[1].epss.as_ref().is_some_and(|e| e.score > 0.99));
        assert!(f[2].kev.is_none() && f[2].epss.is_none());
        let mut g = vec![Finding::new(
            "CVE-2026-59310",
            Severity::High,
            Verdict::Unverified,
        )];
        enrich(&mut g, None, None);
        assert!(g[0].kev.is_none());
    }

    fn rhel_pkg(name: &str, version: &str) -> PackageRef {
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: Ecosystem::Rhel(9),
            name: name.into(),
            source_name: None,
            version: Version::Rpm(version.parse().unwrap_or_else(|n| match n {})),
            arch: None,
            slot: None,
            upstream: None,
            provenance: Provenance::PackageDb,
        }
    }

    #[test]
    fn on_a_rebuild_another_product_line_is_another_stream() {
        // The installed build is the newest of its stream (nodejs 22.23.4); the
        // only advisories that match its version are of streams 24 and 26.
        let fix = |major: u32| format!("1:{major}.13.0-0.module+el8.10.0+23888+24fa7806");
        let doc = |fixes: &[String]| {
            serde_json::json!({
                "id": "RHSA-2099:0004",
                "upstream": ["CVE-2099-0004"],
                "affected": fixes.iter().map(|f| serde_json::json!({
                    "package": {"name": "nodejs", "ecosystem": "AlmaLinux:8"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": f}
                    ]}]
                })).collect::<Vec<_>>()
            })
        };
        let osv = |fixes: &[String]| {
            OsvData::parse_advisory(doc(fixes).to_string().as_bytes(), "AlmaLinux:8").unwrap()
        };
        let package = |version: &str| PackageRef {
            ecosystem: Ecosystem::Alma(8),
            ..rhel_pkg("nodejs", version)
        };
        let up_to_date = package("1:22.23.4-2.module+el8.10.0+25285+c731a801");
        // Only another stream's fix: unverified, never affected nor clean.
        let other = osv(&[fix(24), fix(26)]);
        assert_eq!(
            osv_findings(&up_to_date, &other, &no_vex())[0].verdict,
            Verdict::Unverified
        );
        assert_eq!(
            osv_assess(&up_to_date, &other, None, &no_vex()).resolved,
            []
        );
        // The same stream's fix applies and settles it.
        let same = osv(&[fix(22)]);
        assert_eq!(osv_findings(&up_to_date, &same, &no_vex()), []);
        // Both streams: the own one decides.
        let both = osv(&[fix(24), fix(22)]);
        assert_eq!(osv_findings(&up_to_date, &both, &no_vex()), []);
        // An older build of the stream is affected by the own stream's fix.
        let older = package("1:22.10.0-1.module+el8.10.0+25285+c731a801");
        let found = osv_findings(&older, &same, &no_vex());
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].verdict,
            Verdict::Affected {
                fixed_in: Some(Version::Rpm(fix(22).parse().unwrap_or_else(|n| match n {})))
            }
        );
    }

    #[test]
    fn on_rhel_a_module_fix_judges_by_the_stream_of_its_build() {
        // `container-tools:rhel8` and `:4.0` ship `podman` of one product line.
        let builds = amivuln_sources::redhat_oval::UnpatchedIndex::from_reduced(
            b"module\t100+aa\tcontainer-tools:rhel8\nmodule\t200+bb\tcontainer-tools:4.0\n",
        )
        .unwrap();
        let builds = builds.module_builds();
        let version =
            |upstream: &str, build: &str| format!("3:{upstream}-1.module+el8.10.0+{build}");
        let osv = |fixes: &[String]| {
            let doc = serde_json::json!({
                "id": "RHSA-2099:0007",
                "upstream": ["CVE-2099-0007"],
                "affected": fixes.iter().map(|f| serde_json::json!({
                    "package": {"name": "podman", "ecosystem": "Red Hat:enterprise_linux:8::appstream"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": f}
                    ]}]
                })).collect::<Vec<_>>()
            });
            OsvData::parse_advisory(
                doc.to_string().as_bytes(),
                "Red Hat:enterprise_linux:8::appstream",
            )
            .unwrap()
        };
        let package = |stream: Option<&str>, installed: &str| PackageRef {
            ecosystem: Ecosystem::Rhel(8),
            module_stream: stream.map(str::to_owned),
            ..rhel_pkg("podman", installed)
        };
        let installed = version("4.4.1", "50+cc");
        let rhel8 = package(Some("container-tools:rhel8"), &installed);
        let verdict = |pkg: &PackageRef, fixes: &[String]| {
            let a = osv_assess(pkg, &osv(fixes), builds, &no_vex());
            a.findings
                .into_iter()
                .chain(a.resolved)
                .next()
                .unwrap()
                .verdict
        };
        let affected = |fix: &str| Verdict::Affected {
            fixed_in: Some(Version::Rpm(fix.parse().unwrap_or_else(|n| match n {}))),
        };
        let own = version("4.9.4", "100+aa");
        let other = version("4.0.2", "200+bb");
        // The other stream's lower fix neither settles nor names the update.
        assert_eq!(
            verdict(&rhel8, &[other.clone(), own.clone()]),
            affected(&own)
        );
        assert_eq!(
            verdict(&rhel8, std::slice::from_ref(&other)),
            Verdict::Unverified
        );
        // The own stream's fix settles, whatever its product line.
        let older_line = version("3.0.1", "100+aa");
        assert_eq!(verdict(&rhel8, &[older_line]), Verdict::Patched);
        // A build the data does not name cannot judge, in either direction.
        for unmapped in [version("4.0.0", "999+dd"), version("9.0.0", "999+dd")] {
            assert_eq!(verdict(&rhel8, &[unmapped]), Verdict::Unverified);
        }
        // Without the stream or the data nothing tells which fix applies.
        let unnamed = package(None, &installed);
        assert_eq!(
            verdict(&unnamed, std::slice::from_ref(&own)),
            Verdict::Unverified
        );
        assert_eq!(
            osv_findings(&rhel8, &osv(&[own]), &no_vex())[0].verdict,
            Verdict::Unverified
        );
    }

    #[test]
    fn a_module_only_cve_is_unverified_outside_the_module() {
        // The base stream has no fix and Red Hat states nothing for it: 1.2.4
        // dropped the CVE silently.
        let doc = serde_json::json!({
            "id": "ALSA-2099:0005",
            "upstream": ["CVE-2099-0005"],
            "affected": [{
                "package": {"name": "perl-Carp", "ecosystem": "AlmaLinux:8"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "1.50-439.module_el8.6.0+2766+8bf0b7ce"}
                ]}]
            }]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "AlmaLinux:8").unwrap();
        let outside = rhel_pkg("perl-Carp", "1.42-396.el8");
        let assessment = osv_assess(&outside, &osv, None, &no_vex());
        // The CVE is on the target as unverified, never as clean nor affected.
        assert_eq!(
            assessment
                .findings
                .iter()
                .map(|f| (f.id.as_str(), f.verdict.clone()))
                .collect::<Vec<_>>(),
            [("CVE-2099-0005", Verdict::Unverified)]
        );
        assert_eq!(assessment.resolved, []);
    }

    #[test]
    fn a_rocky_subpackage_is_compared_by_its_source_release() {
        // perl-IO has its own version, so the fix filed under `perl` says
        // nothing about it: the release of the source package does.
        let doc = serde_json::json!({
            "id": "RLSA-2099:0001",
            "upstream": ["CVE-2099-0001"],
            "affected": [{
                "package": {"name": "perl", "ecosystem": "Rocky Linux:8"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "4:5.26.3-423.el8"}
                ]}]
            }]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "Rocky Linux:8").unwrap();
        let subpackage = |source_vr: &str| PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("perl".into()),
            source_vr: Some(source_vr.into()),
            ..rhel_pkg("perl-IO", "1.38-423.el8")
        };
        assert_eq!(
            osv_findings(&subpackage("5.26.3-423.el8"), &osv, &no_vex()),
            []
        );
        let old = osv_findings(&subpackage("5.26.3-422.el8"), &osv, &no_vex());
        assert_eq!(
            old[0].verdict,
            Verdict::Affected {
                fixed_in: Some(Version::Rpm(
                    "4:5.26.3-423.el8".parse().unwrap_or_else(|n| match n {})
                ))
            }
        );
    }

    /// Debian rates a CVE per source package: the urgency of the package asked
    /// about is its severity, whatever the others of the release say
    /// (the shape of `DEBIAN-CVE-2011-3389`).
    #[test]
    fn debian_urgency_is_the_one_of_the_source_package() {
        let affected = |name: &str, urgency: &str| {
            serde_json::json!({
                "package": {"name": name, "ecosystem": "Debian:12"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "ecosystem_specific": {"urgency": urgency}
            })
        };
        let doc = serde_json::json!({
            "id": "DEBIAN-CVE-2011-3389",
            "upstream": ["CVE-2011-3389"],
            "affected": [
                affected("curl", "not yet assigned"),
                affected("gnutls28", "unimportant"),
                affected("nss", "medium"),
            ]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "Debian:12").unwrap();
        for (binary, source, expected) in [
            ("libgnutls30", "gnutls28", Severity::Low),
            ("libnss3", "nss", Severity::Medium),
            ("libcurl4", "curl", Severity::Unknown),
        ] {
            let mut pkg =
                amivuln_resolve::from_name_version(Ecosystem::Debian(12), binary, "1.0-1").unwrap();
            amivuln_resolve::set_source(&mut pkg, source, None);
            let found = osv_findings(&pkg, &osv, &no_vex());
            assert_eq!(found[0].severity, expected, "{source}");
        }
    }

    /// Debian advisories state versions of the source package, which a binary
    /// package may not share: `dmsetup` has an epoch `lvm2` has not.
    #[test]
    fn a_deb_package_is_compared_by_its_source_version() {
        let doc = serde_json::json!({
            "id": "DEBIAN-CVE-2099-0009",
            "upstream": ["CVE-2099-0009"],
            "affected": [{
                "package": {"name": "lvm2", "ecosystem": "Debian:13"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "2.03.31-3"}
                ]}]
            }]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "Debian:13").unwrap();
        let dmsetup = |source_vr: &str| {
            let mut p = amivuln_resolve::from_name_version(
                Ecosystem::Debian(13),
                "dmsetup",
                "2:1.02.205-2",
            )
            .unwrap();
            amivuln_resolve::set_source(&mut p, "lvm2", Some(source_vr));
            p
        };
        assert_eq!(
            osv_findings(&dmsetup("2.03.31-2"), &osv, &no_vex()).len(),
            1
        );
        assert_eq!(osv_findings(&dmsetup("2.03.31-3"), &osv, &no_vex()), []);
    }

    #[test]
    fn a_fix_naming_the_binary_wins_over_the_sources() {
        let affected = |name: &str, fix: &str| {
            serde_json::json!({
                "package": {"name": name, "ecosystem": "Rocky Linux:8"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": fix}
                ]}]
            })
        };
        let doc = serde_json::json!({
            "id": "RLSA-2099:0003",
            "upstream": ["CVE-2099-0003"],
            "affected": [
                affected("perl-Sub", "1:2.00-2.el8"),
                affected("perl", "0:5.26.3-1.el8"),
            ]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "Rocky Linux:8").unwrap();
        // The binary's epoch is above the source's: comparing the source's fix
        // with it would settle a CVE the binary's own fix says is open.
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("perl".into()),
            source_vr: Some("5.26.3-1.el8".into()),
            ..rhel_pkg("perl-Sub", "1:2.00-1.el8")
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()).len(), 1);
    }

    /// One advisory naming each of `affected` as `(package, fix)`.
    fn advisory(ecosystem: &str, affected: &[(&str, &str)]) -> OsvData {
        let doc = serde_json::json!({
            "id": "RLSA-2099:0006",
            "upstream": ["CVE-2099-0006"],
            "affected": affected.iter().map(|(name, fix)| serde_json::json!({
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": fix}
                ]}]
            })).collect::<Vec<_>>()
        });
        OsvData::parse_advisory(doc.to_string().as_bytes(), ecosystem).unwrap()
    }

    #[test]
    fn a_rocky_subpackage_epoch_says_nothing_about_its_source() {
        let package =
            |purl: &str| amivuln_resolve::from_purl(purl, Some(Ecosystem::Rocky(9))).unwrap();
        // `perl-doc` has no epoch and `perl` has 4: the fixed build is fixed.
        let osv = advisory("Rocky Linux:9", &[("perl", "4:5.32.1-484.el9_8")]);
        let perl_doc = |release: &str| {
            package(&format!(
                "pkg:rpm/rocky/perl-doc@5.32.1-{release}?upstream=perl-5.32.1-{release}.src.rpm"
            ))
        };
        assert_eq!(osv_findings(&perl_doc("484.el9_8"), &osv, &no_vex()), []);
        assert_eq!(osv_findings(&perl_doc("483.el9"), &osv, &no_vex()).len(), 1);
        // `mod_ssl` has epoch 1 and `httpd` none: an old build is not fixed.
        let osv = advisory("Rocky Linux:9", &[("httpd", "0:2.4.57-8.el9")]);
        let mod_ssl = |release: &str| {
            package(&format!(
                "pkg:rpm/rocky/mod_ssl@2.4.57-{release}?epoch=1&upstream=httpd-2.4.57-{release}.src.rpm"
            ))
        };
        assert_eq!(osv_findings(&mod_ssl("5.el9"), &osv, &no_vex()).len(), 1);
        assert_eq!(osv_findings(&mod_ssl("8.el9"), &osv, &no_vex()), []);
    }

    #[test]
    fn a_rocky_fix_with_a_cut_epoch_still_judges_the_package() {
        // `bind` has epoch 32 and Rocky Linux's errata write 2.
        let osv = advisory(
            "Rocky Linux:9",
            &[
                ("bind", "2:9.16.23-18.el9_4.1"),
                ("bind-libs", "2:9.16.23-18.el9_4.1"),
            ],
        );
        let package = |ecosystem, name: &str, version: &str| PackageRef {
            ecosystem,
            source_name: Some("bind".into()),
            source_vr: (name != "bind").then(|| version.split_once(':').unwrap().1.to_owned()),
            ..rhel_pkg(name, version)
        };
        for name in ["bind", "bind-libs"] {
            let old = package(Ecosystem::Rocky(9), name, "32:9.16.23-14.el9_3.4");
            assert_eq!(
                osv_findings(&old, &osv, &no_vex())
                    .iter()
                    .map(|f| f.verdict.clone())
                    .collect::<Vec<_>>(),
                [Verdict::Affected {
                    fixed_in: Some(Version::Rpm(
                        "32:9.16.23-18.el9_4.1"
                            .parse()
                            .unwrap_or_else(|n| match n {})
                    ))
                }],
                "{name}"
            );
            let new = package(Ecosystem::Rocky(9), name, "32:9.16.23-18.el9_4.1");
            assert_eq!(osv_findings(&new, &osv, &no_vex()), [], "{name}");
        }
        // An epoch that is not the last digit is a real, older one.
        let later = package(Ecosystem::Rocky(9), "bind", "33:9.16.23-14.el9_3.4");
        assert_eq!(osv_findings(&later, &osv, &no_vex()), []);
        // Only Rocky Linux's errata cut it.
        let alma = package(Ecosystem::Alma(9), "bind", "32:9.16.23-14.el9_3.4");
        let osv = advisory("AlmaLinux:9", &[("bind", "2:9.16.23-18.el9_4.1")]);
        assert_eq!(osv_findings(&alma, &osv, &no_vex()), []);
    }

    /// A subpackage's source is asked from epoch 0 on, so advisories the build
    /// already satisfies come back too. An earlier minor's fix in one of them
    /// must not settle a CVE another advisory keeps open, as OSV would not
    /// return it for the source package itself.
    #[test]
    fn a_satisfied_advisory_does_not_settle_a_rocky_subpackage() {
        for name in ["vim", "vim-minimal"] {
            let advisories = ["2:9.1.083-5.el10_0.1", "2:9.1.083-6.el10_1.1"]
                .map(|fix| advisory("Rocky Linux:10", &[(name, fix), ("vim", fix)]));
            let osv = OsvData::from_entries(advisories.iter().flat_map(OsvData::entries).collect());
            let package = |release: &str| PackageRef {
                ecosystem: Ecosystem::Rocky(10),
                source_name: Some("vim".into()),
                source_vr: Some(format!("9.1.083-{release}")),
                ..rhel_pkg("vim-minimal", &format!("2:9.1.083-{release}"))
            };
            let found = osv_findings(&package("5.el10_0.1"), &osv, &no_vex());
            assert_eq!(
                found.iter().map(|f| f.verdict.clone()).collect::<Vec<_>>(),
                [Verdict::Affected {
                    fixed_in: Some(Version::Rpm(
                        "2:9.1.083-6.el10_1.1"
                            .parse()
                            .unwrap_or_else(|n| match n {})
                    ))
                }],
                "{name}"
            );
            assert_eq!(
                osv_findings(&package("6.el10_1.1"), &osv, &no_vex()),
                [],
                "{name}"
            );
        }
    }

    /// One advisory per list of `(package, fix)`, for the same CVE.
    fn advisories(ecosystem: &str, each: &[&[(&str, &str)]]) -> OsvData {
        OsvData::from_entries(
            each.iter()
                .flat_map(|affected| advisory(ecosystem, affected).entries())
                .collect(),
        )
    }

    fn fixed_in(findings: &[Finding]) -> Vec<Version> {
        findings
            .iter()
            .filter_map(|f| match &f.verdict {
                Verdict::Affected { fixed_in } => fixed_in.clone(),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_lowest_fix_is_reported_when_the_sources_is_comparable() {
        // `RLSA-2026:55439` files the earlier build under `curl`, and
        // `RLSA-2026:100686` names the binaries: both fix `curl-minimal`.
        for (ecosystem, name) in [
            (Ecosystem::Rocky(9), "Rocky Linux:9"),
            (Ecosystem::Alma(9), "AlmaLinux:9"),
        ] {
            let osv = advisories(
                name,
                &[
                    &[("curl", "0:7.76.1-40.el9_8.5")],
                    &[("curl-minimal", "0:7.76.1-44.el9_9.1")],
                ],
            );
            let package = PackageRef {
                ecosystem,
                source_name: Some("curl".into()),
                source_vr: matches!(ecosystem, Ecosystem::Rocky(_))
                    .then(|| "7.76.1-26.el9_3.2".to_owned()),
                ..rhel_pkg("curl-minimal", "7.76.1-26.el9_3.2")
            };
            assert_eq!(
                fixed_in(&osv_findings(&package, &osv, &no_vex())),
                [rpm_version("0:7.76.1-40.el9_8.5")],
                "{ecosystem:?}"
            );
        }
    }

    #[test]
    fn a_rocky_source_fix_is_the_lowest_by_release_whatever_its_epoch() {
        // `mod_ssl` has epoch 1 and `httpd` none: the earlier `httpd` build
        // fixes it, and is reported with the package's own epoch.
        let osv = advisories(
            "Rocky Linux:9",
            &[
                &[("httpd", "0:2.4.57-8.el9")],
                &[("mod_ssl", "1:2.4.57-11.el9_4")],
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(9),
            source_name: Some("httpd".into()),
            source_vr: Some("2.4.57-5.el9".into()),
            ..rhel_pkg("mod_ssl", "1:2.4.57-5.el9")
        };
        assert_eq!(
            fixed_in(&osv_findings(&package, &osv, &no_vex())),
            [rpm_version("1:2.4.57-8.el9")]
        );
    }

    /// The Rocky Linux main package: with whole epochs the extra question for
    /// the cut one returns every advisory, satisfied ones too.
    #[test]
    fn a_satisfied_advisory_does_not_settle_a_two_digit_epoch_package() {
        let osv = advisories(
            "Rocky Linux:9",
            &[
                &[("bind", "32:9.16.23-18.el9_4.1")],
                &[("bind", "32:9.16.23-20.el9_5")],
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(9),
            source_name: Some("bind".into()),
            ..rhel_pkg("bind", "32:9.16.23-18.el9_4.1")
        };
        assert_eq!(
            fixed_in(&osv_findings(&package, &osv, &no_vex())),
            [rpm_version("32:9.16.23-20.el9_5")]
        );
    }

    #[test]
    fn another_streams_older_fix_says_nothing_about_a_rocky_subpackage() {
        // `nodejs-devel` of stream 26: only the question for its source returns
        // the fix of stream 24, which the installed version is past.
        let osv = advisory(
            "Rocky Linux:8",
            &[("nodejs", "1:24.18.0-1.module+el8.10.0+40252+a58646bc")],
        );
        let version = "26.12.1-1.module+el8.10.0+40468+7c6d81a0";
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("nodejs".into()),
            source_vr: Some(version.into()),
            ..rhel_pkg("nodejs-devel", &format!("1:{version}"))
        };
        let assessed = osv_assess(&package, &osv, None, &no_vex());
        assert_eq!(assessed.findings, []);
        assert_eq!(assessed.resolved, []);
    }

    #[test]
    fn another_modules_fix_of_another_epoch_does_not_apply() {
        // `numpy` of the python38 module (no epoch, 1.17) says nothing about
        // the python27 one (epoch 1, 1.14); OSV compares the epochs when asked
        // for the installed version.
        let osv = advisory(
            "Rocky Linux:8",
            &[("numpy", "0:1.17.3-7.module+el8.9.0+1418+f0d66789")],
        );
        let version = "1.14.2-16.module+el8.10.0+40170+5f5fdfeb";
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("numpy".into()),
            source_vr: Some(version.into()),
            ..rhel_pkg("python2-numpy", &format!("1:{version}"))
        };
        let assessed = osv_assess(&package, &osv, None, &no_vex());
        assert_eq!(assessed.findings, []);
        assert_eq!(assessed.resolved, []);
        // The module `mod_ssl` still takes its source's fix: the same line,
        // under the source's epoch.
        let osv = advisory(
            "Rocky Linux:8",
            &[("httpd", "0:2.4.37-65.module+el8.10.0+40500+aaaaaaaa.14")],
        );
        let version = "2.4.37-65.module+el8.10.0+40402+af9563a3.13";
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("httpd".into()),
            source_vr: Some(version.into()),
            ..rhel_pkg("mod_ssl", &format!("1:{version}"))
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()).len(), 1);
    }

    #[test]
    fn an_advisory_that_lists_several_builds_still_settles_what_holds_one() {
        // `RLSA-2026:41948` lists one build per platform. Its older one settles
        // the CVE, whatever a later stream's advisory says.
        let osv = advisories(
            "Rocky Linux:8",
            &[
                &[
                    ("commons", "0:1.4-4.module+el8.3.0+74+aaaaaaaa"),
                    ("commons", "0:1.4-4.module+el8.10.0+2003+bbbbbbbb"),
                ],
                &[("commons", "0:1.5.0-5.module+el8.10.0+1811+cccccccc")],
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("commons".into()),
            ..rhel_pkg("commons", "1.4-4.module+el8.6.0+843+dddddddd")
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()), []);
    }

    #[test]
    fn another_streams_binary_fix_does_not_apply_to_a_subpackage_of_its_own_version() {
        // `rubygem-bundler` of ruby 3.0 beside the advisory of ruby 3.3: the
        // source's fix is another stream's, so whether it is affected is
        // unknown, whatever the binary's version says (ADR-0021).
        let osv = advisory(
            "Rocky Linux:8",
            &[
                ("ruby", "0:3.3.14-10.module+el8.10.0+40503+bee6a2ad"),
                (
                    "rubygem-bundler",
                    "0:2.5.22-10.module+el8.10.0+40503+bee6a2ad",
                ),
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("ruby".into()),
            source_vr: Some("3.0.7-139.module+el8.9.0+1537+0b2034bd".into()),
            ..rhel_pkg("rubygem-bundler", "2.2.24-139.module+el8.9.0+1537+0b2034bd")
        };
        assert_eq!(
            osv_findings(&package, &osv, &no_vex())[0].verdict,
            Verdict::Unverified
        );
    }

    #[test]
    fn a_satisfied_advisory_the_version_returns_leaves_nothing_unknown() {
        // `v8-devel` has a version of its own, so its source is asked from
        // epoch 0: the source's release holds the fix that can judge it, and
        // the one that cannot says nothing.
        let osv = advisories(
            "Rocky Linux:8",
            &[
                &[("nodejs", "1:12.21.0-1.module+el8.10.0+1+aaaaaaaa")],
                &[("nodejs", "1:14.16.0-1.module+el8.10.0+2+bbbbbbbb")],
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("nodejs".into()),
            source_vr: Some("22.2.0-1.module+el8.10.0+3+cccccccc".into()),
            ..rhel_pkg(
                "v8-devel",
                "3:12.4.254-1.22.2.0.1.module+el8.10.0+3+cccccccc",
            )
        };
        let assessed = osv_assess(&package, &osv, None, &no_vex());
        assert_eq!(assessed.findings, []);
        assert_eq!(assessed.resolved, []);
    }

    #[test]
    fn two_epochs_of_one_source_are_compared_as_written() {
        // `skopeo` raised its epoch from 2 to 3 and restarted its release:
        // only a package or a source without an epoch can differ from its
        // subpackage's.
        let osv = advisory("Rocky Linux:9", &[("skopeo", "2:1.22.2-8.el9_8")]);
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(9),
            source_name: Some("skopeo".into()),
            source_vr: Some("1.22.2-6.el9_9".into()),
            ..rhel_pkg("skopeo-tests", "3:1.22.2-6.el9_9")
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()), []);
    }

    #[test]
    fn a_lower_source_fix_of_a_higher_epoch_is_still_reported() {
        // Nothing the package is below can settle it, so the lowest stays.
        for ecosystem in [Ecosystem::Rocky(9), Ecosystem::Alma(9)] {
            let name = match ecosystem {
                Ecosystem::Alma(_) => "AlmaLinux:9",
                _ => "Rocky Linux:9",
            };
            let osv = advisories(
                name,
                &[
                    &[("nginx", "2:1.20.1-24.el9_7.2")],
                    &[("nginx-core", "2:1.20.1-32.el9_9.1")],
                ],
            );
            let version = "1.24.0-9.el9";
            let package = PackageRef {
                ecosystem,
                source_name: Some("nginx".into()),
                source_vr: matches!(ecosystem, Ecosystem::Rocky(_)).then(|| version.to_owned()),
                ..rhel_pkg("nginx-core", &format!("1:{version}"))
            };
            assert_eq!(
                fixed_in(&osv_findings(&package, &osv, &no_vex())),
                [rpm_version("2:1.20.1-24.el9_7.2")],
                "{ecosystem:?}"
            );
        }
    }

    #[test]
    fn a_binary_fix_of_the_stream_stands_beside_another_streams_advisory() {
        // `rubygem-psych` of ruby 2.5: its own stream's advisory names a build
        // above it, though the major of `psych` is not ruby's.
        let osv = advisories(
            "Rocky Linux:8",
            &[
                &[
                    ("ruby", "0:2.5.9-119.module+el8.10.0+40506+31b62bb5"),
                    (
                        "rubygem-psych",
                        "0:3.0.2-119.module+el8.10.0+40506+31b62bb5",
                    ),
                ],
                &[
                    ("ruby", "0:3.3.14-10.module+el8.10.0+40503+bee6a2ad"),
                    ("rubygem-psych", "0:5.1.2-10.module+el8.10.0+40503+bee6a2ad"),
                ],
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("ruby".into()),
            source_vr: Some("2.5.9-111.module+el8.9.0+1536+5f79634e".into()),
            ..rhel_pkg("rubygem-psych", "3.0.2-111.module+el8.9.0+1536+5f79634e")
        };
        assert_eq!(
            fixed_in(&osv_findings(&package, &osv, &no_vex())),
            [rpm_version("0:3.0.2-119.module+el8.10.0+40506+31b62bb5")]
        );
    }

    #[test]
    fn a_binary_fix_that_cannot_judge_does_not_set_the_sources_aside() {
        // `rubygem-psych` of ruby 3.0 on AlmaLinux: the only fix naming it is
        // of another stream, and the source's still judges, as in 1.3.1.
        let osv = advisory(
            "AlmaLinux:8",
            &[
                ("ruby", "0:3.3.8-10.module_el8.10.0+4000+aaaaaaaa"),
                ("rubygem-psych", "0:5.1.2-10.module_el8.10.0+4000+aaaaaaaa"),
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Alma(8),
            source_name: Some("ruby".into()),
            source_vr: Some("3.0.4-143.module_el8.10.0+3852+ce828b19".into()),
            ..rhel_pkg("rubygem-psych", "3.3.2-143.module_el8.10.0+3852+ce828b19")
        };
        assert_eq!(
            fixed_in(&osv_findings(&package, &osv, &no_vex())),
            [rpm_version("0:3.3.8-10.module_el8.10.0+4000+aaaaaaaa")]
        );
    }

    #[test]
    fn what_osv_returns_for_the_package_itself_always_counts() {
        // `perl` is its own source and is asked about its own version: nothing
        // OSV returned for it is dropped, even a module's fix below it.
        let osv = advisory(
            "Rocky Linux:8",
            &[("perl", "4:5.32.1-473.module+el8.10.0+1616+0d20cc68")],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("perl".into()),
            ..rhel_pkg("perl", "4:5.40.0-1.el8")
        };
        assert_eq!(
            osv_findings(&package, &osv, &no_vex())[0].verdict,
            Verdict::Unverified
        );
    }

    #[test]
    fn another_module_version_of_another_epoch_is_another_line() {
        // `sisu` 0.3.4 without an epoch is another stream's build than the
        // 0.3.3 of epoch 1, which holds its own advisory's fix.
        let osv = advisories(
            "Rocky Linux:8",
            &[
                &[("sisu", "0:0.3.4-2.module+el8.6.0+844+4401f2ed")],
                &[("sisu", "1:0.3.3-6.module+el8.6.0+843+5a13dac3")],
            ],
        );
        let version = "0.3.3-6.module+el8.6.0+843+5a13dac3";
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("sisu".into()),
            source_vr: Some(version.into()),
            ..rhel_pkg("sisu-inject", &format!("1:{version}"))
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()), []);
    }

    #[test]
    fn a_source_fix_of_another_module_line_keeps_its_epoch() {
        let subpackage = |name: &str, source: &str, epoch: &str, version: &str| PackageRef {
            ecosystem: Ecosystem::Rocky(9),
            source_name: Some(source.into()),
            source_vr: Some(version.into()),
            ..rhel_pkg(name, &format!("{epoch}:{version}"))
        };
        // One nginx module has epoch 1 and the other 2: the second's fix is
        // above the first, however the versions compare.
        let osv = advisory(
            "Rocky Linux:9",
            &[("nginx", "2:1.20.1-22.module+el9.6.0+1+aaaaaaaa")],
        );
        let module = subpackage(
            "nginx-core",
            "nginx",
            "1",
            "1.22.1-8.module+el9.7.0+40008+ca1c123e.1",
        );
        assert_eq!(
            fixed_in(&osv_findings(&module, &osv, &no_vex())),
            [rpm_version("2:1.20.1-22.module+el9.6.0+1+aaaaaaaa")]
        );
        // The same beside a later fix naming the binary: the lower one stands.
        let osv = advisories(
            "Rocky Linux:9",
            &[
                &[("nginx", "2:1.20.1-22.module+el9.6.0+1+aaaaaaaa")],
                &[("nginx-core", "2:1.20.1-24.module+el9.6.0+1+aaaaaaaa")],
            ],
        );
        assert_eq!(
            fixed_in(&osv_findings(&module, &osv, &no_vex())),
            [rpm_version("2:1.20.1-22.module+el9.6.0+1+aaaaaaaa")]
        );
        // `buildah-tests` of an old stream, without the epoch of the new one.
        let osv = advisory(
            "Rocky Linux:8",
            &[("buildah", "2:1.33.11-1.module+el8.10.0+1896+b18fa106")],
        );
        let old = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            ..subpackage(
                "buildah-tests",
                "buildah",
                "0",
                "1.11.6-10.module+el8.5.0+770+e2f49861",
            )
        };
        assert_eq!(osv_findings(&old, &osv, &no_vex())[0].verdict, {
            Verdict::Affected {
                fixed_in: Some(rpm_version("2:1.33.11-1.module+el8.10.0+1896+b18fa106")),
            }
        });
    }

    #[test]
    fn a_fix_naming_a_subpackage_wins_over_the_source_names() {
        // RHEL and AlmaLinux advisories list `httpd` beside `mod_ssl`, whose
        // epoch is higher: the lower fix says nothing about it.
        for (ecosystem, name) in [
            (Ecosystem::Rhel(9), "Red Hat:enterprise_linux:9::appstream"),
            (Ecosystem::Alma(9), "AlmaLinux:9"),
            (Ecosystem::Rocky(9), "Rocky Linux:9"),
        ] {
            let osv = advisory(
                name,
                &[("httpd", "0:2.4.57-8.el9"), ("mod_ssl", "1:2.4.57-8.el9")],
            );
            let mod_ssl = |version: &str| PackageRef {
                ecosystem,
                source_name: Some("httpd".into()),
                ..rhel_pkg("mod_ssl", version)
            };
            let found = osv_findings(&mod_ssl("1:2.4.57-5.el9"), &osv, &no_vex());
            assert_eq!(
                found.iter().map(|f| f.verdict.clone()).collect::<Vec<_>>(),
                [Verdict::Affected {
                    fixed_in: Some(Version::Rpm(
                        "1:2.4.57-8.el9".parse().unwrap_or_else(|n| match n {})
                    ))
                }],
                "{ecosystem:?}"
            );
            assert_eq!(
                osv_findings(&mod_ssl("1:2.4.57-8.el9"), &osv, &no_vex()),
                [],
                "{ecosystem:?}"
            );
        }
    }

    #[test]
    fn a_binarys_own_fix_is_not_overruled_by_a_module_fix_of_its_source() {
        let osv = advisory(
            "Rocky Linux:8",
            &[
                ("perl-libs", "4:5.26.3-423.el8"),
                ("perl", "4:5.32.1-473.module+el8.10.0+1616+0d20cc68"),
            ],
        );
        let package = PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("perl".into()),
            source_vr: Some("5.26.3-423.el8".into()),
            ..rhel_pkg("perl-libs", "4:5.26.3-423.el8")
        };
        assert_eq!(osv_findings(&package, &osv, &no_vex()), []);
    }

    #[test]
    fn a_rocky_package_outside_a_module_ignores_module_fixes() {
        // The perl:5.32 module stream says nothing about the perl 5.26 that
        // ships outside it.
        let doc = serde_json::json!({
            "id": "RLSA-2099:0002",
            "upstream": ["CVE-2099-0002"],
            "affected": [{
                "package": {"name": "perl", "ecosystem": "Rocky Linux:8"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"},
                    {"fixed": "4:5.32.1-473.module+el8.10.0+1616+0d20cc68"}
                ]}]
            }]
        });
        let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), "Rocky Linux:8").unwrap();
        let package = |name: &str, version: &str, source_vr: Option<&str>| PackageRef {
            ecosystem: Ecosystem::Rocky(8),
            source_name: Some("perl".into()),
            source_vr: source_vr.map(str::to_owned),
            ..rhel_pkg(name, version)
        };
        for outside in [
            package("perl-interpreter", "4:5.26.3-423.el8_10", None),
            package("perl-IO", "1.38-423.el8_10", Some("5.26.3-423.el8_10")),
        ] {
            assert_eq!(
                osv_findings(&outside, &osv, &no_vex())[0].verdict,
                Verdict::Unverified,
                "{}",
                outside.name
            );
        }
        let inside = package(
            "perl-interpreter",
            "4:5.32.1-400.module+el8.9.0+1+aaaaaaaa",
            None,
        );
        assert_eq!(osv_findings(&inside, &osv, &no_vex()).len(), 1);
    }

    #[test]
    fn module_fixes_stay_in_their_module_on_alma_and_rhel_too() {
        // Red Hat writes `.module+el8`, AlmaLinux `.module_el8`.
        for (ecosystem, osv_name, fix) in [
            (
                Ecosystem::Rhel(8),
                "Red Hat:enterprise_linux:8::appstream",
                "1.50-439.module+el8.10.0+21354+3ad137bb",
            ),
            (
                Ecosystem::Alma(8),
                "AlmaLinux:8",
                "1.50-439.module_el8.6.0+2766+8bf0b7ce",
            ),
        ] {
            let doc = serde_json::json!({
                "id": "RHSA-2099:0002",
                "upstream": ["CVE-2099-0002"],
                "affected": [{
                    "package": {"name": "perl-Carp", "ecosystem": osv_name},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": fix}
                    ]}]
                }]
            });
            let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), osv_name).unwrap();
            let package = |version: &str| PackageRef {
                ecosystem,
                ..rhel_pkg("perl-Carp", version)
            };
            let outside = osv_findings(&package("1.42-396.el8"), &osv, &no_vex());
            assert_eq!(outside[0].verdict, Verdict::Unverified, "{ecosystem:?}");
            // A RHEL module fix needs its stream, tested apart.
            if ecosystem == Ecosystem::Alma(8) {
                let older = format!("1.42-1{}", fix.split_once("-439").unwrap().1);
                let inside = osv_findings(&package(&older), &osv, &no_vex());
                assert!(
                    matches!(inside[0].verdict, Verdict::Affected { .. }),
                    "{older}"
                );
            }
        }
    }

    #[test]
    fn a_fix_outside_a_module_cannot_judge_a_module_package() {
        // AlmaLinux 9 `nginx:1.22` was reported affected by the fix of the
        // base `nginx` 1.20, whose epoch is higher.
        for (ecosystem, osv_name) in [
            (Ecosystem::Rhel(9), "Red Hat:enterprise_linux:9::appstream"),
            (Ecosystem::Rocky(9), "Rocky Linux:9"),
            (Ecosystem::Alma(9), "AlmaLinux:9"),
        ] {
            let doc = serde_json::json!({
                "id": "RHSA-2099:0006",
                "upstream": ["CVE-2099-0006"],
                "affected": [{
                    "package": {"name": "nginx", "ecosystem": osv_name},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": "2:1.20.1-22.el9_6.2"}
                    ]}]
                }]
            });
            let osv = OsvData::parse_advisory(doc.to_string().as_bytes(), osv_name).unwrap();
            let package = |version: &str, stream: Option<&str>| PackageRef {
                ecosystem,
                module_stream: stream.map(str::to_owned),
                ..rhel_pkg("nginx", version)
            };
            // Below the base fix it read as affected, above it as patched. A
            // package is in a module by its stream or by its release.
            for module in [
                package("1:1.22.1-5.module+el9.3.0+1+aaaaaaaa", None),
                package("2:1.22.1-5.module_el9.3.0+1+aaaaaaaa", Some("nginx:1.22")),
                package("1:1.22.1-5.el9", Some("nginx:1.22")),
            ] {
                let a = osv_assess(&module, &osv, None, &no_vex());
                assert_eq!(a.resolved, [], "{ecosystem:?} {}", module.version);
                assert_eq!(
                    a.findings[0].verdict,
                    Verdict::Unverified,
                    "{ecosystem:?} {}",
                    module.version
                );
            }
            let base = package("2:1.20.1-20.el9", None);
            assert!(matches!(
                osv_findings(&base, &osv, &no_vex())[0].verdict,
                Verdict::Affected { .. }
            ));
        }
    }

    /// Two RHSAs for one CVE (a GA and a z-stream fix), one of them also
    /// listing another package with a lower fix.
    fn rhsa_data() -> OsvData {
        let entry = |id: &str, fixes: &[(&str, &str)]| amivuln_sources::osv::OsvEntry {
            advisory: id.into(),
            cves: vec!["CVE-2023-5363".into()],
            fixed: fixes.first().map(|(_, f)| (*f).to_owned()),
            fixes: fixes
                .iter()
                .map(|(n, f)| ((*n).to_owned(), (*f).to_owned()))
                .collect(),
            severity: Some("IMPORTANT".into()),
            package_severity: Vec::new(),
            severity_from_cvss4: false,
            informational: false,
        };
        OsvData::from_entries(vec![
            entry(
                "RHSA-2024:0310",
                &[
                    ("openssl-libs", "1:3.0.7-25.el9_3"),
                    ("openssl", "1:3.0.1-1.el9"),
                ],
            ),
            entry("RHSA-2024:2447", &[("openssl-libs", "1:3.0.7-28.el9_4")]),
        ])
    }

    #[test]
    fn rhel_at_or_above_any_fix_is_patched() {
        let osv = rhsa_data();
        // Below every fix: affected, pointing at the lowest fix of this package
        // (the other package's lower fix must not leak in).
        let below = osv_findings(&rhel_pkg("openssl-libs", "1:3.0.7-24.el9"), &osv, &[]);
        assert_eq!(below.len(), 1);
        assert_eq!(below[0].severity, Severity::High);
        let fixed = match &below[0].verdict {
            Verdict::Affected { fixed_in } => fixed_in.as_ref().map(ToString::to_string),
            _ => None,
        };
        assert_eq!(fixed.as_deref(), Some("1:3.0.7-25.el9_3"));
        // Between the two fixes: the lower one already covers it.
        assert!(osv_findings(&rhel_pkg("openssl-libs", "1:3.0.7-26.el9_3"), &osv, &[]).is_empty());
        assert!(osv_findings(&rhel_pkg("openssl-libs", "1:3.0.7-28.el9_4"), &osv, &[]).is_empty());
    }

    /// Regression: OSV answers a querybatch with records that have an
    /// introduced event and no fixed event. They were dropped for lack of a
    /// fix; they are open issues, affected with nothing to upgrade to.
    #[test]
    fn an_advisory_without_any_fix_is_affected_with_no_version() {
        let osv = OsvData::from_entries(vec![amivuln_sources::osv::OsvEntry {
            advisory: "DEBIAN-CVE-2023-4806".into(),
            cves: vec!["CVE-2023-4806".into()],
            fixed: None,
            fixes: Vec::new(),
            severity: None,
            package_severity: Vec::new(),
            severity_from_cvss4: false,
            informational: false,
        }]);
        let found = osv_findings(&rhel_pkg("glibc", "2.36-9"), &osv, &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "CVE-2023-4806");
        assert!(matches!(
            found[0].verdict,
            Verdict::Affected { fixed_in: None }
        ));
    }

    fn gentoo_pkg(name: &str, slot: Option<&str>, version: &str) -> PackageRef {
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: Ecosystem::Gentoo,
            name: name.into(),
            source_name: None,
            version: Version::Gentoo(version.parse().unwrap_or_else(|n| match n {})),
            arch: None,
            slot: slot.map(str::to_owned),
            upstream: None,
            provenance: Provenance::PackageDb,
        }
    }

    fn glsa_data() -> GlsaData {
        GlsaData::load(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/glsa"),
        )
        .unwrap()
    }

    fn verdicts(a: &Assessment) -> Vec<(String, String)> {
        a.findings
            .iter()
            .chain(&a.resolved)
            .map(|f| {
                let v = match &f.verdict {
                    Verdict::Affected { fixed_in: Some(v) } => format!("affected {v}"),
                    Verdict::Affected { fixed_in: None } => "affected".to_owned(),
                    Verdict::Patched => "patched".to_owned(),
                    other => format!("{other:?}"),
                };
                (f.id.clone(), v)
            })
            .collect()
    }

    #[test]
    fn a_gentoo_package_below_the_fix_is_affected_and_at_it_is_patched() {
        let data = glsa_data();
        let old = glsa_assess(
            &gentoo_pkg("dev-python/joblib", None, "1.1.0"),
            &data,
            &no_vex(),
        );
        assert_eq!(
            verdicts(&old),
            [("CVE-2022-21797".to_owned(), "affected 1.2.0".to_owned())]
        );
        // The advisory is about this package, the fix is installed: patched,
        // and kept apart from the findings.
        let new = glsa_assess(
            &gentoo_pkg("dev-python/joblib", None, "1.2.0-r1"),
            &data,
            &no_vex(),
        );
        assert!(new.findings.is_empty());
        assert_eq!(
            verdicts(&new),
            [("CVE-2022-21797".to_owned(), "patched".to_owned())]
        );
        // A package no advisory names has nothing, not even resolved entries.
        let other = glsa_assess(
            &gentoo_pkg("dev-libs/untouched", None, "1.0"),
            &data,
            &no_vex(),
        );
        assert_eq!(other, Assessment::default());
    }

    #[test]
    fn a_range_that_names_a_slot_applies_only_to_that_slot() {
        let data = glsa_data();
        // 202501-11: php 8.2 is fixed at 8.2.24, 8.3 at 8.3.12, 8.1 at 8.1.30.
        let at = |slot: &str, version: &str| {
            let a = glsa_assess(
                &gentoo_pkg("dev-lang/php", Some(slot), version),
                &data,
                &no_vex(),
            );
            a.findings.first().map(|f| f.verdict.clone())
        };
        assert_eq!(
            at("8.2", "8.2.20"),
            Some(Verdict::Affected {
                fixed_in: Some(Version::Gentoo(
                    "8.2.24".parse().unwrap_or_else(|n| match n {})
                )),
            })
        );
        assert_eq!(at("8.2", "8.2.24"), None);
        assert!(at("8.3", "8.3.1").is_some());
        // 8.1 has an own fix; it is not judged against the 8.2 one.
        assert!(
            matches!(
                at("8.1", "8.1.2"),
                Some(Verdict::Affected { fixed_in: None })
            ),
            "no fix is published for a slot the advisory only lists as vulnerable"
        );
        // A slot the advisory never mentions is not covered at all.
        assert_eq!(at("7.4", "7.4.1"), None);
        let none = glsa_assess(
            &gentoo_pkg("dev-lang/php", Some("7.4"), "7.4.1"),
            &data,
            &no_vex(),
        );
        assert_eq!(none, Assessment::default());
    }

    #[test]
    fn revision_ranges_and_advisories_without_a_cve_are_handled() {
        let data = glsa_data();
        // dev-vcs/git: unaffected rge 2.21.1, rge 2.23.1-r1, rge 2.24.1.
        let git = |v: &str| {
            verdicts(&glsa_assess(
                &gentoo_pkg("dev-vcs/git", None, v),
                &data,
                &no_vex(),
            ))
        };
        let fixed = |v: &str| git(v).first().map(|(_, state)| state.clone());
        assert_eq!(fixed("2.23.0").as_deref(), Some("affected 2.23.1-r1"));
        assert_eq!(fixed("2.23.1").as_deref(), Some("affected 2.23.1-r1"));
        assert_eq!(fixed("2.23.1-r2").as_deref(), Some("patched"));
        assert_eq!(fixed("2.24.1").as_deref(), Some("patched"));
        assert_eq!(fixed("2.21.1-r3").as_deref(), Some("patched"));
        // An advisory that lists no CVE is reported under its own id.
        let seamonkey = glsa_assess(
            &gentoo_pkg("www-client/seamonkey", None, "2.53.0"),
            &data,
            &no_vex(),
        );
        assert_eq!(
            verdicts(&seamonkey),
            [("GLSA-202402-24".to_owned(), "affected 2.53.10.2".to_owned())]
        );
    }

    #[test]
    fn a_vex_statement_still_overrides_a_gentoo_finding() {
        let data = glsa_data();
        let vex = vec![VexStatement {
            id: "CVE-2022-21797".to_owned(),
            author: "me".to_owned(),
            justification: Some("not used".to_owned()),
        }];
        let a = glsa_assess(&gentoo_pkg("dev-python/joblib", None, "1.1.0"), &data, &vex);
        // Kept in the findings with the statement's verdict, as for every
        // other distribution; no summary counts it.
        assert!(
            matches!(a.findings.as_slice(), [f] if matches!(f.verdict, Verdict::NotAffected(_))),
            "{a:?}"
        );
    }

    fn nvd(id: &str, severity: &str) -> amivuln_sources::nvd::NvdEntry2 {
        amivuln_sources::nvd::NvdEntry2 {
            id: id.to_owned(),
            cpe_package: "bash".to_owned(),
            severity: Some(severity.to_owned()),
            score: None,
            description: String::new(),
        }
    }

    fn component(patched: &[&str], ignored: &[&str]) -> PackageRef {
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: Ecosystem::Flatpak,
            name: "org.freedesktop.Platform/25.08/bash".into(),
            source_name: None,
            version: Version::Upstream("5.3".parse().unwrap_or_else(|n| match n {})),
            arch: None,
            slot: None,
            upstream: Some(amivuln_core::UpstreamInfo {
                vendor: "gnu".into(),
                product: "bash".into(),
                patched: patched.iter().map(|s| (*s).to_owned()).collect(),
                ignored: ignored.iter().map(|s| (*s).to_owned()).collect(),
            }),
            provenance: Provenance::PackageDb,
        }
    }

    #[test]
    fn the_builders_statements_settle_what_the_nvd_lists() {
        let listed = [
            nvd("CVE-2099-0001", "HIGH"),
            nvd("CVE-2099-0002", "CRITICAL"),
            nvd("CVE-2099-0003", "LOW"),
        ];
        let a = upstream_assess(
            &component(&["CVE-2099-0002"], &["CVE-2099-0003"]),
            &listed,
            &no_vex(),
        );
        assert_eq!(
            verdicts(&a),
            [
                ("CVE-2099-0001".to_owned(), "affected".to_owned()),
                ("CVE-2099-0002".to_owned(), "patched".to_owned()),
                (
                    "CVE-2099-0003".to_owned(),
                    "NotAffected(\"ignored by the builder of the runtime\")".to_owned()
                ),
            ]
        );
        assert_eq!(a.findings[0].severity, Severity::High);
        // A patched or ignored CVE is never a finding; only the open one is.
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.resolved.len(), 2);
        // Without any statement everything the NVD lists is open.
        let open = upstream_assess(&component(&[], &[]), &listed, &no_vex());
        assert_eq!(open.findings.len(), 3);
        assert!(
            upstream_assess(&component(&[], &[]), &[], &no_vex())
                .findings
                .is_empty()
        );
    }
}
