// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loading each advisory and enrichment source, with its status.

use super::inputs::KERNEL_INPUT;
use super::unpatched::merge_reports;
use super::{
    ArchTracker, Config, DistroData, Duration, Ecosystem, EpssScores, FetchCtx, FetchError,
    Fetcher, HttpError, Kev, MAX_OSV_ADVISORIES, PackageRef, SourceId, SourceReport, SourceStatus,
    Updateinfo, changelog_location, cpu_arch, describe, fetch_cached_body, host_source_id,
    load_host_distro, load_osv, report_of, updateinfo_location, worse,
};
use amivuln_sources::redact;

/// Default endpoints.
pub(super) const ARCH_URL: &str = "https://security.archlinux.org/issues/all.json";

pub(super) const FEDORA_UPDATES: &str = "https://dl.fedoraproject.org/pub/fedora/linux/updates";

pub(super) const NVD_URL: &str = "https://services.nvd.nist.gov";

pub(super) const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

pub(super) const EPSS_URL: &str = "https://api.first.org/data/v1/epss";

/// CVE ids per EPSS request, to keep URLs short.
pub(super) const EPSS_BATCH: usize = 50;

pub(super) async fn load_distro(
    f: &Fetcher<'_>,
    eco: Ecosystem,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> (Option<DistroData>, SourceReport) {
    let required = cfg.sources.distro.required;
    let override_url = cfg.sources.distro.url.clone();
    match eco {
        Ecosystem::Debian(_)
        | Ecosystem::Ubuntu(_)
        | Ecosystem::Rocky(_)
        | Ecosystem::Alma(_)
        | Ecosystem::Rhel(_)
        | Ecosystem::Alpine(_)
        | Ecosystem::Opensuse(_)
        | Ecosystem::Go
        | Ecosystem::Crates => load_osv(f, cfg, resolved, false).await,
        Ecosystem::Gentoo => load_glsa(f, cfg),
        Ecosystem::Flatpak => load_flatpak(f, cfg, resolved).await,
        Ecosystem::Arch => {
            let url = override_url.unwrap_or_else(|| ARCH_URL.to_owned());
            match f.get(&url).await {
                Ok(d) => match ArchTracker::parse(&d.body) {
                    Ok(t) => (
                        Some(DistroData::Arch(t)),
                        report_of(SourceId::ArchTracker, required, d.status, d.age),
                    ),
                    Err(e) => (
                        None,
                        report_of(
                            SourceId::ArchTracker,
                            required,
                            SourceStatus::Failed(e.to_string()),
                            Duration::ZERO,
                        ),
                    ),
                },
                Err(e) => (
                    None,
                    report_of(
                        SourceId::ArchTracker,
                        required,
                        SourceStatus::Failed(describe(&e)),
                        Duration::ZERO,
                    ),
                ),
            }
        }
        Ecosystem::Fedora(release) => {
            let fail = |why: String| {
                (
                    None,
                    report_of(
                        SourceId::FedoraUpdateinfo,
                        required,
                        SourceStatus::Failed(why),
                        Duration::ZERO,
                    ),
                )
            };
            let base = override_url.unwrap_or_else(|| FEDORA_UPDATES.to_owned());
            let base = base.trim_end_matches('/');
            let repo = format!("{base}/{release}/Everything/{}", cpu_arch());
            let repomd = match f.get(&format!("{repo}/repodata/repomd.xml")).await {
                Ok(d) => d,
                Err(e) => return fail(describe(&e)),
            };
            let location = match updateinfo_location(&repomd.body) {
                Ok(l) => l,
                Err(e) => return fail(e.to_string()),
            };
            let blob = match f.get(&format!("{repo}/{}", location.href)).await {
                Ok(d) => d,
                Err(e) => return fail(describe(&e)),
            };
            if !location.verify(&blob.body) {
                return fail("updateinfo does not match the checksum in repomd.xml".into());
            }
            match Updateinfo::parse_zst(&blob.body) {
                Ok(i) => (
                    Some(DistroData::Fedora(i)),
                    report_of(
                        SourceId::FedoraUpdateinfo,
                        required,
                        worse(repomd.status, blob.status),
                        repomd.age.max(blob.age),
                    ),
                ),
                Err(e) => fail(e.to_string()),
            }
        }
    }
}

/// Adds to Fedora's data the fixes of the updates that `updateinfo` no longer
/// lists, from the changelogs of the same repository (ADR-0044), with the
/// declared mirrors tried in order. `None` for any other data.
pub(super) async fn load_fedora_changelog(
    f: &Fetcher<'_>,
    cfg: &Config,
    eco: Ecosystem,
    data: Option<&mut DistroData>,
    resolved: &[(String, PackageRef)],
) -> Option<SourceReport> {
    let (Ecosystem::Fedora(release), Some(DistroData::Fedora(info))) = (eco, data) else {
        return None;
    };
    let wanted: std::collections::BTreeSet<&str> = resolved
        .iter()
        .flat_map(|(_, p)| [Some(p.name.as_str()), p.source_name.as_deref()])
        .flatten()
        .collect();
    let primary = cfg.sources.distro.url.as_deref().unwrap_or(FEDORA_UPDATES);
    let mirrors = cfg.sources.distro.fallback.iter().map(String::as_str);
    let mut why = String::new();
    for base in core::iter::once(primary).chain(mirrors) {
        let repo = format!(
            "{}/{release}/Everything/{}",
            base.trim_end_matches('/'),
            cpu_arch()
        );
        match changelog_from(f, &repo, info, &wanted).await {
            Ok((status, age)) => {
                return Some(report_of(
                    SourceId::FedoraChangelog,
                    cfg.sources.distro.required,
                    status,
                    age,
                ));
            }
            Err(e) => why = e,
        }
    }
    Some(report_of(
        SourceId::FedoraChangelog,
        cfg.sources.distro.required,
        SourceStatus::Failed(why),
        Duration::ZERO,
    ))
}

async fn changelog_from(
    f: &Fetcher<'_>,
    repo: &str,
    info: &mut Updateinfo,
    wanted: &std::collections::BTreeSet<&str>,
) -> Result<(SourceStatus, Duration), String> {
    let repomd = f
        .get(&format!("{repo}/repodata/repomd.xml"))
        .await
        .map_err(|e| describe(&e))?;
    let location = changelog_location(&repomd.body).map_err(|e| e.to_string())?;
    let blob = f
        .get(&format!("{repo}/{}", location.href))
        .await
        .map_err(|e| describe(&e))?;
    if !location.verify(&blob.body) {
        return Err("other.xml does not match the checksum in repomd.xml".into());
    }
    info.add_changelog_zst(&blob.body, wanted)
        .map_err(|e| e.to_string())?;
    Ok((worse(repomd.status, blob.status), repomd.age.max(blob.age)))
}

/// Seconds between NVD requests: its limit is 5 per 30 s without a key and 50
/// with one.
const NVD_SPACING_KEYLESS: Duration = Duration::from_millis(6200);
const NVD_SPACING_KEYED: Duration = Duration::from_millis(700);
/// Requests in flight at once.
const NVD_IN_FLIGHT: usize = 8;
/// CVEs read per component; more is reported, not hidden.
const NVD_PAGE: usize = 500;

/// What one component's NVD lookup gave.
struct Lookup {
    /// The CVEs the NVD lists for it.
    found: Vec<amivuln_sources::nvd::NvdEntry2>,
    /// Why the answer cannot be trusted as complete, when it cannot.
    problem: Option<String>,
    /// Where the answer came from and how old it is, when there was one.
    fetched: Option<(SourceStatus, Duration)>,
}

/// Asks the NVD about one component, starting no earlier than the next free
/// slot of `next_start` (so requests in flight start at the NVD's pace). An
/// answer already in the cache costs no wait.
async fn nvd_lookup(
    ctx: &FetchCtx<'_>,
    base: &str,
    next_start: &std::sync::Mutex<std::time::Instant>,
    spacing: Duration,
    pkg: &PackageRef,
) -> Lookup {
    use amivuln_sources::nvd::{NvdError, cpe_name_for, parse_response, total_results};
    let name = pkg.name.as_str();
    let missing = |problem: String| Lookup {
        found: Vec::new(),
        problem: Some(problem),
        fetched: None,
    };
    let cpe = pkg
        .upstream
        .as_ref()
        .and_then(|u| cpe_name_for(&u.vendor, &u.product, &pkg.version.to_string()));
    let Some(cpe) = cpe else {
        return missing(format!("{name}: its version cannot be looked up"));
    };
    let key = format!("nvd:{cpe}");
    // `isVulnerable` keeps out the CVEs where the product only appears as a part
    // of the platform ("running with"): without it openssl 3.5.9 is listed for
    // five Apache mod_ssl CVEs.
    let url =
        format!("{base}/rest/json/cves/2.0?cpeName={cpe}&isVulnerable&resultsPerPage={NVD_PAGE}");
    let cached = matches!(
        ctx.cache.get(&key, ctx.now, ctx.policy),
        Ok(amivuln_cache::Lookup::Fresh(_))
    );
    if !cached && !ctx.offline {
        let wait = {
            let mut next = next_start
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let start = (*next).max(std::time::Instant::now());
            *next = start + spacing;
            start.saturating_duration_since(std::time::Instant::now())
        };
        tokio::time::sleep(wait).await;
    }
    let doc = match fetch_cached_body(ctx, &key, &url, None).await {
        Ok(d) => d,
        Err(e) => return missing(format!("{name}: {}", describe(&e))),
    };
    let fetched = Some((doc.status, doc.age));
    match parse_response(&doc.body, name) {
        Ok(found) => {
            let cut = total_results(&doc.body).is_some_and(|t| t > found.len());
            let problem = cut.then(|| {
                format!(
                    "{name}: the NVD lists more than the {} CVEs read",
                    found.len()
                )
            });
            Lookup {
                found,
                problem,
                fetched,
            }
        }
        Err(NvdError::NoVulnerabilities) => Lookup {
            found: Vec::new(),
            problem: None,
            fetched,
        },
        Err(e) => Lookup {
            found: Vec::new(),
            problem: Some(format!("{name}: {e}")),
            fetched,
        },
    }
}

/// The CVEs the NVD lists for each component's upstream version, in the order
/// of `resolved`.
///
/// Several requests are in flight at once (an answer takes seconds) but they
/// start at the pace the NVD allows. A component whose version cannot be put
/// in a CPE name, a list cut by the page limit, a rate limit and a failed
/// request each make the source report a failure with the component named: a
/// missing answer is never read as "no CVEs".
async fn load_flatpak(
    f: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> (Option<DistroData>, SourceReport) {
    use futures_util::StreamExt;
    let required = cfg.sources.nvd.required;
    // The rate limit belongs to nvd.nist.gov: a mirror named in the
    // configuration sets its own.
    let spacing = if cfg.sources.nvd.url.is_some() {
        Duration::ZERO
    } else if cfg.sources.nvd.api_key_file.is_some() {
        NVD_SPACING_KEYED
    } else {
        NVD_SPACING_KEYLESS
    };
    let base = cfg
        .sources
        .nvd
        .url
        .clone()
        .unwrap_or_else(|| NVD_URL.to_owned());
    let base = base.trim_end_matches('/');
    // A component's CVE list changes slowly and each answer costs seconds of the
    // NVD's rate limit: keep it a day, and use it for a week when the NVD
    // cannot be reached.
    let ctx = FetchCtx {
        http: f.nvd_http.unwrap_or(f.http),
        cache: f.cache,
        now: f.now,
        policy: amivuln_cache::Policy {
            ttl: f.policy.ttl.max(24 * 3600),
            stale_max_age: f.policy.stale_max_age.max(7 * 24 * 3600),
        },
        offline: f.offline,
        offline_db: f.offline_db,
    };
    let next_start = std::sync::Mutex::new(std::time::Instant::now());
    let lookups: Vec<Lookup> = futures_util::stream::iter(resolved.iter().map(|(_, p)| p))
        .map(|pkg| nvd_lookup(&ctx, base, &next_start, spacing, pkg))
        .buffered(NVD_IN_FLIGHT)
        .collect()
        .await;
    let mut lists = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let (mut status, mut age) = (SourceStatus::Ok, Duration::ZERO);
    for lookup in lookups {
        lists.push(lookup.found);
        problems.extend(lookup.problem);
        if let Some((s, a)) = lookup.fetched {
            status = worse(status, s);
            age = age.max(a);
        }
    }
    if !problems.is_empty() {
        let shown: Vec<&str> = problems.iter().take(3).map(String::as_str).collect();
        status = SourceStatus::Failed(format!(
            "{} of {} components not fully checked ({}{})",
            problems.len(),
            resolved.len(),
            shown.join("; "),
            if problems.len() > 3 { "; ..." } else { "" }
        ));
    }
    (
        Some(DistroData::Upstream(lists)),
        report_of(SourceId::Nvd, required, status, age),
    )
}

/// Where a Gentoo host keeps the advisories: the Portage tree's metadata.
const GLSA_DIRS: [&str; 2] = [
    "/var/db/repos/gentoo/metadata/glsa",
    "/usr/portage/metadata/glsa",
];

/// Reads the GLSAs of the host's own Portage tree (or of `path`), offline.
///
/// The tree's age is the data's age: a host that has not synchronised for
/// longer than `stale_max_age` is reported stale, and a directory that cannot
/// be read or holds no advisory is a failed source, never an empty answer.
fn load_glsa(f: &Fetcher<'_>, cfg: &Config) -> (Option<DistroData>, SourceReport) {
    let required = cfg.sources.distro.required;
    let fail = |why: String| {
        (
            None,
            report_of(
                SourceId::Glsa,
                required,
                SourceStatus::Failed(why),
                Duration::ZERO,
            ),
        )
    };
    let dir = match cfg.sources.distro.path.as_deref() {
        Some(path) => std::path::PathBuf::from(path),
        None => match GLSA_DIRS
            .iter()
            .map(std::path::Path::new)
            .find(|p| p.is_dir())
        {
            Some(found) => found.to_path_buf(),
            None => {
                return fail(format!(
                    "no Portage tree with advisories found ({}); set sources.distro.path",
                    GLSA_DIRS.join(", ")
                ));
            }
        },
    };
    let data = match amivuln_sources::glsa::GlsaData::load(&dir) {
        Ok(d) if d.is_empty() => {
            return fail(format!("{} holds no advisory", dir.display()));
        }
        Ok(d) => d,
        Err(e) => return fail(e.to_string()),
    };
    let age = data
        .updated
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(Duration::ZERO, |t| {
            Duration::from_secs(
                u64::try_from(f.now)
                    .unwrap_or(0)
                    .saturating_sub(t.as_secs()),
            )
        });
    let status = if i64::try_from(age.as_secs()).is_ok_and(|a| a > f.policy.stale_max_age) {
        SourceStatus::Stale
    } else {
        SourceStatus::Ok
    };
    (
        Some(DistroData::Glsa(data)),
        report_of(SourceId::Glsa, required, status, age),
    )
}

/// Most kernel packages named in the detail of the GLSA source.
const MAX_NAMED_KERNELS: usize = 10;

/// Fails the GLSA source when a Gentoo kernel is in scope: no advisory covers
/// one, so its empty list of findings must not read as clean (ADR-0031). The
/// owner of the running kernel is one whatever its name is.
pub(super) fn flag_unjudged_kernels(
    sources: &mut [SourceReport],
    resolved: &[(String, PackageRef)],
) {
    let kernels: std::collections::BTreeSet<String> = resolved
        .iter()
        .filter(|(input, p)| {
            p.ecosystem == Ecosystem::Gentoo
                && (input.starts_with(KERNEL_INPUT)
                    || amivuln_sources::glsa::is_kernel_package(&p.name))
        })
        .map(|(_, p)| format!("{} {}", p.name, p.version))
        .collect();
    if kernels.is_empty() {
        return;
    }
    let named: Vec<&str> = kernels
        .iter()
        .take(MAX_NAMED_KERNELS)
        .map(String::as_str)
        .collect();
    let more = match kernels.len() - named.len() {
        0 => String::new(),
        n => format!(" (and {n} more)"),
    };
    let why = format!(
        "no GLSA has covered a kernel package since 2004, so these are not judged and the result is not complete: {}{more}",
        named.join(", ")
    );
    // A disabled source stays as the user left it.
    for report in sources
        .iter_mut()
        .filter(|r| r.source == SourceId::Glsa && !matches!(r.status, SourceStatus::Skipped(_)))
    {
        // An earlier failure, a missing tree for one, keeps its own reason.
        report.status = worse(report.status.clone(), SourceStatus::Failed(why.clone()));
        report.required = true;
    }
}

/// Most CVEs looked up for mitigations in one run.
const MAX_MITIGATION_LOOKUPS: usize = 400;
/// Requests in flight at once.
const MITIGATION_IN_FLIGHT: usize = 8;
const REDHAT_URL: &str = "https://access.redhat.com";

/// What one CVE's document states: the mitigation and Red Hat's rating.
type Stated = (Option<amivuln_core::Mitigation>, amivuln_core::Severity);

/// One CVE's lookup: its id, what its document states (or why it cannot be
/// read), and where the answer came from.
type MitigationAnswer = (
    String,
    Result<Option<Stated>, String>,
    Option<(SourceStatus, Duration)>,
);

/// What Red Hat publishes for `cves`, by CVE id: mitigations and ratings.
///
/// A CVE Red Hat has no document for (404) simply has none. Any other failure,
/// a document that cannot be read, and CVEs beyond the lookup limit are named
/// in the source's detail, so a missing mitigation is never read as "none
/// exists".
pub(super) async fn load_mitigations(
    f: &Fetcher<'_>,
    cfg: &Config,
    cves: &[String],
) -> (std::collections::BTreeMap<String, Stated>, SourceReport) {
    use amivuln_sources::redhat::{document_url, parse_mitigation, parse_severity};
    use futures_util::StreamExt;
    let required = cfg.sources.mitigations.required;
    let base = cfg
        .sources
        .mitigations
        .url
        .clone()
        .unwrap_or_else(|| REDHAT_URL.to_owned());
    // A mitigation text changes rarely: keep it a week, use it for a month.
    let ctx = FetchCtx {
        http: f.http,
        cache: f.cache,
        now: f.now,
        policy: amivuln_cache::Policy {
            ttl: f.policy.ttl.max(7 * 24 * 3600),
            stale_max_age: f.policy.stale_max_age.max(30 * 24 * 3600),
        },
        offline: f.offline,
        offline_db: f.offline_db,
    };
    let asked = cves.get(..MAX_MITIGATION_LOOKUPS).unwrap_or(cves);
    let answers: Vec<MitigationAnswer> = futures_util::stream::iter(asked.iter())
        .map(|cve| {
            let ctx = &ctx;
            let base = base.as_str();
            async move {
                let Some(url) = document_url(base, cve) else {
                    return (cve.clone(), Err(format!("{cve}: not a CVE id")), None);
                };
                match fetch_cached_body(ctx, &format!("redhat-cve:{cve}"), &url, None).await {
                    Ok(doc) => {
                        let meta = Some((doc.status.clone(), doc.age));
                        match parse_mitigation(&doc.body, cve) {
                            Ok(m) => (cve.clone(), Ok(Some((m, parse_severity(&doc.body)))), meta),
                            Err(e) => (cve.clone(), Err(format!("{cve}: {e}")), meta),
                        }
                    }
                    // Red Hat has no document for this CVE.
                    Err(FetchError::Unavailable(HttpError::Status(404))) => {
                        (cve.clone(), Ok(None), None)
                    }
                    Err(e) => (cve.clone(), Err(format!("{cve}: {}", describe(&e))), None),
                }
            }
        })
        .buffered(MITIGATION_IN_FLIGHT)
        .collect()
        .await;
    let mut found = std::collections::BTreeMap::new();
    let mut problems: Vec<String> = Vec::new();
    let (mut status, mut age) = (SourceStatus::Ok, Duration::ZERO);
    for (cve, result, meta) in answers {
        match result {
            Ok(Some(m)) => {
                found.insert(cve, m);
            }
            Ok(None) => {}
            Err(e) => problems.push(e),
        }
        if let Some((s, a)) = meta {
            status = worse(status, s);
            age = age.max(a);
        }
    }
    if cves.len() > asked.len() {
        problems.push(format!(
            "{} CVEs beyond the limit of {MAX_MITIGATION_LOOKUPS} were not looked up",
            cves.len() - asked.len()
        ));
    }
    if !problems.is_empty() {
        let shown: Vec<&str> = problems.iter().take(3).map(String::as_str).collect();
        status = SourceStatus::Failed(format!(
            "{} problems ({}{})",
            problems.len(),
            shown.join("; "),
            if problems.len() > 3 { "; ..." } else { "" }
        ));
    }
    (found, report_of(SourceId::RedHatCve, required, status, age))
}

pub(super) async fn load_kev(f: &Fetcher<'_>, cfg: &Config) -> (Option<Kev>, SourceReport) {
    let c = &cfg.sources.kev;
    let url = c.url.clone().unwrap_or_else(|| KEV_URL.to_owned());
    match f.get(&url).await {
        Ok(d) => match Kev::parse(&d.body) {
            Ok(k) => (
                Some(k),
                report_of(SourceId::Kev, c.required, d.status, d.age),
            ),
            Err(e) => (
                None,
                report_of(
                    SourceId::Kev,
                    c.required,
                    SourceStatus::Failed(e.to_string()),
                    Duration::ZERO,
                ),
            ),
        },
        Err(e) => (
            None,
            report_of(
                SourceId::Kev,
                c.required,
                SourceStatus::Failed(describe(&e)),
                Duration::ZERO,
            ),
        ),
    }
}

pub(super) async fn load_epss(
    f: &Fetcher<'_>,
    cfg: &Config,
    cves: &[String],
) -> (Option<EpssScores>, SourceReport) {
    let c = &cfg.sources.epss;
    let base = c.url.clone().unwrap_or_else(|| EPSS_URL.to_owned());
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    let mut merged: Vec<EpssScores> = Vec::new();
    for batch in cves.chunks(EPSS_BATCH) {
        let query = format!("?cve={}", batch.join(","));
        let key = format!("{}{query}", redact::key(&base));
        match f.get_as(&key, &format!("{base}{query}")).await {
            Ok(d) => match EpssScores::parse(&d.body) {
                Ok(s) => {
                    merged.push(s);
                    status = worse(status, d.status);
                    age = age.max(d.age);
                }
                Err(e) => status = worse(status, SourceStatus::Failed(e.to_string())),
            },
            Err(e) => status = worse(status, SourceStatus::Failed(describe(&e))),
        }
    }
    let scores = merged
        .into_iter()
        .fold(EpssScores::default(), EpssScores::merged);
    (
        Some(scores),
        report_of(SourceId::Epss, c.required, status, age),
    )
}

/// One pass per distribution (and Fedora release) for packages whose data is
/// not the host's and not OSV: the ecosystem and the data its source returned.
/// A source asked for several releases is reported once.
pub(super) async fn load_foreign(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    host: Ecosystem,
    other_resolved: &[(String, PackageRef)],
    sources: &mut Vec<SourceReport>,
) -> Vec<(Ecosystem, DistroData)> {
    let mut ecosystems: Vec<Ecosystem> = other_resolved.iter().map(|(_, p)| p.ecosystem).collect();
    ecosystems.sort_by_key(|e| format!("{e:?}"));
    ecosystems.dedup();
    let mut foreign = Vec::new();
    for eco in ecosystems {
        let group: Vec<(String, PackageRef)> = other_resolved
            .iter()
            .filter(|(_, p)| p.ecosystem == eco)
            .cloned()
            .collect();
        // The configured distro endpoint and its mirrors belong to the host's
        // distribution: another release of it uses them, another one does not.
        let (data, report) = if host_source_id(eco) == host_source_id(host) {
            load_host_distro(fetcher, cfg, eco, &group).await
        } else {
            let mut attempt = cfg.clone();
            attempt.sources.distro.url = None;
            let (data, report) = load_distro(fetcher, eco, &attempt, &group).await;
            (data, Some(report))
        };
        let mut data = data;
        let changelog = load_fedora_changelog(fetcher, cfg, eco, data.as_mut(), &group).await;
        for report in report.into_iter().chain(changelog) {
            match sources.iter_mut().find(|s| s.source == report.source) {
                Some(earlier) => *earlier = merge_reports(earlier.clone(), report),
                None => sources.push(report),
            }
        }
        if let Some(data) = data {
            foreign.push((eco, data));
        }
    }
    foreign
}

/// Loads KEV and EPSS with failover over their mirrors, when there are CVE
/// ids to enrich. Sources that are disabled are simply skipped.
pub(super) async fn load_enrichment(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    cves: &[String],
) -> (Option<Kev>, Option<EpssScores>, Vec<SourceReport>) {
    let mut sources = Vec::new();
    let mut kev = None;
    let mut epss = None;
    if cves.is_empty() {
        return (kev, epss, sources);
    }
    if cfg.sources.kev.enabled {
        let mut attempt = cfg.clone();
        let mut latest = load_kev(fetcher, &attempt).await;
        for mirror_url in &cfg.sources.kev.fallback {
            if !matches!(latest.1.status, SourceStatus::Failed(_)) {
                break;
            }
            attempt.sources.kev.url = Some(mirror_url.clone());
            latest = load_kev(fetcher, &attempt).await;
        }
        let (k, rep) = latest;
        kev = k;
        sources.push(rep);
    }
    if cfg.sources.epss.enabled {
        let mut attempt = cfg.clone();
        let mut latest = load_epss(fetcher, &attempt, cves).await;
        for mirror_url in &cfg.sources.epss.fallback {
            if !matches!(latest.1.status, SourceStatus::Failed(_)) {
                break;
            }
            attempt.sources.epss.url = Some(mirror_url.clone());
            latest = load_epss(fetcher, &attempt, cves).await;
        }
        let (e, rep) = latest;
        epss = e;
        sources.push(rep);
    }
    (kev, epss, sources)
}

/// Loads the NVD entries for string heuristic targets, keyed by product name.
pub(super) async fn load_and_map_nvd(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
    sources: &mut Vec<SourceReport>,
) -> std::collections::BTreeMap<String, Vec<amivuln_sources::nvd::NvdEntry2>> {
    let heuristic: Vec<(String, PackageRef)> = resolved
        .iter()
        .filter(|(_, p)| p.provenance == amivuln_core::Provenance::StringHeuristic)
        .cloned()
        .collect();
    let mut nvd_data = std::collections::BTreeMap::new();
    if heuristic.is_empty() || !cfg.sources.nvd.enabled {
        return nvd_data;
    }
    let (nvd_entries, rep) = load_nvd(fetcher, cfg, &heuristic).await;
    sources.push(rep);
    for entry in nvd_entries {
        nvd_data
            .entry(entry.cpe_package.clone())
            .or_default()
            .push(entry);
    }
    nvd_data
}

/// Loads the NVD 2.0 API entries for a set of string heuristic targets.
/// The CPE name is built from the curated mapping table; a package the
/// table does not cover is skipped.
pub(super) async fn load_nvd(
    f: &Fetcher<'_>,
    cfg: &Config,
    heuristic: &[(String, PackageRef)],
) -> (Vec<amivuln_sources::nvd::NvdEntry2>, SourceReport) {
    use amivuln_sources::nvd::{NvdError, cpe_name};
    let required = cfg.sources.nvd.required;
    let fail = |why: String| {
        (
            Vec::new(),
            report_of(
                SourceId::Nvd,
                required,
                SourceStatus::Failed(why),
                Duration::ZERO,
            ),
        )
    };
    let base = cfg
        .sources
        .nvd
        .url
        .clone()
        .unwrap_or_else(|| NVD_URL.to_owned());
    let base = base.trim_end_matches('/');
    let mut entries = Vec::new();
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    for (_, pkg) in heuristic {
        let Some(cpe) = cpe_name(&pkg.name, &pkg.version.to_string()) else {
            continue;
        };
        let key = format!("nvd:{cpe}");
        let url = format!("{base}/rest/json/cves/2.0?cpeName={cpe}&resultsPerPage=200");
        let doc = match fetch_cached_body(
            &FetchCtx {
                http: f.http,
                cache: f.cache,
                now: f.now,
                policy: f.policy,
                offline: f.offline,
                offline_db: f.offline_db,
            },
            &key,
            &url,
            None,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return fail(describe(&e)),
        };
        match amivuln_sources::nvd::parse_response(&doc.body, &pkg.name) {
            Ok(mut found) => {
                status = worse(status, doc.status);
                age = age.max(doc.age);
                entries.append(&mut found);
            }
            Err(NvdError::Invalid(e)) => {
                status = worse(status, SourceStatus::Failed(e));
            }
            Err(NvdError::TooLarge(n)) => {
                status = worse(
                    status,
                    SourceStatus::Failed(format!("response too large: {n}")),
                );
            }
            Err(NvdError::NoVulnerabilities) => {}
        }
    }
    if entries.len() > MAX_OSV_ADVISORIES {
        status = worse(
            status,
            SourceStatus::Failed(format!(
                "{} NVD entries exceeded the fetch limit of {MAX_OSV_ADVISORIES}",
                entries.len()
            )),
        );
    }
    (entries, report_of(SourceId::Nvd, required, status, age))
}
