// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resolving targets, fetching sources and evaluating packages. Shared by
//! `check`, `cve`, `pending` and the other commands that need findings.

use amivuln_sources::redact;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use amivuln_cache::{Cache, Policy as CachePolicy};
use amivuln_core::VexStatement;
use amivuln_core::i18n::{tr, tr_args};
use amivuln_core::{
    Ecosystem, ExitCode, Finding, PackageRef, Severity, SourceId, SourceReport, SourceStatus,
    TargetReport, Unresolved, Verdict, sort_findings,
};
use amivuln_resolve::{
    ApkResolver, DpkgResolver, PackageResolver, PacmanResolver, PortageResolver, ResolveError,
    RpmResolver, SystemRunner, Target, exe_for_unit, from_name_version, from_purl,
    language_packages, package_from_note, parse_target,
};
use amivuln_sources::arch::ArchTracker;
use amivuln_sources::epss::EpssScores;
use amivuln_sources::fedora::{Updateinfo, changelog_location, updateinfo_location};
use amivuln_sources::fetch::{FetchCtx, FetchError, Fetched, fetch_cached_body};
use amivuln_sources::http::{HttpClient, HttpConfig, HttpError, same_origin};
use amivuln_sources::kev::Kev;
use amivuln_sources::osv::OsvData;
use amivuln_sources::redhat_oval::{ModuleBuilds, UnpatchedIndex};
use amivuln_sources::resilience::{BreakerPolicy, RetryPolicy};

use crate::app::{Env, Settings, cache_path, cpu_arch, say};
use crate::cli::{Cli, Global};
use crate::config::Config;
use crate::pipeline::{
    Assessment, arch_assess, enrich, fedora_assess, glsa_assess, nvd_severity, osv_assess,
    upstream_assess,
};

mod apollo;
mod inputs;
mod osv;
mod rebuild;
mod resolve;
mod sources;
mod support;
mod unpatched;

pub(crate) use inputs::{mark_running_kernel, resolve_scope};
use osv::{MAX_OSV_ADVISORIES, load_osv};
pub(crate) use resolve::{expand_targets, owners, resolve_all, running_services};
use sources::{
    NVD_URL, flag_unjudged_kernels, load_and_map_nvd, load_distro, load_enrichment,
    load_fedora_changelog, load_foreign, load_mitigations,
};

/// What a scan produced.
pub(crate) struct Evaluated {
    /// One report per resolved package.
    pub(crate) targets: Vec<TargetReport>,
    /// One entry per consulted source.
    pub(crate) sources: Vec<SourceReport>,
    /// The ids from the probe list that the distribution data has a record of.
    pub(crate) known: Vec<String>,
}

/// Distro data, loaded once per run.
enum DistroData {
    Arch(ArchTracker),
    Fedora(Updateinfo),
    Glsa(amivuln_sources::glsa::GlsaData),
    /// One entry per package, in the order of the resolved list: the CVEs the
    /// NVD lists for its upstream version.
    Upstream(Vec<Vec<amivuln_sources::nvd::NvdEntry2>>),
    /// One entry per package, in the order of the resolved list: an advisory
    /// found for package A must never be judged against package B.
    Osv(Vec<OsvData>),
}

impl DistroData {
    fn knows(&self, cve: &str) -> bool {
        match self {
            Self::Arch(t) => t.knows(cve),
            Self::Fedora(i) => i.knows(cve),
            Self::Glsa(g) => g.knows(cve),
            Self::Upstream(list) => list.iter().flatten().any(|e| e.id == cve),
            Self::Osv(list) => list.iter().any(|o| o.knows(cve)),
        }
    }
}

fn report_of(
    source: SourceId,
    required: bool,
    status: SourceStatus,
    age: Duration,
) -> SourceReport {
    SourceReport {
        source,
        status,
        age,
        required,
    }
}

fn worse(a: SourceStatus, b: SourceStatus) -> SourceStatus {
    match (&a, &b) {
        (SourceStatus::Failed(_), _) => a,
        (_, SourceStatus::Failed(_)) => b,
        (SourceStatus::Stale, _) | (_, SourceStatus::Stale) => SourceStatus::Stale,
        _ => a,
    }
}

fn describe(e: &FetchError) -> String {
    e.to_string()
}

struct Fetcher<'a> {
    http: &'a HttpClient,
    cache: &'a Cache,
    now: i64,
    policy: CachePolicy,
    offline: bool,
    /// The installed offline database, consulted when offline.
    offline_db: Option<&'a Cache>,
    /// A client that carries the NVD API key, when one is configured.
    nvd_http: Option<&'a HttpClient>,
}

impl Fetcher<'_> {
    fn ctx(&self) -> FetchCtx<'_> {
        FetchCtx {
            http: self.http,
            cache: self.cache,
            now: self.now,
            policy: self.policy,
            offline: self.offline,
            offline_db: self.offline_db,
        }
    }

    /// `url` from the cache or the network. Its cache key holds no secret.
    async fn get(&self, url: &str) -> Result<Fetched, FetchError> {
        self.get_as(&redact::key(url), url).await
    }

    async fn get_as(&self, key: &str, url: &str) -> Result<Fetched, FetchError> {
        fetch_cached_body(
            &FetchCtx {
                http: self.http,
                cache: self.cache,
                now: self.now,
                policy: self.policy,
                offline: self.offline,
                offline_db: self.offline_db,
            },
            key,
            url,
            None,
        )
        .await
    }
}

/// Resolved packages (with the input that named them) and the inputs that failed.
pub(crate) type Scope = (Vec<(String, PackageRef)>, Vec<Unresolved>);

/// Fetches every source and evaluates every resolved package.
/// The source a host ecosystem's distribution data comes from.
fn host_source_id(eco: Ecosystem) -> SourceId {
    match eco {
        Ecosystem::Arch => SourceId::ArchTracker,
        Ecosystem::Gentoo => SourceId::Glsa,
        Ecosystem::Flatpak => SourceId::Nvd,
        Ecosystem::Fedora(_) => SourceId::FedoraUpdateinfo,
        Ecosystem::Debian(_)
        | Ecosystem::Ubuntu(_)
        | Ecosystem::Rocky(_)
        | Ecosystem::Alma(_)
        | Ecosystem::Rhel(_)
        | Ecosystem::Go
        | Ecosystem::Crates
        | Ecosystem::Alpine(_)
        | Ecosystem::Opensuse(_) => SourceId::Osv,
    }
}

/// Packages judged by the host's data, packages with their own OSV pass, and
/// whether such a separate pass exists.
type LanguageSplit = (Vec<(String, PackageRef)>, Vec<(String, PackageRef)>, bool);

/// Whether the data loaded for the host judges a package of `eco`: the same
/// source, and for Fedora, which publishes its advisories per release, the same
/// release too. Language packages never are.
fn judged_by_host(host: Ecosystem, eco: Ecosystem) -> bool {
    match eco {
        Ecosystem::Fedora(_) => eco == host,
        _ => !eco.is_language() && host_source_id(eco) == host_source_id(host),
    }
}

/// True for a package whose distribution data is not OSV (Fedora, Arch).
fn served_by_other_distro(pkg: &PackageRef) -> bool {
    !pkg.ecosystem.is_language() && host_source_id(pkg.ecosystem) != SourceId::Osv
}

/// Splits the resolved packages into those the host's distribution data judges
/// and those that get an OSV pass of their own (Go modules and crates on a
/// host whose own source is not OSV). On OSV hosts everything shares one pass.
fn split_language(eco: Ecosystem, resolved: &[(String, PackageRef)]) -> LanguageSplit {
    // Packages the host's data cannot judge get a pass of their own: Debian
    // packages on a Fedora host or another Fedora release (a `--container`
    // scan), and Go or Rust crates anywhere.
    let separate = resolved
        .iter()
        .any(|(_, p)| !judged_by_host(eco, p.ecosystem));
    let pick = |own_source: bool| -> Vec<(String, PackageRef)> {
        resolved
            .iter()
            .filter(|(_, p)| !separate || judged_by_host(eco, p.ecosystem) != own_source)
            .cloned()
            .collect()
    };
    let language = if separate { pick(true) } else { Vec::new() };
    (pick(false), language, separate)
}

/// The data each group of packages is judged by.
struct Judging<'a> {
    /// The host's distribution.
    distro: Option<&'a DistroData>,
    /// OSV, for language packages and OSV distributions under another host.
    language: Option<&'a DistroData>,
    /// Fedora or Arch data for images of those distributions.
    foreign: &'a [(Ecosystem, DistroData)],
    /// Red Hat's file of each RHEL release among the packages.
    unfixed: &'a Unfixed,
    /// The module streams of Rocky Linux's own module builds.
    rocky_builds: Option<&'a ModuleBuilds>,
    /// The module streams of `AlmaLinux`'s own module builds.
    alma_builds: Option<&'a ModuleBuilds>,
}

/// Red Hat's OVAL file of each release, with its report.
type Unfixed = std::collections::BTreeMap<u16, (Option<UnpatchedIndex>, SourceReport)>;

/// What `data` says about `pkg`. `index` is the package's place among those the
/// same OSV pass was asked about.
fn assess(
    pkg: &PackageRef,
    data: Option<&DistroData>,
    index: usize,
    builds: Option<&ModuleBuilds>,
    vex: &[VexStatement],
) -> Assessment {
    match data {
        Some(DistroData::Arch(t)) => arch_assess(pkg, t, vex),
        Some(DistroData::Fedora(i)) => fedora_assess(pkg, i, vex),
        Some(DistroData::Glsa(g)) => glsa_assess(pkg, g, vex),
        Some(DistroData::Upstream(list)) => list
            .get(index)
            .map_or_else(Assessment::default, |e| upstream_assess(pkg, e, vex)),
        Some(DistroData::Osv(list)) => list
            .get(index)
            .map_or_else(Assessment::default, |o| osv_assess(pkg, o, builds, vex)),
        None => Assessment::default(),
    }
}

/// One report per resolved package, each judged by the data that applies to it.
fn build_reports(
    resolved: &[(String, PackageRef)],
    separate_lang: bool,
    host: Ecosystem,
    judging: &Judging<'_>,
    nvd_data: &std::collections::BTreeMap<String, Vec<amivuln_sources::nvd::NvdEntry2>>,
    vex: &[VexStatement],
) -> Vec<TargetReport> {
    let Judging {
        distro: data,
        language: lang_data,
        foreign,
        unfixed,
        rocky_builds,
        alma_builds,
    } = *judging;
    let (mut distro_index, mut lang_index) = (0usize, 0usize);
    let mut foreign_index: std::collections::HashMap<Ecosystem, usize> =
        std::collections::HashMap::new();
    resolved
        .iter()
        .map(|(input, pkg)| {
            let builds = if matches!(pkg.ecosystem, Ecosystem::Rocky(_)) {
                rocky_builds
            } else if matches!(pkg.ecosystem, Ecosystem::Alma(_)) {
                alma_builds
            } else {
                unpatched::release_of(pkg.ecosystem)
                    .and_then(|release| unfixed.get(&release)?.0.as_ref()?.module_builds())
            };
            // The same rule as `split_language`.
            let own_pass = separate_lang && !judged_by_host(host, pkg.ecosystem);
            let Assessment {
                mut findings,
                resolved,
            } = if own_pass && served_by_other_distro(pkg) {
                // A Fedora or Arch package under another family or release: it
                // is judged by the data of its own distribution.
                let slot = foreign_index.entry(pkg.ecosystem).or_default();
                let own_data = foreign
                    .iter()
                    .find(|(e, _)| *e == pkg.ecosystem)
                    .map(|(_, d)| d);
                let a = assess(pkg, own_data, *slot, builds, vex);
                *slot += 1;
                a
            } else if own_pass {
                let a = assess(pkg, lang_data, lang_index, builds, vex);
                lang_index += 1;
                a
            } else {
                let a = assess(pkg, data, distro_index, builds, vex);
                distro_index += 1;
                a
            };
            // NVD fallback: products with no distro data (the string
            // heuristic targets) get their CVEs from the NVD 2.0 API.
            if pkg.provenance == amivuln_core::Provenance::StringHeuristic
                && let Some(entries) = nvd_data.get(&pkg.name)
            {
                for entry in entries {
                    let severity = nvd_severity(entry.severity.as_deref());
                    findings.push(Finding::new(
                        entry.id.clone(),
                        severity,
                        Verdict::Affected { fixed_in: None },
                    ));
                }
                sort_findings(&mut findings);
            }
            TargetReport {
                input: input.clone(),
                package: pkg.clone(),
                findings,
                resolved,
                running_kernel: false,
            }
        })
        .collect()
}

/// What Red Hat publishes about the CVEs still open in `reports`, when it was
/// asked for. Only an open CVE is worth one: a fixed one needs
/// none. The source's report is added to `sources`.
async fn mitigations_for(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    reports: &[TargetReport],
    sources: &mut Vec<SourceReport>,
) -> std::collections::BTreeMap<String, (Option<amivuln_core::Mitigation>, Severity)> {
    if !cfg.sources.mitigations.enabled {
        return std::collections::BTreeMap::new();
    }
    let mut open: Vec<String> = reports
        .iter()
        .flat_map(|t| &t.findings)
        .filter(|f| matches!(f.verdict, Verdict::Affected { .. }))
        .map(|f| f.id.clone())
        .filter(|id| id.starts_with("CVE-"))
        .collect();
    open.sort_unstable();
    open.dedup();
    let (found, report) = load_mitigations(fetcher, cfg, &open).await;
    sources.push(report);
    found
}

/// The host's distribution data and its report, with the declared mirrors
/// tried in order after a failed primary. Nothing is loaded when no package
/// needs it, and a disabled source is reported as skipped.
async fn load_host_distro(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    eco: Ecosystem,
    resolved: &[(String, PackageRef)],
) -> (Option<DistroData>, Option<SourceReport>) {
    if resolved.is_empty() {
        return (None, None);
    }
    if !cfg.sources.distro.enabled {
        let skipped = report_of(
            host_source_id(eco),
            false,
            SourceStatus::Skipped("disabled".into()),
            Duration::ZERO,
        );
        return (None, Some(skipped));
    }
    let mut attempt = cfg.clone();
    let mut latest = load_distro(fetcher, eco, &attempt, resolved).await;
    for mirror_url in &cfg.sources.distro.fallback {
        if !matches!(latest.1.status, SourceStatus::Failed(_)) {
            break;
        }
        attempt.sources.distro.url = Some(mirror_url.clone());
        latest = load_distro(fetcher, eco, &attempt, resolved).await;
    }
    (latest.0, Some(latest.1))
}

/// `AlmaLinux` 10 advisories, in OSV and in Alma's own errata, often name only
/// the noarch packages of an update, so a vulnerable binary such as `glibc`
/// reads as clean: OSV is reported as a failed required source, and what was
/// found is kept (ADR-0024). It is applied to the final report so that a mirror
/// is not asked again and cannot replace the findings with a failure.
fn mark_alma_10(resolved: &[(String, PackageRef)], sources: &mut [SourceReport]) {
    if !resolved
        .iter()
        .any(|(_, p)| p.ecosystem == Ecosystem::Alma(10))
    {
        return;
    }
    let why = "AlmaLinux 10 errata omit binary packages, so a vulnerable package can read as clean and the result is not complete";
    for report in sources {
        if report.source == SourceId::Osv && !matches!(report.status, SourceStatus::Skipped(_)) {
            let status = std::mem::replace(&mut report.status, SourceStatus::Ok);
            report.status = worse(status, SourceStatus::Failed(why.to_owned()));
            report.required = true;
        }
    }
}

/// Alpine's security database lists only the fixes it has released, so a CVE
/// with no fix yet is not seen (ADR-0043): said, so that a clean result is not
/// read as more than it is. Nothing could be asked, so it fails nothing.
fn alpine_lower_bound(reports: &[TargetReport]) -> Option<SourceReport> {
    let alpine = reports
        .iter()
        .any(|t| matches!(t.package.ecosystem, Ecosystem::Alpine(_)));
    alpine.then(|| {
        let why = "Alpine's security database lists released fixes only, so a CVE with no fix yet is not seen: the result is a lower bound";
        report_of(
            SourceId::AlpineUnfixed,
            false,
            SourceStatus::Skipped(why.to_owned()),
            Duration::ZERO,
        )
    })
}

/// Fedora's repository names the CVEs of each package's last update and last
/// changelog entries only (ADR-0044): said, like Alpine's gap.
fn fedora_lower_bound(reports: &[TargetReport]) -> Option<SourceReport> {
    let fedora = reports
        .iter()
        .any(|t| matches!(t.package.ecosystem, Ecosystem::Fedora(_)));
    fedora.then(|| {
        let why = "Fedora's data names the CVEs of each package's last update and last changelog entries only, and Bodhi is not read: the result is a lower bound";
        report_of(
            SourceId::Bodhi,
            false,
            SourceStatus::Skipped(why.to_owned()),
            Duration::ZERO,
        )
    })
}

/// Red Hat's OVAL file of each release among the packages, whatever the host
/// is. It is read before they are judged: it tells the stream of a module fix.
async fn load_unfixed(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> Unfixed {
    let releases: std::collections::BTreeSet<u16> = resolved
        .iter()
        .filter_map(|(_, p)| unpatched::release_of(p.ecosystem))
        .collect();
    let mut files = Unfixed::new();
    for release in releases {
        let file = unpatched::load_unpatched(fetcher, cfg, release, resolved).await;
        files.insert(release, file);
    }
    files
}

/// Adds the CVEs Red Hat has not fixed, which are not in OSV, and returns the
/// one report of the files.
fn add_unfixed(
    files: Unfixed,
    reports: &mut [TargetReport],
    vex: &[VexStatement],
) -> Option<SourceReport> {
    let mut combined: Option<SourceReport> = None;
    for (release, (index, mut report)) in files {
        // Without its stream a module package's unfixed CVEs cannot be read,
        // which must not pass as complete.
        if !matches!(report.status, SourceStatus::Skipped(_))
            && unpatched::stream_unknown(reports, release)
        {
            report.status = SourceStatus::Failed(
                "a package of a module stream is given without the stream, so its unfixed CVEs cannot be read, nor on RHEL its module fixes judged, and the result is not complete"
                    .to_owned(),
            );
            report.required = true;
        }
        if index
            .as_ref()
            .and_then(UnpatchedIndex::module_builds)
            .is_none()
            && unpatched::needs_builds(reports, release)
        {
            report = unpatched::without_builds(report);
        }
        combined = Some(match combined {
            Some(earlier) => unpatched::merge_reports(earlier, report),
            None => report,
        });
        if let Some(index) = index {
            unpatched::add_unpatched(reports, release, &index, vex);
        }
    }
    combined
}

/// Rates what the distribution's data leaves unrated, joining the report of
/// the source that was asked with an earlier one of it.
async fn add_ratings(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    reports: &mut [TargetReport],
    sources: &mut Vec<SourceReport>,
) {
    let Some(rating) = osv::rate_fedora_findings(fetcher, cfg, reports).await else {
        return;
    };
    match sources.iter_mut().find(|s| s.source == rating.source) {
        Some(earlier) => *earlier = unpatched::merge_reports(earlier.clone(), rating),
        None => sources.push(rating),
    }
}

/// Adds KEV, EPSS and what Red Hat publishes to each finding, and sorts them.
fn finish_findings(
    reports: &mut [TargetReport],
    kev: Option<&Kev>,
    epss: Option<&EpssScores>,
    stated: &std::collections::BTreeMap<String, (Option<amivuln_core::Mitigation>, Severity)>,
) {
    for t in reports {
        enrich(&mut t.findings, kev, epss);
        // A Fedora changelog names no severity; Red Hat rates the CVE for both.
        let fedora = matches!(t.package.ecosystem, Ecosystem::Fedora(_));
        for f in &mut t.findings {
            let Some((mitigation, severity)) = stated.get(&f.id) else {
                continue;
            };
            f.mitigation = mitigation.clone();
            if fedora && f.severity == Severity::Unknown {
                f.severity = *severity;
            }
        }
        sort_findings(&mut t.findings);
    }
}

async fn gather(
    fetcher: &Fetcher<'_>,
    cfg: &Config,
    eco: Ecosystem,
    resolved: &[(String, PackageRef)],
    probe: &[String],
    vex: &[VexStatement],
) -> Evaluated {
    let mut sources = Vec::new();
    if resolved.is_empty() {
        return Evaluated {
            targets: Vec::new(),
            sources,
            known: Vec::new(),
        };
    }
    let (distro_resolved, lang_resolved, separate_lang) = split_language(eco, resolved);
    let (mut data, rep) = load_host_distro(fetcher, cfg, eco, &distro_resolved).await;
    sources.extend(rep);
    sources.extend(load_fedora_changelog(fetcher, cfg, eco, data.as_mut(), &distro_resolved).await);
    // Packages of a Fedora or Arch image the host's data cannot judge use
    // their own distribution's data, one pass per distribution.
    let (other_resolved, lang_resolved): (Vec<_>, Vec<_>) = lang_resolved
        .into_iter()
        .partition(|(_, p)| served_by_other_distro(p));
    let foreign = load_foreign(fetcher, cfg, eco, &other_resolved, &mut sources).await;
    flag_unjudged_kernels(&mut sources, resolved);
    let lang_data = if lang_resolved.is_empty() {
        None
    } else {
        let mut attempt = cfg.clone();
        let mut latest = load_osv(fetcher, &attempt, &lang_resolved, true).await;
        for mirror_url in &cfg.sources.osv.fallback {
            if !matches!(latest.1.status, SourceStatus::Failed(_)) {
                break;
            }
            attempt.sources.osv.url = Some(mirror_url.clone());
            latest = load_osv(fetcher, &attempt, &lang_resolved, true).await;
        }
        let (d, r) = latest;
        sources.push(r);
        d
    };
    mark_alma_10(resolved, &mut sources);
    support::fail_ended_releases(&mut sources, resolved, fetcher.now);
    let known: Vec<String> = probe
        .iter()
        .filter(|c| {
            data.iter()
                .chain(foreign.iter().map(|(_, d)| d))
                .any(|d| d.knows(c))
        })
        .cloned()
        .collect();

    let mut nvd_data = std::collections::BTreeMap::new();
    if resolved
        .iter()
        .any(|(_, p)| p.provenance == amivuln_core::Provenance::StringHeuristic)
    {
        nvd_data = load_and_map_nvd(fetcher, cfg, resolved, &mut sources).await;
    }
    let unfixed = load_unfixed(fetcher, cfg, resolved).await;
    let (rocky_builds, rocky_report) =
        apollo::load_rocky_builds(fetcher, cfg, &distro_resolved, data.as_ref()).await;
    sources.extend(rocky_report);
    let (alma_builds, alma_report) = apollo::load_alma_builds(fetcher, cfg, &distro_resolved).await;
    sources.extend(alma_report);
    let mut reports = build_reports(
        resolved,
        separate_lang,
        eco,
        &Judging {
            distro: data.as_ref(),
            language: lang_data.as_ref(),
            foreign: &foreign,
            unfixed: &unfixed,
            rocky_builds: rocky_builds.as_ref(),
            alma_builds: alma_builds.as_ref(),
        },
        &nvd_data,
        vex,
    );

    sources.extend(rebuild::add_fixes(fetcher, cfg, &mut reports, &unfixed, vex).await);
    sources.extend(add_unfixed(unfixed, &mut reports, vex));
    sources.extend(alpine_lower_bound(&reports));
    sources.extend(fedora_lower_bound(&reports));
    add_ratings(fetcher, cfg, &mut reports, &mut sources).await;

    // KEV and EPSS know CVE ids only; a language advisory without a CVE alias
    // keeps its own id and is not looked up there.
    let mut cves: Vec<String> = reports
        .iter()
        .flat_map(|t| t.findings.iter().map(|f| f.id.clone()))
        .filter(|id| id.starts_with("CVE-"))
        .collect();
    cves.sort_unstable();
    cves.dedup();

    let (kev, epss, enrichment_reports) = load_enrichment(fetcher, cfg, &cves).await;
    sources.extend(enrichment_reports);
    let stated = mitigations_for(fetcher, cfg, &reports, &mut sources).await;
    finish_findings(&mut reports, kev.as_ref(), epss.as_ref(), &stated);
    Evaluated {
        targets: reports,
        sources,
        known,
    }
}

/// The HTTP settings every outgoing request shares: timeout, proxy, extra CA,
/// User-Agent suffix, retries and breaker. The webhook uses it too, so it works
/// wherever the scan does.
pub(crate) fn http_config(s: &Settings) -> Result<HttpConfig, String> {
    let ca_pem = match &s.config.network.ca_file {
        Some(path) => Some(read_ca_file(path)?),
        None => None,
    };
    Ok(HttpConfig {
        timeout: s.timeout,
        allow_insecure: s.config.network.allow_insecure_http,
        proxy: s.config.network.proxy.clone(),
        ca_pem,
        user_agent_suffix: s.config.network.user_agent_suffix.clone(),
        retry: RetryPolicy {
            retries: s.net.retries,
            ..RetryPolicy::default()
        },
        breaker: BreakerPolicy {
            cooldown: s.cooldown,
            ..BreakerPolicy::default()
        },
        min_interval: s.min_interval,
        ..HttpConfig::default()
    })
}

/// A client of its own for the NVD: its answers take seconds, so the timeout is
/// longer, and the API key, when a file names one, goes to the NVD's address
/// alone, never to a mirror in `sources.nvd.url` (ADR-0032).
fn nvd_client(s: &Settings, base: HttpConfig) -> Result<HttpClient, String> {
    let api_key = match &s.config.sources.nvd.api_key_file {
        Some(path) => {
            let key = std::fs::read_to_string(path)
                .map_err(|e| tr_args("nvd.key_unreadable", &[("path", path), ("error", &e)]))?;
            let key = key.trim();
            if key.is_empty() || key.len() > 256 {
                return Err(tr_args("nvd.key_empty", &[("path", path)]));
            }
            Some(amivuln_sources::http::ApiKey {
                origin: NVD_URL.to_owned(),
                header: "apiKey".to_owned(),
                value: key.to_owned(),
            })
        }
        None => None,
    };
    HttpClient::new(HttpConfig {
        timeout: base.timeout.max(Duration::from_secs(90)),
        api_key,
        ..base
    })
    .map_err(|e| e.to_string())
}

/// Whether a configured NVD key stays behind, because `sources.nvd.url` is not
/// the NVD's address.
fn nvd_key_withheld(cfg: &Config) -> bool {
    let nvd = &cfg.sources.nvd;
    nvd.api_key_file.is_some()
        && nvd
            .url
            .as_deref()
            .is_some_and(|url| !same_origin(url, NVD_URL))
}

/// Sets up the cache, HTTP client and runtime, then runs [`gather`].
pub(crate) fn evaluate(
    cli: &Cli,
    s: &Settings,
    env: &Env,
    eco: Ecosystem,
    resolved: &[(String, PackageRef)],
    probe: &[String],
    err: &mut dyn Write,
) -> Result<Evaluated, ExitCode> {
    let internal = |err: &mut dyn Write, msg: String| {
        say(err, &tr_args("error.line", &[("message", &msg)]));
        ExitCode::Internal
    };

    let cache = open_cache(&cli.global, s, env, err)
        .map_err(|e| internal(err, format!("cannot create a cache: {e}")))?;
    let config = http_config(s).map_err(|e| {
        say(err, &tr_args("error.line", &[("message", &e)]));
        ExitCode::Usage
    })?;
    let config_for_nvd = config.clone();
    let http = HttpClient::new(config).map_err(|e| internal(err, e.to_string()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()
        .map_err(|e| internal(err, format!("cannot start the async runtime: {e}")))?;
    // The offline database is read-only and only consulted offline; a missing
    // or broken one is a warning, never a failure.
    let offline_db = if s.offline {
        match amivuln_cache::offline::open_installed(&offline_dir(env)) {
            Ok(db) => db,
            Err(e) => {
                if !cli.global.quiet {
                    say(err, &tr_args("warning.offline_db", &[("error", &e)]));
                }
                None
            }
        }
    } else {
        None
    };
    let nvd_http = nvd_client(s, config_for_nvd).map_err(|e| {
        say(err, &tr_args("error.line", &[("message", &e)]));
        ExitCode::Usage
    })?;
    // Only the Flatpak lookups send the key.
    if cli.global.extras.flatpak && !cli.global.quiet && nvd_key_withheld(&s.config) {
        let _ = writeln!(err, "{}", tr("warning.nvd_key_withheld"));
    }
    let fetcher = Fetcher {
        http: &http,
        cache: &cache,
        now: env.now,
        policy: CachePolicy {
            ttl: s.cache_ttl,
            stale_max_age: s.stale_max_age,
        },
        offline: s.offline,
        offline_db: offline_db.as_ref(),
        nvd_http: Some(&nvd_http),
    };
    Ok(rt.block_on(gather(&fetcher, &s.config, eco, resolved, probe, &s.vex)))
}

/// The offline database directory for this user.
fn offline_dir(env: &Env) -> PathBuf {
    amivuln_cache::offline::default_dir(env.xdg_data_home.as_deref(), env.home.as_deref())
        .unwrap_or_else(|| PathBuf::from("/var/lib/amivuln/offline"))
}

/// Opens the on-disk cache. A cache that cannot be opened is a warning, not
/// a failure: the run continues with a throwaway in-memory cache, and says so.
fn open_cache(g: &Global, s: &Settings, env: &Env, err: &mut dyn Write) -> Result<Cache, String> {
    let memory = |err: &mut dyn Write, why: Option<String>| {
        if let Some(why) = why
            && !g.quiet
        {
            say(err, &tr_args("warning.memory_cache", &[("why", &why)]));
        }
        Cache::in_memory().map_err(|e| e.to_string())
    };
    if g.flags.no_cache {
        return memory(err, None);
    }
    let Some(path) = cache_path(&s.config, env) else {
        return memory(err, Some("cannot determine the cache directory".into()));
    };
    match Cache::open(&path) {
        Ok(c) => {
            // Offline runs only read; the rest drop what can no longer be
            // served so the file does not grow with every package update.
            // A failed prune costs disk space, not correctness.
            if !s.offline {
                let _ = c.prune(env.now, s.stale_max_age);
            }
            Ok(c)
        }
        Err(e) => memory(err, Some(format!("{}: {e}", path.display()))),
    }
}

/// Largest CA bundle accepted; a real bundle is far smaller.
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

fn read_ca_file(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("network.ca_file {path:?}: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("network.ca_file {path:?}: {e}"))?;
    if buf.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(tr_args("ca.too_large", &[("path", &format!("{path:?}"))]));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(eco: Ecosystem, name: &str, version: &str, kind: &str) -> PackageRef {
        let version = match kind {
            "rpm" => amivuln_core::Version::Rpm(version.parse().unwrap_or_else(|n| match n {})),
            _ => amivuln_core::Version::Deb(version.parse().unwrap_or_else(|n| match n {})),
        };
        PackageRef {
            module_stream: None,
            source_vr: None,
            ecosystem: eco,
            name: name.to_owned(),
            source_name: None,
            version,
            arch: None,
            slot: None,
            upstream: None,
            provenance: amivuln_core::Provenance::PackageDb,
        }
    }

    /// Runs `gather` for a host and packages, with only Red Hat's file of RHEL 9
    /// published. OSV holds one advisory, a fix of CVE-2024-0001, for the
    /// package named `answered` alone.
    async fn unfixed_for(
        host: Ecosystem,
        packages: &[(Ecosystem, &str)],
        answered: Option<&str>,
    ) -> Evaluated {
        unfixed_with(host, packages, answered, "1:3.0.7-1.el9").await
    }

    /// [`unfixed_for`] with the installed version of the packages.
    async fn unfixed_with(
        host: Ecosystem,
        packages: &[(Ecosystem, &str)],
        answered: Option<&str>,
        version: &str,
    ) -> Evaluated {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let answered_name = answered.map(str::to_owned);
        Mock::given(method("POST"))
            .respond_with(move |req: &wiremock::Request| {
                let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let results: Vec<_> = asked["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|q| {
                        if q["package"]["name"].as_str() == answered_name.as_deref() {
                            serde_json::json!({"vulns": [{"id": "RHSA-2099:0001"}]})
                        } else {
                            serde_json::json!({})
                        }
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/RHSA-2099:0001"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "RHSA-2099:0001",
                "upstream": ["CVE-2024-0001"],
                "affected": [{
                    "package": {
                        "name": answered.unwrap_or_default(),
                        "ecosystem": "Red Hat:enterprise_linux:9::baseos"
                    },
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": "1:9.0-1.el9"}
                    ]}]
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/data/oval/v2/RHEL9/rhel-9-including-unpatched.oval.xml.bz2",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(
                    include_bytes!("../../../../tests/fixtures/redhat-oval/small.oval.xml.bz2")
                        .as_slice(),
                ),
            )
            .mount(&server)
            .await;
        let mut cfg = Config::default();
        cfg.sources.osv.url = Some(server.uri());
        cfg.sources.distro.url = Some(server.uri());
        cfg.sources.rhel_unpatched.url = Some(server.uri());
        cfg.sources.rocky_errata.enabled = false;
        cfg.sources.rocky_errata.required = false;
        cfg.sources.kev.enabled = false;
        cfg.sources.epss.enabled = false;
        let http = HttpClient::new(HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        })
        .unwrap();
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now: 0,
            policy: amivuln_cache::Policy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        let resolved: Vec<_> = packages
            .iter()
            .map(|(eco, name)| ("c".to_owned(), pkg(*eco, name, version, "rpm")))
            .collect();
        gather(&fetcher, &cfg, host, &resolved, &[], &[]).await
    }

    fn unfixed_sources(ev: &Evaluated) -> Vec<&SourceStatus> {
        ev.sources
            .iter()
            .filter(|s| s.source == SourceId::RedHatOval)
            .map(|s| &s.status)
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fix_for_one_package_does_not_hide_the_unfixed_cve_of_another() {
        // OSV has a fix of CVE-2024-0001 for `other`; Red Hat has none for
        // openssl. Each package keeps its own answer.
        let ev = unfixed_for(
            Ecosystem::Rhel(9),
            &[
                (Ecosystem::Rhel(9), "openssl"),
                (Ecosystem::Rhel(9), "other"),
            ],
            Some("other"),
        )
        .await;
        let found = |i: usize| {
            ev.targets[i]
                .findings
                .iter()
                .map(|f| (f.id.as_str(), f.vendor_state.is_some()))
                .collect::<Vec<_>>()
        };
        assert_eq!(found(0), [("CVE-2024-0001", true)], "{:?}", ev.targets[0]);
        assert_eq!(found(1), [("CVE-2024-0001", false)], "{:?}", ev.targets[1]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_module_package_without_its_stream_is_never_complete() {
        let ev = unfixed_with(
            Ecosystem::Rhel(9),
            &[(Ecosystem::Rhel(9), "openssl")],
            None,
            "1:3.0.7-1.module+el9.4.0+1+aaaaaaaa",
        )
        .await;
        let source = ev
            .sources
            .iter()
            .find(|s| s.source == SourceId::RedHatOval)
            .unwrap();
        assert!(source.required, "{source:?}");
        assert!(
            matches!(&source.status, SourceStatus::Failed(why) if why.contains("module")),
            "{source:?}"
        );
    }

    /// Runs `gather` for an `nginx:1.22` module package older than the fixes
    /// OSV names: one built for its stream (CVE-2099-0001), one for
    /// `nginx:1.24` (0002 and 0009) and one Red Hat's file does not know
    /// (0003). The file lists 0009 as unfixed for the stream.
    /// The rebuilds' own module sources would reach the network: these tests
    /// judge what a rebuild falls back to without them, as a user who turned
    /// them off (and so no longer requires them) gets.
    fn no_rebuild_sources(cfg: &mut Config) {
        for source in [
            &mut cfg.sources.rocky_modules,
            &mut cfg.sources.alma_modules,
            &mut cfg.sources.rocky_errata,
        ] {
            source.enabled = false;
            source.required = false;
        }
    }

    async fn module_scan(eco: Ecosystem, file: Option<bool>) -> Evaluated {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let advisories = [
            ("CVE-2099-0001", "1:1.22.1-3.module+el9.4.0+200+bbbbbbbb"),
            ("CVE-2099-0002", "1:1.24.0-1.module+el9.4.0+300+cccccccc"),
            ("CVE-2099-0003", "1:1.22.1-4.module+el9.4.0+999+dddddddd"),
            ("CVE-2099-0009", "1:1.24.0-1.module+el9.4.0+300+cccccccc"),
        ];
        let advisory = |cve: &str| cve.replace("CVE-2099-", "RHSA-2099:");
        let ids: Vec<_> = advisories
            .iter()
            .map(|(cve, _)| serde_json::json!({"id": advisory(cve)}))
            .collect();
        Mock::given(method("POST"))
            .respond_with(move |req: &wiremock::Request| {
                let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let results: Vec<_> = asked["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|_| serde_json::json!({"vulns": ids}))
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&server)
            .await;
        let osv_name = match eco {
            Ecosystem::Alma(_) => "AlmaLinux:9",
            _ => "Red Hat:enterprise_linux:9::appstream",
        };
        for (cve, fix) in advisories {
            Mock::given(method("GET"))
                .and(path(format!("/v1/vulns/{}", advisory(cve))))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": advisory(cve),
                    "upstream": [cve],
                    "affected": [{
                        "package": {"name": "nginx", "ecosystem": osv_name},
                        "ranges": [{"type": "ECOSYSTEM", "events": [
                            {"introduced": "0"}, {"fixed": fix}
                        ]}]
                    }]
                })))
                .mount(&server)
                .await;
        }
        if file == Some(true) {
            Mock::given(method("GET"))
                .and(path(
                    "/data/oval/v2/RHEL9/rhel-9-including-unpatched.oval.xml.bz2",
                ))
                .respond_with(
                    ResponseTemplate::new(200).set_body_bytes(
                        include_bytes!(
                            "../../../../tests/fixtures/redhat-oval/modules.oval.xml.bz2"
                        )
                        .as_slice(),
                    ),
                )
                .mount(&server)
                .await;
        }
        let mut cfg = Config::default();
        cfg.sources.osv.url = Some(server.uri());
        cfg.sources.distro.url = Some(server.uri());
        cfg.sources.rhel_unpatched.url = Some(server.uri());
        cfg.sources.rhel_unpatched.enabled = file.is_some();
        no_rebuild_sources(&mut cfg);
        cfg.sources.kev.enabled = false;
        cfg.sources.epss.enabled = false;
        let http = HttpClient::new(HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        })
        .unwrap();
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now: 0,
            policy: amivuln_cache::Policy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        let mut nginx = pkg(
            eco,
            "nginx",
            "1:1.22.1-1.module+el9.4.0+100+aaaaaaaa",
            "rpm",
        );
        nginx.module_stream = Some("nginx:1.22".to_owned());
        let resolved = [("c".to_owned(), nginx)];
        gather(&fetcher, &cfg, eco, &resolved, &[], &[]).await
    }

    fn verdicts_of(ev: &Evaluated) -> Vec<(&str, String)> {
        let mut found: Vec<_> = ev.targets[0]
            .findings
            .iter()
            .map(|f| {
                let verdict = match &f.verdict {
                    Verdict::Affected { fixed_in: Some(v) } => format!("affected {v}"),
                    Verdict::Affected { fixed_in: None } => "affected".to_owned(),
                    other => format!("{other:?}"),
                };
                (f.id.as_str(), verdict)
            })
            .collect();
        found.sort_unstable();
        found
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_module_fix_judges_only_the_stream_it_was_built_for() {
        let ev = module_scan(Ecosystem::Rhel(9), Some(true)).await;
        assert_eq!(
            verdicts_of(&ev),
            [
                (
                    "CVE-2099-0001",
                    "affected 1:1.22.1-3.module+el9.4.0+200+bbbbbbbb".to_owned()
                ),
                // Same product major, another stream.
                ("CVE-2099-0002", "Unverified".to_owned()),
                ("CVE-2099-0003", "Unverified".to_owned()),
                // Red Hat has no fix for the stream.
                ("CVE-2099-0009", "affected".to_owned()),
            ]
        );
        assert!(amivuln_core::is_complete(&ev.sources), "{:?}", ev.sources);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_red_hats_file_a_rhel_module_package_is_never_complete() {
        // Disabled, then not downloadable.
        for file in [None, Some(false)] {
            let ev = module_scan(Ecosystem::Rhel(9), file).await;
            let found = verdicts_of(&ev);
            assert_eq!(found.len(), 4, "{file:?} {found:?}");
            assert!(
                found.iter().all(|(_, v)| v == "Unverified"),
                "{file:?} {found:?}"
            );
            let source = ev
                .sources
                .iter()
                .find(|s| s.source == SourceId::RedHatOval)
                .unwrap();
            assert!(source.required, "{file:?} {source:?}");
            assert!(
                matches!(
                    &source.status,
                    SourceStatus::Skipped(why) | SourceStatus::Failed(why)
                        if why.contains("module")
                ),
                "{file:?} {source:?}"
            );
            assert!(!amivuln_core::is_complete(&ev.sources), "{file:?}");
        }
        // A rebuild has build ids of its own, which the file does not list.
        let ev = module_scan(Ecosystem::Alma(9), None).await;
        assert!(
            verdicts_of(&ev)
                .iter()
                .all(|(_, v)| v.starts_with("affected 1:")),
            "{:?}",
            verdicts_of(&ev)
        );
        assert!(amivuln_core::is_complete(&ev.sources), "{:?}", ev.sources);
    }

    /// The GLSA source's report for one Gentoo package, whatever the host is.
    async fn glsa_for(host: Ecosystem, input: &str, name: &str) -> SourceReport {
        let mut cfg = Config::default();
        cfg.sources.distro.path =
            Some(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/glsa").to_owned());
        cfg.sources.kev.enabled = false;
        cfg.sources.epss.enabled = false;
        let http = HttpClient::new(HttpConfig::default()).unwrap();
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now: 0,
            policy: amivuln_cache::Policy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: true,
            offline_db: None,
            nvd_http: None,
        };
        let mut package = pkg(Ecosystem::Gentoo, name, "1.0", "deb");
        package.version =
            amivuln_core::Version::Gentoo("1.0".parse().unwrap_or_else(|n| match n {}));
        let resolved = vec![(input.to_owned(), package)];
        let ev = gather(&fetcher, &cfg, host, &resolved, &[], &[]).await;
        ev.sources.into_iter().next().unwrap()
    }

    #[tokio::test]
    async fn a_gentoo_kernel_is_unjudged_on_any_host_and_so_is_the_running_one() {
        let incomplete = |r: &SourceReport| !amivuln_core::is_complete(std::slice::from_ref(r));
        // An image scanned from another distribution.
        let image = glsa_for(
            Ecosystem::Fedora(44),
            "c:sys-kernel/gentoo-sources",
            "sys-kernel/gentoo-sources",
        )
        .await;
        assert!(incomplete(&image), "{image:?}");
        // The owner of the running kernel, under a name no rule knows.
        let running = glsa_for(Ecosystem::Gentoo, "--kernel 1.0", "sys-boot/odd").await;
        assert!(incomplete(&running), "{running:?}");
        let other = glsa_for(Ecosystem::Gentoo, "sys-boot/odd", "sys-boot/odd").await;
        assert!(!incomplete(&other), "{other:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_image_gets_its_unfixed_cves_on_a_host_of_another_family() {
        for image in [Ecosystem::Rocky(9), Ecosystem::Alma(9), Ecosystem::Rhel(9)] {
            let ev = unfixed_for(Ecosystem::Fedora(44), &[(image, "openssl")], None).await;
            let ids: Vec<_> = ev.targets[0].findings.iter().map(|f| &f.id).collect();
            assert_eq!(ids, ["CVE-2024-0001"], "{image:?}");
            assert_eq!(unfixed_sources(&ev), [&SourceStatus::Ok], "{image:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_release_10_without_an_unfixed_list_names_the_rebuild() {
        for (image, named) in [
            (Ecosystem::Rocky(10), "Rocky Linux 10"),
            (Ecosystem::Alma(10), "AlmaLinux 10"),
        ] {
            let ev = unfixed_for(Ecosystem::Fedora(44), &[(image, "openssl")], None).await;
            assert!(
                matches!(
                    unfixed_sources(&ev).as_slice(),
                    [SourceStatus::Skipped(why)]
                        if why.contains(named) && why.contains("lower bound")
                ),
                "{image:?}: {:?}",
                unfixed_sources(&ev)
            );
        }
        // Both rebuilds and RHEL in one run are all named.
        let ev = unfixed_for(
            Ecosystem::Fedora(44),
            &[
                (Ecosystem::Rocky(10), "openssl"),
                (Ecosystem::Rhel(1002), "openssl"),
            ],
            None,
        )
        .await;
        assert!(
            matches!(
                unfixed_sources(&ev).as_slice(),
                [SourceStatus::Skipped(why)]
                    if why.contains("RHEL 10") && why.contains("Rocky Linux 10")
            ),
            "{:?}",
            unfixed_sources(&ev)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_package_gets_the_unfixed_list_of_its_own_release() {
        // A RHEL 8 host: the RHEL 9 list is for the RHEL 9 package alone, and
        // the missing RHEL 8 list is said once, in one report.
        let ev = unfixed_for(
            Ecosystem::Rhel(8),
            &[
                (Ecosystem::Rhel(8), "openssl"),
                (Ecosystem::Rocky(9), "openssl"),
            ],
            None,
        )
        .await;
        assert!(ev.targets[0].findings.is_empty(), "{:?}", ev.targets[0]);
        assert_eq!(ev.targets[1].findings.len(), 1, "{:?}", ev.targets[1]);
        let statuses = unfixed_sources(&ev);
        assert!(
            matches!(statuses.as_slice(), [SourceStatus::Failed(_)]),
            "{statuses:?}"
        );
    }

    /// Fedora publishes its advisories per release: a Fedora 43 image on a
    /// Fedora 44 host judged by the host's data reads as clean.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fedora_package_of_another_release_than_the_host_uses_its_own_data() {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let blob: &[u8] = include_bytes!(
            "../../../../tests/fixtures/http/fedora-updateinfo/2026-11-07/updateinfo.xml.zst"
        );
        let other: &[u8] =
            include_bytes!("../../../../tests/fixtures/http/fedora-other/2026-12-28/empty.xml.zst");
        let hex = |data: &[u8]| {
            Sha256::digest(data)
                .iter()
                .fold(String::new(), |mut hex, b| {
                    let _ = write!(hex, "{b:02x}");
                    hex
                })
        };
        let (sum, other_sum) = (hex(blob), hex(other));
        let server = MockServer::start().await;
        Mock::given(path_regex(
            "^/43/Everything/[^/]+/repodata/x-other\\.xml\\.zst$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(other))
        .mount(&server)
        .await;
        Mock::given(path_regex("^/43/Everything/[^/]+/repodata/repomd\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<repomd><data type="updateinfo"><checksum type="sha256">{sum}</checksum><location href="repodata/x-updateinfo.xml.zst"/></data><data type="other"><checksum type="sha256">{other_sum}</checksum><location href="repodata/x-other.xml.zst"/></data></repomd>"#
            )))
            .mount(&server)
            .await;
        Mock::given(path_regex(
            "^/43/Everything/[^/]+/repodata/x-updateinfo\\.xml\\.zst$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
        .mount(&server)
        .await;
        let mut cfg = Config::default();
        // A configured mirror serves every release, the image's too.
        cfg.sources.distro.url = Some(server.uri());
        cfg.sources.kev.enabled = false;
        cfg.sources.epss.enabled = false;
        let http = HttpClient::new(HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        })
        .unwrap();
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now: 0,
            policy: amivuln_cache::Policy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        let image = pkg(
            Ecosystem::Fedora(43),
            "python3-multipart",
            "0:1.3.0-1.fc43",
            "rpm",
        );
        let resolved = vec![("c:python3-multipart".to_owned(), image)];
        let ev = gather(
            &fetcher,
            &cfg,
            Ecosystem::Fedora(44),
            &resolved,
            &["CVE-2026-28356".to_owned()],
            &[],
        )
        .await;
        assert!(
            ev.targets[0]
                .findings
                .iter()
                .any(|f| f.id == "CVE-2026-28356"),
            "{:?} {:?}",
            ev.targets[0].findings,
            ev.sources
        );
        assert_eq!(ev.known, ["CVE-2026-28356"]);
        // Nothing of the host's release is needed, so it is not asked for. The
        // result still says Fedora's data is a lower bound.
        let statuses: Vec<_> = ev
            .sources
            .iter()
            .map(|s| (s.source, s.status.label(), s.required))
            .collect();
        assert_eq!(
            statuses,
            [
                (SourceId::FedoraUpdateinfo, "ok", true),
                (SourceId::FedoraChangelog, "ok", true),
                (SourceId::Bodhi, "skipped", false),
            ],
            "{statuses:?}"
        );
    }

    /// Midnight UTC of a day, as the clock the sources are given.
    fn at(year: i16, month: i8, day: i8) -> i64 {
        jiff::tz::TimeZone::UTC
            .to_timestamp(jiff::civil::date(year, month, day).at(0, 0, 0, 0))
            .unwrap()
            .as_second()
    }

    /// An OSV holding one open advisory of openssl in each of `releases`, and
    /// Fedora 43's updates, on one server.
    async fn dated_sources(releases: &[&str]) -> (wiremock::MockServer, Config) {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|req: &wiremock::Request| {
                let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let results: Vec<_> = asked["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|_| serde_json::json!({"vulns": [{"id": "RHSA-2026:0001"}]}))
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&server)
            .await;
        let affected: Vec<_> = releases
            .iter()
            .map(|ecosystem| {
                serde_json::json!({
                    "package": {"name": "openssl", "ecosystem": ecosystem},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/v1/vulns/RHSA-2026:0001"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "RHSA-2026:0001", "upstream": ["CVE-2026-0001"], "affected": affected
            })))
            .mount(&server)
            .await;
        let blob: &[u8] = include_bytes!(
            "../../../../tests/fixtures/http/fedora-updateinfo/2026-11-07/updateinfo.xml.zst"
        );
        let sum = Sha256::digest(blob)
            .iter()
            .fold(String::new(), |mut hex, b| {
                let _ = write!(hex, "{b:02x}");
                hex
            });
        Mock::given(path_regex("^/43/Everything/[^/]+/repodata/repomd\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<repomd><data type="updateinfo"><checksum type="sha256">{sum}</checksum><location href="repodata/x-updateinfo.xml.zst"/></data></repomd>"#
            )))
            .mount(&server)
            .await;
        Mock::given(path_regex(
            "^/43/Everything/[^/]+/repodata/x-updateinfo\\.xml\\.zst$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
        .mount(&server)
        .await;
        let mut cfg = Config::default();
        cfg.sources.osv.url = Some(server.uri());
        cfg.sources.distro.url = Some(server.uri());
        cfg.sources.kev.enabled = false;
        cfg.sources.epss.enabled = false;
        (server, cfg)
    }

    async fn gather_at(
        cfg: &Config,
        now: i64,
        host: Ecosystem,
        resolved: &[(String, PackageRef)],
    ) -> Evaluated {
        let http = HttpClient::new(HttpConfig {
            allow_insecure: true,
            retry: RetryPolicy {
                retries: 0,
                ..RetryPolicy::default()
            },
            ..HttpConfig::default()
        })
        .unwrap();
        let cache = amivuln_cache::Cache::in_memory().unwrap();
        let fetcher = Fetcher {
            http: &http,
            cache: &cache,
            now,
            policy: amivuln_cache::Policy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        gather(&fetcher, cfg, host, resolved, &[], &[]).await
    }

    fn openssl(eco: Ecosystem, version: &str) -> (String, PackageRef) {
        ("c".to_owned(), pkg(eco, "openssl", version, "deb"))
    }

    fn detail_of(ev: &Evaluated, source: SourceId) -> String {
        let found: Vec<_> = ev.sources.iter().filter(|s| s.source == source).collect();
        assert_eq!(found.len(), 1, "{source:?}: {:?}", ev.sources);
        match &found[0].status {
            SourceStatus::Failed(why) => why.clone(),
            other => other.label().to_owned(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_release_past_its_support_keeps_its_findings_and_is_never_complete() {
        let (_server, cfg) = dated_sources(&["Debian:11"]).await;
        let eco = Ecosystem::Debian(11);
        let packages = [openssl(eco, "1.1.1w-0+deb11u1")];
        let last_day = gather_at(&cfg, at(2026, 9, 1) - 1, eco, &packages).await;
        assert_eq!(detail_of(&last_day, SourceId::Osv), "ok");

        let after = gather_at(&cfg, at(2026, 9, 1), eco, &packages).await;
        assert_eq!(
            detail_of(&after, SourceId::Osv),
            "Debian 11 is past its support (last day 2026-08-31), so newer security fixes may be missing and the result is not complete; extended support data (Debian ELTS) is not read"
        );
        assert_eq!(after.targets[0].findings[0].id, "CVE-2026-0001");
        assert!(!amivuln_core::is_complete(&after.sources));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_extended_support_version_suffix_changes_nothing() {
        let (_server, cfg) = dated_sources(&["Ubuntu:18.04:LTS"]).await;
        let eco = Ecosystem::Ubuntu(1804);
        let packages = [openssl(eco, "1.1.1-1ubuntu2.1~18.04.23+esm7")];
        let ev = gather_at(&cfg, at(2026, 11, 28), eco, &packages).await;
        let why = detail_of(&ev, SourceId::Osv);
        assert!(
            why.starts_with("Ubuntu 18.04 is past its support (last day 2023-05-31)"),
            "{why}"
        );
        assert!(
            why.ends_with("extended support data (Ubuntu Pro, ESM) is not read"),
            "{why}"
        );
    }

    /// A mirror is tried after a failed source, and the end of a release is not
    /// a failure of the endpoint: the findings of the first answer must stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dead_mirror_does_not_drop_the_findings_of_an_ended_release() {
        let (_server, mut cfg) = dated_sources(&["Debian:11"]).await;
        cfg.sources.distro.fallback = vec!["http://127.0.0.1:1".to_owned()];
        cfg.sources.osv.fallback = cfg.sources.distro.fallback.clone();
        let eco = Ecosystem::Debian(11);
        let packages = [openssl(eco, "1.1.1w-0+deb11u1")];
        for host in [eco, Ecosystem::Fedora(99)] {
            let ev = gather_at(&cfg, at(2026, 11, 28), host, &packages).await;
            assert_eq!(ev.targets[0].findings.len(), 1, "{host:?}");
            assert!(detail_of(&ev, SourceId::Osv).starts_with("Debian 11 is past"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_mixed_run_gives_one_reason_for_each_ended_release() {
        let (_server, cfg) =
            dated_sources(&["Debian:6", "Debian:11", "Debian:12", "Ubuntu:25.04"]).await;
        let packages = [
            openssl(Ecosystem::Debian(12), "3.0.0-1"),
            openssl(Ecosystem::Debian(11), "1.1.1-1"),
            openssl(Ecosystem::Ubuntu(2504), "3.4.0-1"),
            openssl(Ecosystem::Debian(11), "1.1.1-2"),
            openssl(Ecosystem::Debian(6), "0.9.8-1"),
        ];
        // The same on a host of its own family and as images under another.
        for host in [Ecosystem::Debian(12), Ecosystem::Arch] {
            let packages: Vec<_> = packages.to_vec();
            let ev = gather_at(&cfg, at(2026, 11, 28), host, &packages).await;
            assert_eq!(
                detail_of(&ev, SourceId::Osv),
                "Debian 11 is past its support (last day 2026-08-31), so newer security fixes may be missing and the result is not complete; extended support data (Debian ELTS) is not read. \
                 Debian 6 is past its support (older than every release amivuln has a date for), so newer security fixes may be missing and the result is not complete; extended support data (Debian ELTS) is not read. \
                 Ubuntu 25.04 is past its support (last day 2026-01-15), so newer security fixes may be missing and the result is not complete; extended support data (Ubuntu Pro, ESM) is not read",
                "{host:?}"
            );
        }
    }

    /// Go modules get an OSV report of their own on a distribution host: the
    /// release's end belongs to the distribution's report alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_end_of_a_release_is_said_once_beside_language_packages() {
        let (_server, mut cfg) = dated_sources(&["Debian:11"]).await;
        let eco = Ecosystem::Debian(11);
        let mut module = pkg(Ecosystem::Go, "golang.org/x/net", "0.1.0", "deb");
        module.version =
            amivuln_core::Version::Semver(amivuln_version::SemverVersion::parse("0.1.0").unwrap());
        let packages = [openssl(eco, "1.1.1-1"), ("c".to_owned(), module)];
        let ev = gather_at(&cfg, at(2026, 11, 28), eco, &packages).await;
        let osv: Vec<_> = ev
            .sources
            .iter()
            .filter(|s| s.source == SourceId::Osv)
            .map(|s| &s.status)
            .collect();
        assert!(
            matches!(osv.as_slice(), [SourceStatus::Failed(why), SourceStatus::Ok]
                if why.starts_with("Debian 11 is past")),
            "{osv:?}"
        );

        // With the distribution's source off, the language one is not blamed.
        cfg.sources.distro.enabled = false;
        let ev = gather_at(&cfg, at(2026, 11, 28), eco, &packages).await;
        assert!(amivuln_core::is_complete(&ev.sources), "{:?}", ev.sources);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fedora_release_past_its_end_of_life_is_never_complete() {
        let (_server, cfg) = dated_sources(&[]).await;
        let eco = Ecosystem::Fedora(43);
        let packages = [(
            "c".to_owned(),
            pkg(eco, "python3-multipart", "0:1.3.0-1.fc43", "rpm"),
        )];
        let before = gather_at(&cfg, at(2026, 12, 2), eco, &packages).await;
        assert_eq!(detail_of(&before, SourceId::FedoraUpdateinfo), "ok");

        let after = gather_at(&cfg, at(2026, 12, 3), eco, &packages).await;
        assert_eq!(
            detail_of(&after, SourceId::FedoraUpdateinfo),
            "Fedora 43 is past its support (end of life 2026-12-02, as known to this version of amivuln), so newer security fixes may be missing and the result is not complete"
        );
        assert!(!after.targets[0].findings.is_empty());

        // Its updates are archived and answer 404: both are said.
        let gone = Ecosystem::Fedora(42);
        let packages = [("c".to_owned(), pkg(gone, "bash", "0:5.2-1.fc42", "rpm"))];
        let why = detail_of(
            &gather_at(&cfg, at(2026, 12, 3), gone, &packages).await,
            SourceId::FedoraUpdateinfo,
        );
        assert!(why.starts_with("Fedora 42 is past its support"), "{why}");
        assert!(why.contains("404"), "{why}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_disabled_distribution_source_stays_skipped() {
        let (_server, mut cfg) = dated_sources(&["Debian:11"]).await;
        cfg.sources.distro.enabled = false;
        let eco = Ecosystem::Debian(11);
        let ev = gather_at(&cfg, at(2026, 11, 28), eco, &[openssl(eco, "1.1.1-1")]).await;
        assert_eq!(detail_of(&ev, SourceId::Osv), "skipped");
    }

    /// A Fedora image scanned from a Debian host used to fall into the OSV
    /// pass and fail with "no OSV data". It is judged by Fedora's own data.
    #[test]
    fn a_fedora_package_under_a_debian_host_uses_fedora_data() {
        let host = Ecosystem::Debian(12);
        let fedora = pkg(
            Ecosystem::Fedora(43),
            "python3-multipart",
            "0:1.3.0-1.fc43",
            "rpm",
        );
        let debian = pkg(host, "curl", "7.88.1-10", "deb");
        let resolved = vec![
            ("c:curl".to_owned(), debian),
            ("c:python3-multipart".to_owned(), fedora.clone()),
        ];
        let (host_group, own_group, separate) = split_language(host, &resolved);
        assert!(separate);
        assert_eq!(host_group.len(), 1);
        assert_eq!(own_group.len(), 1);
        assert!(served_by_other_distro(&fedora));
        assert!(!served_by_other_distro(&host_group[0].1));

        let info = Updateinfo::parse_zst(include_bytes!(
            "../../../../tests/fixtures/http/fedora-updateinfo/2026-11-07/updateinfo.xml.zst"
        ))
        .unwrap();
        let foreign = [(Ecosystem::Fedora(43), DistroData::Fedora(info))];
        let judging = Judging {
            distro: None,
            language: None,
            foreign: &foreign,
            unfixed: &Unfixed::new(),
            rocky_builds: None,
            alma_builds: None,
        };
        let reports = build_reports(
            &own_group,
            separate,
            host,
            &judging,
            &std::collections::BTreeMap::new(),
            &[],
        );
        assert!(
            reports[0].findings.iter().any(|f| f.id == "CVE-2026-28356"),
            "{:?}",
            reports[0].findings
        );
    }
}
