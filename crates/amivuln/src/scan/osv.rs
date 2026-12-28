// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! OSV loading: one batched query per chunk of packages, then the advisory documents.

use amivuln_sources::fetch::fetch_after_failure;
use amivuln_sources::http::{HttpError, Response};
use amivuln_sources::osv::UbuntuRecord;

use crate::pipeline::osv_severity;
use amivuln_core::Severity;

use super::{
    Config, DistroData, Duration, Ecosystem, FetchError, Fetched, Fetcher, OsvData, PackageRef,
    SourceId, SourceReport, SourceStatus, TargetReport, describe, fetch_cached_body, report_of,
    worse,
};

pub(super) const OSV_URL: &str = "https://api.osv.dev";

/// Most advisory documents fetched per run.
pub(super) const MAX_OSV_ADVISORIES: usize = 20_000;

/// Package queries per OSV `querybatch` request (the endpoint's limit).
pub(super) const OSV_BATCH: usize = 1000;

/// Most pages read for one package query: OSV answers about 1000 ids a page.
const MAX_PAGES: usize = 100;

/// Advisory documents fetched at the same time.
pub(super) const ADVISORY_PARALLEL: usize = 8;
/// Records fetched from OSV at the same time: it is one HTTP/2 connection to a
/// service built for it, and a first run asks for hundreds.
const OSV_PARALLEL: usize = 32;

/// Fetches the advisories of every package, parsing each against the OSV
/// ecosystem that package was asked in, and enforces the fetch limit.
pub(super) async fn fetch_all_advisories(
    f: &Fetcher<'_>,
    base: &str,
    asked: &[(String, Vec<String>)],
) -> (Vec<amivuln_sources::osv::OsvEntry>, SourceStatus, Duration) {
    let mut entries = Vec::new();
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    let distinct: std::collections::BTreeSet<&String> = asked.iter().map(|(eco, _)| eco).collect();
    for osv_eco in distinct {
        let mut mine: Vec<String> = asked
            .iter()
            .filter(|(e, _)| e == osv_eco)
            .flat_map(|(_, found)| found.iter().cloned())
            .collect();
        mine.sort();
        mine.dedup();
        let (mut got, adv_status, adv_age) =
            fetch_advisories(f, base, osv_eco.as_str(), &mine).await;
        entries.append(&mut got);
        status = worse(status, adv_status);
        age = age.max(adv_age);
    }
    (entries, status, age)
}

/// The version string OSV is asked about, or `None` when the version kind does
/// not belong to the ecosystem (an RPM version for Debian, for example).
pub(super) fn osv_query_version(eco: Ecosystem, version: &amivuln_core::Version) -> Option<String> {
    match version {
        amivuln_core::Version::Deb(v) => Some(v.to_string()),
        amivuln_core::Version::Rpm(v)
            if matches!(
                eco,
                Ecosystem::Rocky(_)
                    | Ecosystem::Alma(_)
                    | Ecosystem::Rhel(_)
                    | Ecosystem::Opensuse(_)
            ) =>
        {
            Some(v.to_string())
        }
        amivuln_core::Version::Apk(v) if matches!(eco, Ecosystem::Alpine(_)) => Some(v.to_string()),
        amivuln_core::Version::Semver(v) if eco.is_language() => Some(v.to_string()),
        _ => None,
    }
}

/// Whether a package given without its source can be judged by its name.
/// Debian, Ubuntu, Alpine and openSUSE file advisories by source package, so a
/// name OSV holds no advisory under may be a binary's, and finding nothing for
/// it says nothing (ADR-0019).
async fn name_coverage(
    f: &Fetcher<'_>,
    base: &str,
    packages: &[(String, amivuln_core::PackageRef)],
    ids_by_package: &[Vec<String>],
    unanswered: &mut bool,
) -> SourceStatus {
    let unnamed: std::collections::BTreeMap<(&str, String), Ecosystem> = packages
        .iter()
        .zip(ids_by_package)
        .filter(|((_, p), ids)| {
            ids.is_empty()
                && p.source_name.is_none()
                && p.provenance == amivuln_core::Provenance::UserInput
                && matches!(
                    p.ecosystem,
                    Ecosystem::Debian(_)
                        | Ecosystem::Ubuntu(_)
                        | Ecosystem::Alpine(_)
                        | Ecosystem::Opensuse(_)
                )
        })
        .filter_map(|((_, p), _)| {
            let ecosystem = p.ecosystem.osv_ecosystem()?;
            Some(((p.osv_name(), ecosystem), p.ecosystem))
        })
        .collect();
    let mut queries = Vec::new();
    for ((name, ecosystem), eco) in &unnamed {
        let version = probe_version(*eco);
        let body = match amivuln_sources::osv::batch_request(name, ecosystem, version) {
            Ok(body) => body,
            Err(e) => return SourceStatus::Failed(e.to_string()),
        };
        queries.push(OsvQuery {
            name,
            ecosystem: ecosystem.clone(),
            version: version.to_owned(),
            body,
        });
    }
    let mut unknown = Vec::new();
    let answers = query_osv(f, base, &queries, Pages::First, unanswered).await;
    for (query, answer) in queries.iter().zip(answers) {
        let ids = answer.map_err(|e| describe(&e)).and_then(|d| {
            amivuln_sources::osv::parse_first_page(&d.body).map_err(|e| e.to_string())
        });
        match ids {
            Ok(ids) if ids.is_empty() => unknown.push(query.name),
            Ok(_) => {}
            Err(why) => return SourceStatus::Failed(why),
        }
    }
    let Some(first) = unknown.first() else {
        return SourceStatus::Ok;
    };
    let more = match unknown.len() - 1 {
        0 => String::new(),
        n => format!(" (and {n} more)"),
    };
    SourceStatus::Failed(format!(
        "OSV has no advisory under {first}{more}, given without a source package: it may be a binary's name, so the result is not complete"
    ))
}

/// The names and versions OSV is asked about for one package.
fn questions<'a>(pkg: &'a amivuln_core::PackageRef, version: &str) -> Vec<(&'a str, String)> {
    let mut asked = vec![(pkg.osv_name(), version.to_owned())];
    // Rocky Linux files many advisories under the source package alone
    // (ADR-0018). A source release of its own is asked from epoch 0 on: the
    // source's epoch is not known, and the verdict compares the release.
    if let (Ecosystem::Rocky(_), Some(source)) = (pkg.ecosystem, pkg.source_name.as_deref())
        && source != pkg.name
    {
        let at = pkg
            .source_vr
            .as_ref()
            .map_or_else(|| version.to_owned(), |vr| format!("0:{vr}"));
        asked.push((source, at));
    }
    // Rocky Linux's errata cut a two-digit epoch to its last digit, and OSV
    // matches the version itself: the written form is asked too.
    let cut: Vec<_> = asked
        .iter()
        .filter_map(|(name, at)| {
            let (_, written) = crate::pipeline::rocky_cut_epoch(pkg.ecosystem, at)?;
            Some((*name, written))
        })
        .collect();
    asked.extend(cut);
    asked
}

/// Splits advisories back per package so each is judged only against the
/// package it was found for.
pub(super) fn split_per_package(
    entries: &[amivuln_sources::osv::OsvEntry],
    ids_by_package: &[Vec<String>],
) -> Vec<OsvData> {
    let mut by_advisory: std::collections::HashMap<&str, Vec<&amivuln_sources::osv::OsvEntry>> =
        std::collections::HashMap::new();
    for e in entries {
        by_advisory.entry(e.advisory.as_str()).or_default().push(e);
    }
    ids_by_package
        .iter()
        .map(|mine| {
            OsvData::from_entries(
                mine.iter()
                    .filter_map(|id| by_advisory.get(id.as_str()))
                    .flatten()
                    .map(|e| (*e).clone())
                    .collect(),
            )
        })
        .collect()
}

/// Fetches one advisory document and parses it for the ecosystem. A failure
/// is reported in the status; the entries are then empty.
pub(super) async fn fetch_advisory(
    f: &Fetcher<'_>,
    base: &str,
    osv_eco: &str,
    id: &str,
) -> (Vec<amivuln_sources::osv::OsvEntry>, SourceStatus, Duration) {
    let url = format!("{base}/v1/vulns/{id}");
    let key = format!("osv-advisory:{id}");
    let doc = match fetch_cached_body(&f.ctx(), &key, &url, None).await {
        Ok(d) => d,
        Err(e) => {
            return (
                Vec::new(),
                SourceStatus::Failed(describe(&e)),
                Duration::ZERO,
            );
        }
    };
    match amivuln_sources::osv::OsvData::parse_advisory(&doc.body, osv_eco) {
        Ok(parsed) => {
            let entries = parsed
                .entries()
                .into_iter()
                .map(|e| amivuln_sources::osv::OsvEntry {
                    advisory: id.to_owned(),
                    ..e
                })
                .collect();
            (entries, doc.status, doc.age)
        }
        Err(e) => (
            Vec::new(),
            SourceStatus::Failed(e.to_string()),
            Duration::ZERO,
        ),
    }
}

/// Fetches the advisory documents for `ids`, a few at a time. More than
/// [`MAX_OSV_ADVISORIES`] ids are cut and the status says so.
pub(super) async fn fetch_advisories(
    f: &Fetcher<'_>,
    base: &str,
    osv_eco: &str,
    ids: &[String],
) -> (Vec<amivuln_sources::osv::OsvEntry>, SourceStatus, Duration) {
    use futures_util::StreamExt;
    let mut status = SourceStatus::Ok;
    if ids.len() > MAX_OSV_ADVISORIES {
        status = SourceStatus::Failed(format!(
            "{} advisories for {osv_eco} exceeded the fetch limit of {MAX_OSV_ADVISORIES}",
            ids.len()
        ));
    }
    // Taken as they arrive, so a slow record does not hold back the next
    // requests, then put back in the order of `ids` for a deterministic output.
    let mut results: Vec<_> =
        futures_util::stream::iter(ids.iter().take(MAX_OSV_ADVISORIES).enumerate())
            .map(|(i, id)| async move { (i, fetch_advisory(f, base, osv_eco, id).await) })
            .buffer_unordered(OSV_PARALLEL)
            .collect()
            .await;
    results.sort_by_key(|(i, _)| *i);
    let mut entries = Vec::new();
    let mut age = Duration::ZERO;
    for (_, (mut got, s, a)) in results {
        entries.append(&mut got);
        status = worse(status, s);
        age = age.max(a);
    }
    (entries, status, age)
}

/// Reads the `UBUNTU-CVE-*` record of the CVEs of Ubuntu packages that no
/// matched advisory rates, other than by a CVSS 4 vector: those only a security
/// notice (`USN-*`) named, because OSV does not return the CVE's record for a
/// release it has no entry for. The record gives the priority, and when it
/// does not list the package on this release the notice, which covers several,
/// cannot tell that the CVE applies (ADR-0042). One document per such CVE; one
/// that has no record keeps what it had, one whose record cannot be read fails
/// the source.
async fn rate_ubuntu_findings(
    f: &Fetcher<'_>,
    base: &str,
    packages: &[(String, PackageRef)],
    per_package: &mut [OsvData],
) -> (SourceStatus, Duration) {
    use futures_util::StreamExt;
    let unrated: std::collections::BTreeSet<String> = packages
        .iter()
        .zip(per_package.iter())
        .filter(|((_, p), _)| matches!(p.ecosystem, Ecosystem::Ubuntu(_)))
        .flat_map(|((_, p), data)| {
            data.ids()
                .into_iter()
                .filter(|cve| data.stated_severity_for(cve, p.osv_name()).is_none())
        })
        .collect();
    let mut status = SourceStatus::Ok;
    if unrated.len() > MAX_OSV_ADVISORIES {
        status = SourceStatus::Failed(format!(
            "{} Ubuntu CVE records exceeded the fetch limit of {MAX_OSV_ADVISORIES}",
            unrated.len()
        ));
    }
    let mut results: Vec<_> =
        futures_util::stream::iter(unrated.into_iter().take(MAX_OSV_ADVISORIES))
            .map(|cve| async move {
                let record = fetch_ubuntu_record(f, base, &cve).await;
                (cve, record)
            })
            .buffer_unordered(OSV_PARALLEL)
            .collect()
            .await;
    // In CVE order, whatever order they arrived in.
    results.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut age = Duration::ZERO;
    for (cve, record) in results {
        match record {
            Ok((record, fetched, old)) => {
                status = worse(status, fetched);
                age = age.max(old);
                let Some(record) = record else { continue };
                for ((_, p), data) in packages.iter().zip(per_package.iter_mut()) {
                    apply_ubuntu_record(p, data, &cve, &record);
                }
            }
            Err(why) => {
                status = worse(
                    status,
                    SourceStatus::Failed(format!("the severity of {cve} could not be read: {why}")),
                );
            }
        }
    }
    (status, age)
}

/// What one CVE's record says about one package of the run.
fn apply_ubuntu_record(pkg: &PackageRef, data: &mut OsvData, cve: &str, record: &UbuntuRecord) {
    if !matches!(pkg.ecosystem, Ecosystem::Ubuntu(_)) || !data.knows(cve) {
        return;
    }
    // Rated here means an advisory of this release states it: the record was
    // matched, or this package did not need it.
    let unrated = data.stated_severity_for(cve, pkg.osv_name()).is_none();
    let release = pkg.ecosystem.osv_ecosystems().into_iter().find_map(|e| {
        let rest = e.strip_prefix("Ubuntu:")?;
        rest.split(':').find(|p| p.contains('.')).map(str::to_owned)
    });
    if unrated && release.is_some_and(|r| record.leaves_out(&r, pkg.osv_name())) {
        data.doubt(cve);
    }
    if let Some(priority) = &record.priority {
        data.rate(cve, priority);
    }
}

/// Distributions whose findings can come from data that states no severity: a
/// Fedora changelog, and Alpine's list of what it has not fixed.
fn rated_apart(eco: Ecosystem) -> bool {
    matches!(eco, Ecosystem::Fedora(_) | Ecosystem::Alpine(_))
}

/// Rates the Fedora and Alpine findings that have no severity, by the CVE's
/// record in OSV. Nothing is asked when all
/// are rated or OSV is disabled. A record that cannot be read leaves its
/// finding unrated and the source failed, without making the run incomplete.
pub(super) async fn rate_findings(
    f: &Fetcher<'_>,
    cfg: &Config,
    reports: &mut [TargetReport],
) -> Option<SourceReport> {
    use futures_util::StreamExt;
    if !cfg.sources.osv.enabled {
        return None;
    }
    let unrated: std::collections::BTreeSet<String> = reports
        .iter()
        .filter(|t| rated_apart(t.package.ecosystem))
        .flat_map(|t| &t.findings)
        .filter(|x| x.severity == Severity::Unknown && x.id.starts_with("CVE-"))
        .map(|x| x.id.clone())
        .collect();
    if unrated.is_empty() {
        return None;
    }
    let base = cfg.sources.osv.url.as_deref().unwrap_or(OSV_URL);
    let answers: Vec<_> = futures_util::stream::iter(unrated)
        .map(|cve| async move {
            let answer = fetch_record(f, base, &cve, &cve).await;
            (cve, answer)
        })
        .buffer_unordered(OSV_PARALLEL)
        .collect()
        .await;
    let mut ratings = std::collections::BTreeMap::new();
    let (mut status, mut age) = (SourceStatus::Ok, Duration::ZERO);
    let mut failed = 0_usize;
    for (cve, answer) in answers {
        match answer {
            Ok((body, fetched, old)) => {
                status = worse(status, fetched);
                age = age.max(old);
                if let Some(rating) = body
                    .as_deref()
                    .and_then(amivuln_sources::osv::cve_record_rating)
                {
                    ratings.insert(cve, osv_severity(Some(&rating)));
                }
            }
            Err(_) => failed += 1,
        }
    }
    for t in reports
        .iter_mut()
        .filter(|t| rated_apart(t.package.ecosystem))
    {
        for x in &mut t.findings {
            if x.severity == Severity::Unknown
                && let Some(severity) = ratings.get(&x.id)
            {
                x.severity = *severity;
            }
        }
    }
    if failed > 0 {
        status = SourceStatus::Failed(format!("the severity of {failed} CVEs could not be read"));
    }
    Some(report_of(SourceId::Osv, false, status, age))
}

/// The body cached for a record OSV has none of. No record looks like it.
const ABSENT_RECORD: &[u8] = b"{\"amivuln\":\"no Ubuntu record\"}";

/// One CVE's Ubuntu record, with the status and age of the
/// document. No record at all is an answer, not a failure, and is remembered,
/// so an offline run with the same cache stays complete.
async fn fetch_ubuntu_record(
    f: &Fetcher<'_>,
    base: &str,
    cve: &str,
) -> Result<(Option<UbuntuRecord>, SourceStatus, Duration), String> {
    let Some(id) = amivuln_sources::osv::ubuntu_record_id(cve) else {
        return Ok((None, SourceStatus::Ok, Duration::ZERO));
    };
    let (body, status, age) = fetch_record(f, base, &id, cve).await?;
    let record = match body {
        Some(body) => amivuln_sources::osv::ubuntu_record(&body, cve).map_err(|e| e.to_string())?,
        None => None,
    };
    Ok((record, status, age))
}

/// One record by id, `None` when OSV has none, which is remembered.
async fn fetch_record(
    f: &Fetcher<'_>,
    base: &str,
    id: &str,
    cve: &str,
) -> Result<(Option<Vec<u8>>, SourceStatus, Duration), String> {
    if !amivuln_sources::osv::is_record_id(id) {
        return Err(format!("{cve}: not a record id"));
    }
    let key = format!("osv-advisory:{id}");
    let url = format!("{base}/v1/vulns/{id}");
    match fetch_cached_body(&f.ctx(), &key, &url, None).await {
        Ok(doc) if doc.body == ABSENT_RECORD => Ok((None, doc.status, doc.age)),
        Ok(doc) => Ok((Some(doc.body), doc.status, doc.age)),
        Err(FetchError::Unavailable(HttpError::Status(404))) => {
            // A cache write that fails only costs the next run a request.
            let _ = f.cache.put(&key, ABSENT_RECORD, None, None, f.now);
            Ok((None, SourceStatus::Ok, Duration::ZERO))
        }
        Err(e) => Err(describe(&e)),
    }
}

/// One package asked about in one OSV ecosystem.
pub(super) struct OsvQuery<'a> {
    name: &'a str,
    ecosystem: String,
    version: String,
    /// The one-query request document, which also names the cache entry.
    body: String,
}

/// A query with the cache key and the answer found so far.
pub(super) struct Slot<'q, 'a> {
    query: &'q OsvQuery<'a>,
    key: String,
    answer: Option<Result<Fetched, FetchError>>,
}

/// How much of a long answer a question needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pages {
    /// Every id, to judge a package.
    All,
    /// The first page, to learn whether OSV holds anything at all.
    First,
}

impl Pages {
    /// Whether a document answers the question as it is.
    fn answered_by(self, body: &[u8]) -> bool {
        self == Self::First || matches!(amivuln_sources::osv::next_page(body), Ok(None))
    }
}

/// The request for `queries`, each with the token of the page it wants.
fn batch_of(queries: &[(&OsvQuery<'_>, Option<&str>)]) -> Option<String> {
    let asked: Vec<_> = queries
        .iter()
        .map(|(query, page_token)| amivuln_sources::osv::BatchQuery {
            name: query.name,
            ecosystem: &query.ecosystem,
            version: &query.version,
            page_token: *page_token,
        })
        .collect();
    amivuln_sources::osv::batch_request_many(&asked).ok()
}

/// Sends one `querybatch` request and returns the answer of each query:
/// `None` when the answer cannot be used, an error when the request failed.
async fn post_batch(
    f: &Fetcher<'_>,
    url: &str,
    queries: &[(&OsvQuery<'_>, Option<&str>)],
) -> Result<Option<Vec<Vec<u8>>>, HttpError> {
    let Some(request) = batch_of(queries) else {
        return Ok(None);
    };
    let Response::Fresh { body, .. } = f.http.post_query(url, &request).await? else {
        return Ok(None);
    };
    Ok(amivuln_sources::osv::split_batch(&body, queries.len()).ok())
}

/// Reads the pages OSV left for the next request and joins them to the answers.
/// An answer whose pages cannot all be read stays as it is, so that reading its
/// ids fails and the source is not complete. Returns whether a request for
/// pages went unanswered.
async fn read_next_pages(f: &Fetcher<'_>, url: &str, slots: &mut [Slot<'_, '_>]) -> bool {
    for _ in 1..MAX_PAGES {
        let mut open: Vec<(&mut Slot<'_, '_>, String)> = slots
            .iter_mut()
            .filter_map(|slot| {
                let Some(Ok(doc)) = &slot.answer else {
                    return None;
                };
                let token = amivuln_sources::osv::next_page(&doc.body).ok().flatten()?;
                Some((slot, token))
            })
            .collect();
        if open.is_empty() {
            return false;
        }
        for chunk in open.chunks_mut(OSV_BATCH) {
            let asked: Vec<_> = chunk
                .iter()
                .map(|(slot, token)| (slot.query, Some(token.as_str())))
                .collect();
            let parts = match post_batch(f, url, &asked).await {
                Ok(Some(parts)) => parts,
                Err(HttpError::Timeout) => return true,
                Ok(None) | Err(_) => return false,
            };
            for ((slot, _), part) in chunk.iter_mut().zip(parts) {
                let Some(Ok(doc)) = &mut slot.answer else {
                    continue;
                };
                let Ok(merged) = amivuln_sources::osv::merge_pages(&doc.body, &part) else {
                    return false;
                };
                if Pages::All.answered_by(&merged) {
                    // A cache write that fails only costs the next run a request.
                    let _ = f.cache.put(&slot.key, &merged, None, None, f.now);
                }
                doc.body = merged;
            }
        }
    }
    false
}

/// The answers to `queries`, in order. Fresh cache entries are used as they
/// are, the rest go to OSV in batches of [`OSV_BATCH`], and each answer is
/// cached as the answer of its own query. Whatever a batch could not answer
/// falls back to the per-query path (stale cache, offline database, error).
/// With [`Pages::All`] the remaining pages of long answers are read too.
///
/// A request OSV leaves unanswered is not sent again query by query, which
/// would only repeat the wait. Once it costs an answer the cache cannot stand
/// in for, no other query is sent. `unanswered` records it for the pass: a
/// later call given it set answers from the cache alone (ADR-0028).
pub(super) async fn query_osv(
    f: &Fetcher<'_>,
    base: &str,
    queries: &[OsvQuery<'_>],
    pages: Pages,
    unanswered: &mut bool,
) -> Vec<Result<Fetched, FetchError>> {
    let url = format!("{base}/v1/querybatch");
    let mut slots: Vec<Slot<'_, '_>> = queries
        .iter()
        .map(|query| Slot {
            query,
            key: format!("osv:{}", query.body),
            answer: None,
        })
        .collect();
    for slot in &mut slots {
        if let Ok(amivuln_cache::Lookup::Fresh(e)) = f.cache.get(&slot.key, f.now, f.policy)
            && pages.answered_by(&e.body)
        {
            slot.answer = Some(Ok(Fetched {
                age: Duration::from_secs(
                    u64::try_from(f.now.saturating_sub(e.fetched_at)).unwrap_or(0),
                ),
                body: e.body,
                status: SourceStatus::Ok,
            }));
        }
    }
    // Whether to send nothing more.
    let mut stop = *unanswered;
    if !f.offline && !stop {
        let mut pending: Vec<&mut Slot<'_, '_>> =
            slots.iter_mut().filter(|s| s.answer.is_none()).collect();
        for chunk in pending.chunks_mut(OSV_BATCH) {
            let asked: Vec<_> = chunk.iter().map(|s| (s.query, None)).collect();
            let parts = match post_batch(f, &url, &asked).await {
                Ok(Some(parts)) => parts,
                Err(HttpError::Timeout) => {
                    *unanswered = true;
                    for slot in chunk.iter_mut() {
                        let kept = fetch_after_failure(&f.ctx(), &slot.key, HttpError::Timeout);
                        stop |= kept.is_err();
                        slot.answer = Some(kept);
                    }
                    if stop {
                        break;
                    }
                    continue;
                }
                Ok(None) | Err(_) => continue,
            };
            for (slot, part) in chunk.iter_mut().zip(parts) {
                // A part with pages left is cached once they are joined. A
                // cache write that fails only costs the next run a request.
                if pages.answered_by(&part) {
                    let _ = f.cache.put(&slot.key, &part, None, None, f.now);
                }
                slot.answer = Some(Ok(Fetched {
                    body: part,
                    status: SourceStatus::Ok,
                    age: Duration::ZERO,
                }));
            }
        }
    }
    for slot in &mut slots {
        if slot.answer.is_some() {
            continue;
        }
        let answer = if stop {
            fetch_after_failure(&f.ctx(), &slot.key, HttpError::Timeout)
        } else {
            let answer = fetch_cached_body(&f.ctx(), &slot.key, &url, Some(&slot.query.body)).await;
            if matches!(answer, Err(FetchError::Unavailable(HttpError::Timeout))) {
                stop = true;
                *unanswered = true;
            }
            answer
        };
        slot.answer = Some(answer);
    }
    if pages == Pages::All && !f.offline && !stop {
        *unanswered |= read_next_pages(f, &url, &mut slots).await;
    }
    slots.into_iter().filter_map(|s| s.answer).collect()
}

/// Source packages whose advisories every release of a distribution has, or is
/// the first to get. Asking them tells "a clean package" from "a release OSV
/// holds no data for"; none for a distribution that is not judged by OSV.
fn probe_packages(eco: Ecosystem) -> &'static [&'static str] {
    match eco {
        Ecosystem::Ubuntu(_) => &["linux"],
        // A new openSUSE release gets kernel updates before any of OpenSSL.
        Ecosystem::Opensuse(_) => &["openssl-3", "kernel-default"],
        Ecosystem::Alpine(_)
        | Ecosystem::Debian(_)
        | Ecosystem::Rocky(_)
        | Ecosystem::Alma(_)
        | Ecosystem::Rhel(_) => &["openssl"],
        _ => &[],
    }
}

/// A version no package ever had, so the probe's answer is about the data, not
/// about the version asked.
fn probe_version(eco: Ecosystem) -> &'static str {
    match eco {
        Ecosystem::Alpine(_) => "0.0.1-r0",
        Ecosystem::Debian(_) | Ecosystem::Ubuntu(_) | Ecosystem::Opensuse(_) => "0.0.1-1",
        _ => "0.0.1-1.el9",
    }
}

/// Fails the source for a distribution release whose answer cannot be trusted
/// as complete.
///
/// OSV answers "nothing" both for a clean package and for a release it holds no
/// data for, so when no package of a release got an advisory, one more question
/// tells the two apart. Releases past their support are judged apart, in
/// `support`.
async fn distro_coverage(
    f: &Fetcher<'_>,
    base: &str,
    packages: &[(String, PackageRef)],
    asked: &[(String, Vec<String>)],
    unanswered: &mut bool,
) -> SourceStatus {
    let mut status = SourceStatus::Ok;
    let mut silent = std::collections::BTreeMap::new();
    for (_, pkg) in packages {
        if probe_packages(pkg.ecosystem).is_empty() {
            continue;
        }
        let ecosystems = pkg.ecosystem.osv_ecosystems();
        if ecosystems.is_empty() {
            continue;
        }
        // A subpackage's source is only comparable with its release (ADR-0018).
        let no_source = pkg
            .source_name
            .as_ref()
            .is_none_or(|source| *source != pkg.name && pkg.source_vr.is_none());
        if matches!(pkg.ecosystem, Ecosystem::Rocky(_)) && no_source {
            status = SourceStatus::Failed(
                "Rocky Linux files advisories by source package and an input names none, or names one without its release, so the result is not complete"
                    .to_owned(),
            );
        }
        if let Ecosystem::Rhel(value) = pkg.ecosystem
            && matches!(Ecosystem::rhel_release(value), (major, None) if major >= 10)
        {
            status = SourceStatus::Failed(format!(
                "RHEL {value} is judged by its minor release and none is known, so the result is not complete; use --distro rhel:{value}.N"
            ));
        }
        if asked
            .iter()
            .all(|(e, ids)| ids.is_empty() || !ecosystems.contains(e))
        {
            silent.insert(ecosystems, pkg.ecosystem);
        }
    }
    for (ecosystems, eco) in silent {
        let version = probe_version(eco);
        let mut probe = Vec::new();
        for (name, ecosystem) in probe_packages(eco)
            .iter()
            .flat_map(|name| ecosystems.iter().map(move |e| (name, e)))
        {
            let body = match amivuln_sources::osv::batch_request(name, ecosystem, version) {
                Ok(body) => body,
                Err(e) => return SourceStatus::Failed(e.to_string()),
            };
            probe.push(OsvQuery {
                name,
                ecosystem: ecosystem.clone(),
                version: version.to_owned(),
                body,
            });
        }
        let mut found = false;
        let mut failure = None;
        for answer in query_osv(f, base, &probe, Pages::First, unanswered).await {
            let ids = answer.map_err(|e| describe(&e)).and_then(|d| {
                amivuln_sources::osv::parse_first_page(&d.body).map_err(|e| e.to_string())
            });
            match ids {
                Ok(ids) => found |= !ids.is_empty(),
                Err(why) => failure = Some(why),
            }
        }
        if let Some(why) = failure {
            status = worse(status, SourceStatus::Failed(why));
        } else if !found {
            let first = ecosystems.first().map_or("", String::as_str);
            status = worse(
                status,
                SourceStatus::Failed(format!(
                    "OSV has no data for {first}, so nothing can be said about it"
                )),
            );
        }
    }
    status
}

/// Loads the OSV data for the host's ecosystem.
///
/// Debian and Ubuntu advisories are fetched per package (one batched request
/// per package, then one advisory document per id). The cache key is the
/// request body, so the same package-version pair is not asked twice.
pub(super) async fn load_osv(
    f: &Fetcher<'_>,
    cfg: &Config,
    packages: &[(String, PackageRef)],
    own_pass: bool,
) -> (Option<DistroData>, SourceReport) {
    // A cold run caches thousands of documents, and one commit each would
    // cost more than some of the requests (ADR-0041).
    f.cache.start_batch();
    let loaded = load_batched(f, cfg, packages, own_pass).await;
    // A cache write that fails only costs the next run a request.
    let _ = f.cache.end_batch();
    loaded
}

async fn load_batched(
    f: &Fetcher<'_>,
    cfg: &Config,
    packages: &[(String, PackageRef)],
    own_pass: bool,
) -> (Option<DistroData>, SourceReport) {
    // A language-only pass reads `sources.osv`; a distro pass reads
    // `sources.distro`, which doubles as the OSV endpoint on OSV distros.
    let (required, url_override) = if own_pass {
        (cfg.sources.osv.required, cfg.sources.osv.url.clone())
    } else {
        (cfg.sources.distro.required, cfg.sources.distro.url.clone())
    };
    let fail = |why: String| {
        (
            None,
            report_of(
                SourceId::Osv,
                required,
                SourceStatus::Failed(why),
                Duration::ZERO,
            ),
        )
    };
    // The endpoint override is the API base (an internal mirror).
    let base = url_override.unwrap_or_else(|| OSV_URL.to_owned());
    let base = base.trim_end_matches('/');
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    // Every (package, OSV ecosystem) question. Red Hat files a package under
    // several repositories, so a package may add more than one.
    let mut queries: Vec<OsvQuery<'_>> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    for (index, (_, pkg)) in packages.iter().enumerate() {
        let osv_ecosystems = pkg.ecosystem.osv_ecosystems();
        if osv_ecosystems.is_empty() {
            return fail(format!("package {} has no OSV data", pkg.name));
        }
        let Some(version) = osv_query_version(pkg.ecosystem, &pkg.advisory_version()) else {
            return fail(format!(
                "package {} has a version kind OSV cannot match for this distro; check the --distro value",
                pkg.name
            ));
        };
        let asked = questions(pkg, &version);
        for osv_eco in osv_ecosystems {
            for (name, version) in &asked {
                let body =
                    match amivuln_sources::osv::batch_request(name, osv_eco.as_str(), version) {
                        Ok(b) => b,
                        Err(e) => return fail(e.to_string()),
                    };
                queries.push(OsvQuery {
                    name,
                    ecosystem: osv_eco.clone(),
                    version: version.clone(),
                    body,
                });
                owner.push(index);
            }
        }
    }
    // Set once a question of this pass goes unanswered: the coverage questions
    // that follow are then not asked, and the advisories are fetched all the
    // same.
    let mut unanswered = false;
    let answers = query_osv(f, base, &queries, Pages::All, &mut unanswered).await;
    let mut ids_by_package: Vec<Vec<String>> = vec![Vec::new(); packages.len()];
    // One entry per (OSV ecosystem, advisory ids found there).
    let mut asked: Vec<(String, Vec<String>)> = Vec::new();
    for ((query, index), answer) in queries.iter().zip(owner).zip(answers) {
        let batch = match answer {
            Ok(d) => d,
            Err(e) => return fail(describe(&e)),
        };
        let found = match amivuln_sources::osv::parse_batch(&batch.body) {
            Ok(found) => {
                status = worse(status, batch.status);
                age = age.max(batch.age);
                found
            }
            Err(e) => {
                status = worse(status, SourceStatus::Failed(e.to_string()));
                // What was read of an answer with pages left is still shown.
                amivuln_sources::osv::parse_first_page(&batch.body).unwrap_or_default()
            }
        };
        if let Some(ids) = ids_by_package.get_mut(index) {
            ids.extend(found.iter().cloned());
        }
        asked.push((query.ecosystem.clone(), found));
    }
    let covered = distro_coverage(f, base, packages, &asked, &mut unanswered).await;
    status = worse(status, covered);
    let named = name_coverage(f, base, packages, &ids_by_package, &mut unanswered).await;
    status = worse(status, named);
    for ids in &mut ids_by_package {
        ids.sort();
        ids.dedup();
    }
    let (entries, adv_status, adv_age) = fetch_all_advisories(f, base, &asked).await;
    status = worse(status, adv_status);
    age = age.max(adv_age);
    let mut per_package = split_per_package(&entries, &ids_by_package);
    let (rating_status, rating_age) =
        rate_ubuntu_findings(f, base, packages, &mut per_package).await;
    status = worse(status, rating_status);
    age = age.max(rating_age);
    (
        Some(DistroData::Osv(per_package)),
        report_of(SourceId::Osv, required, status, age),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Fetcher, PackageRef};
    use amivuln_cache::{Cache, Policy as CachePolicy};
    use amivuln_sources::http::{HttpClient, HttpConfig};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn rocky_is_asked_by_binary_and_source_name() {
        let package = |ecosystem, source: &str, source_vr: Option<&str>| PackageRef {
            module_stream: None,
            ecosystem,
            name: "device-mapper".into(),
            source_name: Some(source.into()),
            source_vr: source_vr.map(str::to_owned),
            version: amivuln_core::Version::Rpm(
                "8:1.02.181-15.el8".parse().unwrap_or_else(|n| match n {}),
            ),
            arch: None,
            upstream: None,
            slot: None,
            provenance: amivuln_core::Provenance::PackageDb,
        };
        let binary = ("device-mapper", "8:1.02.181-15.el8".to_owned());
        // The source's own release, from epoch 0 on: its epoch is not known.
        let rocky = package(Ecosystem::Rocky(8), "lvm2", Some("2.03.14-15.el8"));
        assert_eq!(
            questions(&rocky, "8:1.02.181-15.el8"),
            [binary.clone(), ("lvm2", "0:2.03.14-15.el8".to_owned())]
        );
        let same_release = package(Ecosystem::Rocky(8), "lvm2", None);
        assert_eq!(
            questions(&same_release, "8:1.02.181-15.el8"),
            [binary.clone(), ("lvm2", "8:1.02.181-15.el8".to_owned())]
        );
        let alma = package(Ecosystem::Alma(8), "lvm2", None);
        assert_eq!(questions(&alma, "8:1.02.181-15.el8"), [binary]);
    }

    /// OSV matches versions itself, and `32:` is above every fix Rocky Linux
    /// writes with `2:`, so the cut epoch is asked too.
    #[test]
    fn a_two_digit_rocky_epoch_is_also_asked_by_its_last_digit() {
        let package = |ecosystem| PackageRef {
            module_stream: None,
            ecosystem,
            name: "bind".into(),
            source_name: Some("bind".into()),
            source_vr: None,
            version: amivuln_core::Version::Rpm(
                "32:9.16.23-14.el9".parse().unwrap_or_else(|n| match n {}),
            ),
            arch: None,
            upstream: None,
            slot: None,
            provenance: amivuln_core::Provenance::PackageDb,
        };
        assert_eq!(
            questions(&package(Ecosystem::Rocky(9)), "32:9.16.23-14.el9"),
            [
                ("bind", "32:9.16.23-14.el9".to_owned()),
                ("bind", "2:9.16.23-14.el9".to_owned())
            ]
        );
        assert_eq!(
            questions(&package(Ecosystem::Alma(9)), "32:9.16.23-14.el9"),
            [("bind", "32:9.16.23-14.el9".to_owned())]
        );
    }

    /// Fetches against an empty offline cache, so every document fails fast.
    async fn offline_fetch(ids: &[String]) -> SourceStatus {
        let http = HttpClient::new(HttpConfig::default()).unwrap();
        let cache = Cache::in_memory().unwrap();
        let f = Fetcher {
            http: &http,
            cache: &cache,
            now: 0,
            policy: CachePolicy {
                ttl: 1,
                stale_max_age: 1,
            },
            offline: true,
            offline_db: None,
            nvd_http: None,
        };
        fetch_advisories(&f, "https://osv.invalid", "Debian:12", ids)
            .await
            .1
    }

    /// A client whose requests get 100 ms and queries 1 s, with no wait
    /// between attempts.
    fn short_limits() -> HttpClient {
        HttpClient::new(HttpConfig {
            timeout: Duration::from_millis(100),
            query_timeout: Duration::from_secs(1),
            allow_insecure: true,
            retry: amivuln_sources::resilience::RetryPolicy {
                base: Duration::from_millis(1),
                ..Default::default()
            },
            ..HttpConfig::default()
        })
        .unwrap()
    }

    fn queries_for(names: &[&'static str]) -> Vec<OsvQuery<'static>> {
        names
            .iter()
            .map(|name| OsvQuery {
                name,
                ecosystem: "Debian:12".to_owned(),
                version: "1".to_owned(),
                body: amivuln_sources::osv::batch_request(name, "Debian:12", "1").unwrap(),
            })
            .collect()
    }

    /// Asks every page of `queries` of `server`, with `cache` as it is.
    async fn ask(
        server: &MockServer,
        cache: &Cache,
        queries: &[OsvQuery<'_>],
    ) -> Vec<Result<Fetched, FetchError>> {
        let http = short_limits();
        let f = Fetcher {
            http: &http,
            cache,
            now: 500,
            policy: CachePolicy {
                ttl: 100,
                stale_max_age: 1000,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        query_osv(&f, &server.uri(), queries, Pages::All, &mut false).await
    }

    /// An OSV that answers with one advisory for `openssl` and one for `curl`,
    /// nothing for any other name, and never answers a request whose body holds
    /// `silent`. With `paged`, `openssl` has a next page.
    async fn partly_silent(silent: &'static str, paged: bool) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body = String::from_utf8_lossy(&request.body).into_owned();
                let asked: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let results: Vec<_> = asked["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|q| match q["package"]["name"].as_str() {
                        Some("openssl") if paged => serde_json::json!({
                            "vulns": [{"id": "DEBIAN-CVE-2099-0001"}],
                            "next_page_token": "two"
                        }),
                        Some("openssl") => {
                            serde_json::json!({"vulns": [{"id": "DEBIAN-CVE-2099-0001"}]})
                        }
                        Some("curl") => {
                            serde_json::json!({"vulns": [{"id": "DEBIAN-CVE-2099-0002"}]})
                        }
                        _ => serde_json::json!({}),
                    })
                    .collect();
                let answer = ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "results": results }));
                if body.contains(silent) {
                    answer.set_delay(Duration::from_secs(30))
                } else {
                    answer
                }
            })
            .mount(&server)
            .await;
        for (name, number) in [("openssl", "0001"), ("curl", "0002")] {
            Mock::given(method("GET"))
                .and(path(format!("/v1/vulns/DEBIAN-CVE-2099-{number}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": format!("DEBIAN-CVE-2099-{number}"),
                    "upstream": [format!("CVE-2099-{number}")],
                    "affected": [{
                        "package": {"name": name, "ecosystem": "Debian:12"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [
                            {"introduced": "0"}, {"fixed": "9"}
                        ]}]
                    }]
                })))
                .mount(&server)
                .await;
        }
        server
    }

    /// Loads `names`, given without a source package, from `server` with an
    /// empty cache. Returns how many advisory entries each package got, and
    /// the status of the source.
    async fn load(server: &MockServer, names: &[&str]) -> (Vec<usize>, SourceStatus) {
        load_with(server, names, &Cache::in_memory().unwrap()).await
    }

    async fn load_with(
        server: &MockServer,
        names: &[&str],
        cache: &Cache,
    ) -> (Vec<usize>, SourceStatus) {
        let packages: Vec<(String, PackageRef)> = names
            .iter()
            .map(|name| {
                let package = PackageRef {
                    module_stream: None,
                    ecosystem: Ecosystem::Debian(12),
                    name: (*name).to_owned(),
                    source_name: None,
                    source_vr: None,
                    version: amivuln_core::Version::Deb("1".parse().unwrap_or_else(|n| match n {})),
                    arch: None,
                    upstream: None,
                    slot: None,
                    provenance: amivuln_core::Provenance::UserInput,
                };
                ((*name).to_owned(), package)
            })
            .collect();
        let mut cfg = Config::default();
        cfg.sources.distro.url = Some(server.uri());
        let http = short_limits();
        let f = Fetcher {
            http: &http,
            cache,
            now: 500,
            policy: CachePolicy {
                ttl: 100,
                stale_max_age: 1000,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        let (data, report) = load_osv(&f, &cfg, &packages, false).await;
        let Some(DistroData::Osv(per_package)) = data else {
            return (Vec::new(), report.status);
        };
        let found = per_package.iter().map(|d| d.entries().len()).collect();
        (found, report.status)
    }

    /// One slow record must not keep the others waiting for it, and the
    /// entries still come in the order of the ids.
    #[tokio::test]
    async fn a_slow_advisory_does_not_hold_back_the_rest() {
        let server = MockServer::start().await;
        let ids: Vec<String> = (1..=20)
            .map(|n| format!("DEBIAN-CVE-2099-{n:04}"))
            .collect();
        for (n, id) in ids.iter().enumerate() {
            let answer = ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id, "upstream": [id.trim_start_matches("DEBIAN-")]
            }));
            Mock::given(method("GET"))
                .and(path(format!("/v1/vulns/{id}")))
                .respond_with(if n == 0 {
                    answer.set_delay(Duration::from_secs(3))
                } else {
                    answer
                })
                .mount(&server)
                .await;
        }
        let http = HttpClient::new(HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        })
        .unwrap();
        let cache = Cache::in_memory().unwrap();
        let f = Fetcher {
            http: &http,
            cache: &cache,
            now: 500,
            policy: CachePolicy {
                ttl: 100,
                stale_max_age: 1000,
            },
            offline: false,
            offline_db: None,
            nvd_http: None,
        };
        let base = server.uri();
        let asked_early = async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            server.received_requests().await.unwrap().len()
        };
        let ((entries, status, _), early) =
            tokio::join!(fetch_advisories(&f, &base, "Debian:12", &ids), asked_early);
        assert_eq!(status, SourceStatus::Ok);
        assert_eq!(early, ids.len());
        let order: Vec<&str> = entries.iter().map(|e| e.advisory.as_str()).collect();
        assert_eq!(order, ids);
    }

    /// The writes of a load are on disk once it returns.
    #[tokio::test]
    async fn a_load_leaves_its_answers_in_the_cache_file() {
        let server = partly_silent("no-such-name", false).await;
        let dir = tempfile::tempdir().unwrap();
        let path_of_cache = dir.path().join("cache.sqlite");
        let cache = Cache::open(&path_of_cache).unwrap();
        let (found, status) = load_with(&server, &["openssl", "curl"], &cache).await;
        assert_eq!((found, status), (vec![1, 1], SourceStatus::Ok));
        let other = Cache::open(&path_of_cache).unwrap();
        assert_eq!(other.info().unwrap().entries, 4);
    }

    /// Requests the server got, queries first.
    async fn requests(server: &MockServer) -> (usize, usize) {
        let all = server.received_requests().await.unwrap();
        let queries = all.iter().filter(|r| r.method.as_str() == "POST").count();
        (queries, all.len() - queries)
    }

    /// The advisories behind the answers that came are fetched whatever other
    /// question went unanswered, and no further question follows that one.
    #[tokio::test]
    async fn advisories_are_still_fetched_after_an_unanswered_next_page() {
        let server = partly_silent("page_token", true).await;
        // `libfoo` has nothing, so its name would be asked about next.
        let (found, status) = load(&server, &["openssl", "curl", "libfoo"]).await;
        assert_eq!(found, [1, 1, 0], "{status:?}");
        assert!(matches!(status, SourceStatus::Failed(_)), "{status:?}");
        // The batch, and the next page twice.
        assert_eq!(requests(&server).await, (3, 2));
    }

    #[tokio::test]
    async fn advisories_are_still_fetched_after_an_unanswered_coverage_question() {
        // The version no package ever had marks the coverage questions.
        let server = partly_silent("0.0.1-1", false).await;
        let (found, status) = load(&server, &["openssl", "curl", "libfoo"]).await;
        assert_eq!(found, [1, 1, 0], "{status:?}");
        assert!(matches!(status, SourceStatus::Failed(_)), "{status:?}");
        assert_eq!(requests(&server).await, (3, 2));
    }

    /// An unanswered batch the cache stands in for loses nothing, so the other
    /// batches are still asked.
    #[tokio::test]
    async fn a_batch_the_cache_covers_does_not_end_the_asking() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer(OSV_BATCH).set_delay(Duration::from_secs(30)))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(answer(1))
            .mount(&server)
            .await;
        let names: Vec<&'static str> = (0..=OSV_BATCH)
            .map(|i| &*Box::leak(format!("p{i}").into_boxed_str()))
            .collect();
        let queries = queries_for(&names);
        let cache = Cache::in_memory().unwrap();
        for query in &queries[..OSV_BATCH] {
            let key = format!("osv:{}", query.body);
            cache
                .put(&key, br#"{"results":[{}]}"#, None, None, 0)
                .unwrap();
        }
        let answers = ask(&server, &cache, &queries).await;
        assert!(answers.iter().all(Result::is_ok), "{:?}", answers.last());
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    fn answer(results: usize) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": vec![serde_json::json!({}); results]
        }))
    }

    #[tokio::test]
    async fn a_batch_slower_than_the_request_timeout_is_answered() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer(2).set_delay(Duration::from_millis(300)))
            .expect(1)
            .mount(&server)
            .await;
        let cache = Cache::in_memory().unwrap();
        let answers = ask(&server, &cache, &queries_for(&["linux", "bash"])).await;
        assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    }

    #[tokio::test]
    async fn an_unanswered_batch_is_not_asked_again_query_by_query() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(answer(3).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let cache = Cache::in_memory().unwrap();
        let queries = queries_for(&["linux", "bash", "curl"]);
        // A stale answer still stands in for the one the network did not give.
        let key = format!("osv:{}", queries[1].body);
        cache
            .put(&key, br#"{"results":[{}]}"#, None, None, 0)
            .unwrap();
        let answers = ask(&server, &cache, &queries).await;
        assert!(
            matches!(
                answers.as_slice(),
                [
                    Err(FetchError::Unavailable(HttpError::Timeout)),
                    Ok(Fetched {
                        status: SourceStatus::Stale,
                        ..
                    }),
                    Err(FetchError::Unavailable(HttpError::Timeout)),
                ]
            ),
            "{answers:?}"
        );
        // The batch and its one repetition.
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn the_first_unanswered_single_query_ends_the_asking() {
        let server = MockServer::start().await;
        // The batch fails at once, every query after it gets no answer.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(answer(1).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let cache = Cache::in_memory().unwrap();
        let answers = ask(&server, &cache, &queries_for(&["linux", "bash", "curl"])).await;
        assert!(
            answers
                .iter()
                .all(|a| matches!(a, Err(FetchError::Unavailable(HttpError::Timeout)))),
            "{answers:?}"
        );
        // The batch, then one query twice.
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn only_a_real_cut_reports_the_advisory_limit() {
        let ids = |n: usize| {
            (0..n)
                .map(|i| format!("DEBIAN-CVE-2024-{i:04}"))
                .collect::<Vec<_>>()
        };
        // The documents fail (offline), but the limit is not the cause.
        let under = format!("{:?}", offline_fetch(&ids(3)).await);
        assert!(
            under.contains("Failed") && !under.contains("exceeded"),
            "{under}"
        );
        let over = format!("{:?}", offline_fetch(&ids(MAX_OSV_ADVISORIES + 1)).await);
        assert!(over.contains("exceeded the fetch limit"), "{over}");
    }
}
