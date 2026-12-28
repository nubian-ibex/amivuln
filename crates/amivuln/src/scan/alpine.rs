// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CVEs Alpine has not fixed (ADR-0045).

use std::collections::{BTreeMap, BTreeSet};

use amivuln_core::{PackageRef, Version, apply_vex, sort_findings};
use amivuln_sources::alpine::{Secdb, tracker_cves, upstream_repository, upstream_version};
use amivuln_version::ApkVersion;
use futures_util::StreamExt;

use super::osv::{ADVISORY_PARALLEL, OSV_URL};
use super::{
    Config, Duration, Ecosystem, FetchError, Fetcher, Finding, HttpError, Severity, SourceId,
    SourceReport, SourceStatus, TargetReport, Verdict, VexStatement, describe, fetch_cached_body,
    report_of, worse,
};

const TRACKER_URL: &str = "https://security.alpinelinux.org";
const SECDB_URL: &str = "https://secdb.alpinelinux.org";
/// Pages of one upstream query followed.
const MAX_PAGES: usize = 20;
/// The words a finding carries when only upstream data says it applies.
const NO_FIX: &str = "no Alpine fix, from upstream data";

/// A source package at a release and upstream version.
type Asked = (u16, String, String);

#[derive(Default)]
struct Health {
    status: Option<SourceStatus>,
    age: Duration,
}

impl Health {
    fn saw(&mut self, status: SourceStatus, age: Duration) {
        let earlier = self.status.take().unwrap_or(SourceStatus::Ok);
        self.status = Some(worse(earlier, status));
        self.age = self.age.max(age);
    }

    fn failed(&mut self, why: String) {
        self.saw(SourceStatus::Failed(why), Duration::ZERO);
    }
}

/// What Alpine's data and the upstream records say of the Alpine packages,
/// fetched while the distribution's advisories are.
pub(super) struct Open {
    secdbs: BTreeMap<u16, Secdb>,
    candidates: BTreeMap<Asked, BTreeSet<String>>,
    report: SourceReport,
}

fn asked_of(p: &PackageRef) -> Option<Asked> {
    let Ecosystem::Alpine(release) = p.ecosystem else {
        return None;
    };
    let origin = p.source_name.clone().unwrap_or_else(|| p.name.clone());
    Some((release, origin, upstream_version(&p.version.to_string())))
}

pub(super) async fn fetch_open(
    f: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> Option<Open> {
    let source = &cfg.sources.alpine_unfixed;
    let asked: BTreeSet<Asked> = resolved.iter().filter_map(|(_, p)| asked_of(p)).collect();
    if asked.is_empty() {
        return None;
    }
    if !source.enabled {
        let why =
            "disabled: a CVE with no released fix is not seen, so the result is a lower bound";
        let report = report_of(
            SourceId::AlpineUnfixed,
            false,
            SourceStatus::Skipped(why.to_owned()),
            Duration::ZERO,
        );
        return Some(Open {
            secdbs: BTreeMap::new(),
            candidates: BTreeMap::new(),
            report,
        });
    }
    let mut health = Health::default();
    let secdbs = load_secdbs(f, source.url.as_deref(), &asked, &mut health).await;
    let base = source.url.as_deref().unwrap_or(TRACKER_URL);
    let osv = cfg.sources.osv.url.as_deref().unwrap_or(OSV_URL);
    let answers: Vec<_> = futures_util::stream::iter(asked)
        .map(|(release, origin, version)| async move {
            let (tracker, upstream) = futures_util::future::join(
                from_tracker(f, base, &origin, &version),
                from_upstream(f, osv, &origin, &version),
            )
            .await;
            ((release, origin, version), tracker, upstream)
        })
        .buffer_unordered(ADVISORY_PARALLEL)
        .collect()
        .await;
    let mut candidates: BTreeMap<Asked, BTreeSet<String>> = BTreeMap::new();
    for (key, tracker, upstream) in answers {
        let found = candidates.entry(key).or_default();
        for answer in [tracker, upstream] {
            match answer {
                Ok((cves, status, age)) => {
                    health.saw(status, age);
                    found.extend(cves);
                }
                Err(why) => health.failed(why),
            }
        }
    }
    let report = report_of(
        SourceId::AlpineUnfixed,
        source.required,
        health.status.unwrap_or(SourceStatus::Ok),
        health.age,
    );
    Some(Open {
        secdbs,
        candidates,
        report,
    })
}

/// Adds to each Alpine package the CVEs that apply to its version and that
/// Alpine has not fixed, and the fixes of `secdb` OSV did not give. Alpine's
/// own word wins: what `secdb` lists as fixed at or below the installed
/// version, or as not affecting the package, is not added.
pub(super) fn add_open(
    open: Option<Open>,
    reports: &mut [TargetReport],
    vex: &[VexStatement],
) -> Option<SourceReport> {
    let open = open?;
    for t in reports {
        let Some(key) = asked_of(&t.package) else {
            continue;
        };
        // Without its `secdb` a candidate cannot be told from a fixed one.
        let Some(secdb) = open.secdbs.get(&key.0) else {
            continue;
        };
        merge(t, secdb.of(&key.1), open.candidates.get(&key), vex);
    }
    Some(open.report)
}

/// Adds what `secdb` and the candidates say of one package.
fn merge(
    t: &mut TargetReport,
    records: &[(String, String)],
    candidates: Option<&BTreeSet<String>>,
    vex: &[VexStatement],
) {
    let Version::Apk(installed) = &t.package.version else {
        return;
    };
    // The highest fix of each CVE; version `0` means it never applied.
    let mut fixes: BTreeMap<&str, ApkVersion> = BTreeMap::new();
    for (version, cve) in records {
        let version: ApkVersion = version.parse().unwrap_or_else(|never| match never {});
        let at = fixes.entry(cve).or_insert_with(|| version.clone());
        if version > *at {
            *at = version;
        }
    }
    let known: BTreeSet<String> = t
        .findings
        .iter()
        .chain(&t.resolved)
        .map(|x| x.id.clone())
        .collect();
    let pending = fixes
        .iter()
        .filter(|(_, fix)| *fix > installed)
        .map(|(cve, fix)| (*cve, Some(Version::Apk(fix.clone()))));
    let open = candidates
        .into_iter()
        .flatten()
        .filter(|cve| !fixes.contains_key(cve.as_str()))
        .map(|cve| (cve.as_str(), None));
    let added: Vec<(String, Option<Version>)> = pending
        .chain(open)
        .filter(|(cve, _)| !known.contains(*cve))
        .map(|(cve, fix)| (cve.to_owned(), fix))
        .collect();
    for (cve, fixed_in) in added {
        let unfixed = fixed_in.is_none();
        let mut verdict = Verdict::Affected { fixed_in };
        apply_vex(&mut verdict, vex, &cve);
        let mut finding = Finding::new(cve, Severity::Unknown, verdict);
        finding.vendor_state = unfixed.then(|| NO_FIX.to_owned());
        if matches!(finding.verdict, Verdict::NotAffected(_) | Verdict::Patched) {
            t.resolved.push(finding);
        } else {
            t.findings.push(finding);
        }
    }
    sort_findings(&mut t.findings);
}

async fn load_secdbs(
    f: &Fetcher<'_>,
    mirror: Option<&str>,
    asked: &BTreeSet<Asked>,
    health: &mut Health,
) -> BTreeMap<u16, Secdb> {
    let base = mirror.unwrap_or(SECDB_URL);
    let releases: BTreeSet<u16> = asked.iter().map(|(r, ..)| *r).collect();
    let mut out = BTreeMap::new();
    'releases: for release in releases {
        let mut db = Secdb::default();
        for repo in ["main", "community"] {
            let url = format!("{base}/v{}.{}/{repo}.json", release / 100, release % 100);
            let read = match f.get(&url).await {
                Ok(d) => db
                    .add(&d.body)
                    .map(|()| (d.status, d.age))
                    .map_err(|e| e.to_string()),
                Err(e) => Err(describe(&e)),
            };
            match read {
                Ok((status, age)) => health.saw(status, age),
                Err(why) => {
                    health.failed(format!("secdb {repo}: {why}"));
                    continue 'releases;
                }
            }
        }
        out.insert(release, db);
    }
    out
}

type Answer = Result<(BTreeSet<String>, SourceStatus, Duration), String>;

async fn from_tracker(f: &Fetcher<'_>, base: &str, origin: &str, version: &str) -> Answer {
    let valid = !origin.is_empty()
        && origin
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && !origin.starts_with('.');
    if !valid {
        return Err(format!("{origin}: not a package name"));
    }
    let url = format!("{base}/srcpkg/{origin}");
    let key = format!("alpine-tracker:{url}");
    match fetch_cached_body(&f.ctx(), &key, &url, None).await {
        Ok(d) => tracker_cves(&d.body, version)
            .map(|cves| (cves, d.status, d.age))
            .map_err(|e| format!("{origin}: {e}")),
        // The tracker has no page for a package with no CVE.
        Err(FetchError::Unavailable(HttpError::Status(404))) => {
            // Remembered, so an offline run with the same cache stays
            // complete. A write that fails only costs a request.
            let _ = f.cache.put(&key, br#"{"cpeMatch":[]}"#, None, None, f.now);
            Ok((BTreeSet::new(), SourceStatus::Ok, Duration::ZERO))
        }
        Err(e) => Err(format!("{origin}: {}", describe(&e))),
    }
}

async fn from_upstream(f: &Fetcher<'_>, base: &str, origin: &str, version: &str) -> Answer {
    let mut cves = BTreeSet::new();
    let (mut status, mut age) = (SourceStatus::Ok, Duration::ZERO);
    let Some(repository) = upstream_repository(origin) else {
        return Ok((cves, status, age));
    };
    let url = format!("{base}/v1/query");
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut body = serde_json::Map::new();
        body.insert(
            "package".to_owned(),
            serde_json::json!({"name": repository, "ecosystem": "GIT"}),
        );
        body.insert("version".to_owned(), version.into());
        if let Some(t) = token.take() {
            body.insert("page_token".to_owned(), t.into());
        }
        let body = serde_json::Value::Object(body).to_string();
        let key = format!("osv-git:{base}:{body}");
        let doc = fetch_cached_body(&f.ctx(), &key, &url, Some(&body))
            .await
            .map_err(|e| format!("{origin}: {}", describe(&e)))?;
        status = worse(status, doc.status);
        age = age.max(doc.age);
        let (found, next) = amivuln_sources::osv::parse_query_cves(&doc.body)
            .map_err(|e| format!("{origin}: {e}"))?;
        cves.extend(found);
        match next {
            Some(next) => token = Some(next),
            None => return Ok((cves, status, age)),
        }
    }
    Err(format!(
        "{origin}: more than {MAX_PAGES} pages of upstream records"
    ))
}
