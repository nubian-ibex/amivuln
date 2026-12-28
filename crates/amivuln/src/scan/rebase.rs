// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Findings a rebase brought into a RHEL-family package (ADR-0046).
//!
//! Red Hat moves some packages to a newer upstream version within a release,
//! and the errata of the new one list CVEs of code the old one never had.
//! "Older than the fix" then marks the old one as affected.

use std::collections::{BTreeMap, BTreeSet};

use amivuln_core::{Version, sort_findings};
use amivuln_sources::cna::states_affected;
use futures_util::StreamExt;

use super::osv::ADVISORY_PARALLEL;
use super::{
    Config, Duration, Ecosystem, FetchError, Fetcher, HttpError, SourceId, SourceReport,
    SourceStatus, TargetReport, Verdict, VexStatement, describe, fetch_cached_body, report_of,
    worse,
};

const CVE_URL: &str = "https://cveawg.mitre.org";
/// Kept for a CVE with no record, so an offline run does not ask again.
const NO_RECORD: &[u8] = b"{}";

/// The upstream version of an rpm version: without epoch and release.
fn upstream_of(version: &Version) -> String {
    let full = version.to_string();
    let full = full.split_once(':').map_or(full.as_str(), |(_, v)| v);
    full.rsplit_once('-').map_or(full, |(v, _)| v).to_owned()
}

/// The source package, installed and fixed upstream versions of a finding
/// whose fix is in another upstream version than the installed one.
fn rebased<'a>(t: &'a TargetReport, verdict: &Verdict) -> Option<(&'a str, String, String)> {
    if !matches!(
        t.package.ecosystem,
        Ecosystem::Rocky(_) | Ecosystem::Alma(_) | Ecosystem::Rhel(_)
    ) {
        return None;
    }
    let Verdict::Affected {
        fixed_in: Some(fix),
    } = verdict
    else {
        return None;
    };
    let origin = t.package.source_name.as_deref().unwrap_or(&t.package.name);
    let (installed, fixed) = (upstream_of(&t.package.version), upstream_of(fix));
    (installed != fixed).then_some(())?;
    Some((origin, installed, fixed))
}

/// Makes unverified each affected finding whose fix is in a newer upstream
/// version and whose CVE record does not list the installed one among the
/// versions with the flaw. Anything less certain stays affected, and so does a
/// CVE a VEX statement speaks of.
pub(super) async fn set_apart(
    f: &Fetcher<'_>,
    cfg: &Config,
    reports: &mut [TargetReport],
    vex: &[VexStatement],
) -> Option<SourceReport> {
    let source = &cfg.sources.upstream_range;
    if !source.enabled {
        return None;
    }
    let asked: BTreeSet<String> = reports
        .iter()
        .flat_map(|t| {
            t.findings
                .iter()
                .filter(|x| x.id.starts_with("CVE-") && rebased(t, &x.verdict).is_some())
        })
        .filter(|x| !vex.iter().any(|v| v.id == x.id))
        .map(|x| x.id.clone())
        .collect();
    if asked.is_empty() {
        return None;
    }
    let base = source.url.as_deref().unwrap_or(CVE_URL);
    let answers: Vec<_> = futures_util::stream::iter(asked)
        .map(|cve| async move {
            let answer = record_of(f, base, &cve).await;
            (cve, answer)
        })
        .buffer_unordered(ADVISORY_PARALLEL)
        .collect()
        .await;
    let mut records = BTreeMap::new();
    let (mut status, mut age) = (SourceStatus::Ok, Duration::ZERO);
    let mut failed = 0_usize;
    for (cve, answer) in answers {
        match answer {
            Ok((body, fetched, old)) => {
                status = worse(status, fetched);
                age = age.max(old);
                records.insert(cve, body);
            }
            Err(_) => failed += 1,
        }
    }
    for t in reports {
        let mut moved = Vec::new();
        for (at, x) in t.findings.iter().enumerate() {
            if let Some((origin, installed, fixed)) = rebased(t, &x.verdict)
                && let Some(record) = records.get(&x.id)
                && states_affected(record, origin, &installed) == Some(false)
            {
                moved.push((at, installed, fixed));
            }
        }
        for (at, installed, fixed) in moved {
            if let Some(x) = t.findings.get_mut(at) {
                x.verdict = Verdict::Unverified;
                x.vendor_state = Some(format!(
                    "upstream says {installed} is not affected; the fix came with a rebase to {fixed}"
                ));
            }
        }
        sort_findings(&mut t.findings);
    }
    if failed > 0 {
        status = SourceStatus::Failed(format!(
            "{failed} CVE records could not be read, their findings stay affected"
        ));
    }
    Some(report_of(
        SourceId::UpstreamRange,
        source.required,
        status,
        age,
    ))
}

async fn record_of(
    f: &Fetcher<'_>,
    base: &str,
    cve: &str,
) -> Result<(Vec<u8>, SourceStatus, Duration), String> {
    if !amivuln_sources::is_cve_id(cve) {
        return Err(format!("{cve}: not a CVE id"));
    }
    let url = format!("{base}/api/cve/{cve}");
    let key = format!("cve-record:{url}");
    match fetch_cached_body(&f.ctx(), &key, &url, None).await {
        Ok(d) => Ok((d.body, d.status, d.age)),
        Err(FetchError::Unavailable(HttpError::Status(404))) => {
            // A cache write that fails only costs the next run a request.
            let _ = f.cache.put(&key, NO_RECORD, None, None, f.now);
            Ok((NO_RECORD.to_vec(), SourceStatus::Ok, Duration::ZERO))
        }
        Err(e) => Err(describe(&e)),
    }
}
