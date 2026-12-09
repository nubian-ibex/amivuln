// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The module streams of Rocky Linux's module builds (ADR-0035).

use std::time::Duration;

use amivuln_core::{Ecosystem, PackageRef, SourceId, SourceReport, SourceStatus, is_module_build};
use amivuln_sources::apollo::{self, BASE_URL};
use amivuln_sources::fetch::fetch_cached_body;
use amivuln_sources::redhat_oval::ModuleBuilds;
use futures_util::StreamExt;

use super::{DistroData, Fetcher, describe, report_of, worse};
use crate::config::Config;

/// Most advisories asked about in one run.
const MAX_ADVISORIES: usize = 2000;
/// Requests in flight at once.
const PARALLEL: usize = 8;

/// The advisories whose module fixes judge a Rocky Linux module package: one
/// per RLSA/RLBA id that names a module build for it or its source.
fn advisories_needed(
    resolved: &[(String, PackageRef)],
    data: Option<&DistroData>,
) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    let Some(DistroData::Osv(list)) = data else {
        return ids;
    };
    for ((_, pkg), osv) in resolved.iter().zip(list) {
        if !matches!(pkg.ecosystem, Ecosystem::Rocky(_)) || !pkg.in_module() {
            continue;
        }
        for entry in osv.entries() {
            if apollo::is_rocky_advisory(&entry.advisory)
                && entry.fixes.iter().any(|(_, fix)| is_module_build(fix))
            {
                ids.insert(entry.advisory);
            }
        }
    }
    ids
}

/// The module builds of every advisory a Rocky Linux module package needs, and
/// the report of the source; none when no such package is in the run.
pub(super) async fn load_rocky_builds(
    f: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
    data: Option<&DistroData>,
) -> (Option<ModuleBuilds>, Option<SourceReport>) {
    let source = &cfg.sources.rocky_modules;
    let report = |status: SourceStatus, age: Duration| {
        report_of(SourceId::Apollo, source.required, status, age)
    };
    let ids = advisories_needed(resolved, data);
    if ids.is_empty() {
        return (None, None);
    }
    if !source.enabled {
        let why = "disabled, so the module fixes of Rocky Linux packages are judged by the product's major version";
        return (
            None,
            Some(report(SourceStatus::Skipped(why.into()), Duration::ZERO)),
        );
    }
    let base = source.url.as_deref().unwrap_or(BASE_URL);
    let mut status = SourceStatus::Ok;
    if ids.len() > MAX_ADVISORIES {
        status = SourceStatus::Failed(format!(
            "{} Rocky Linux advisories exceed the limit of {MAX_ADVISORIES}",
            ids.len()
        ));
    }
    let results: Vec<_> = futures_util::stream::iter(ids.iter().take(MAX_ADVISORIES))
        .map(|id| async move {
            let url = apollo::advisory_url(base, id);
            let key = format!("apollo-advisory:{id}");
            fetch_cached_body(&f.ctx(), &key, &url, None)
                .await
                .map_err(|e| format!("{id}: {}", describe(&e)))
        })
        .buffered(PARALLEL)
        .collect()
        .await;
    let mut builds = ModuleBuilds::default();
    let mut age = Duration::ZERO;
    for result in results {
        match result {
            Ok(doc) => {
                status = worse(status, doc.status);
                age = age.max(doc.age);
                if let Err(e) = apollo::add_module_builds(&doc.body, &mut builds) {
                    status = worse(status, SourceStatus::Failed(e.to_string()));
                }
            }
            Err(why) => status = worse(status, SourceStatus::Failed(why)),
        }
    }
    (Some(builds), Some(report(status, age)))
}

/// The module builds of `AlmaLinux`'s errata for every release (8 or 9) that has
/// a module package in the run, and the report of the source; none when no such
/// package is in the run (ADR-0036).
pub(super) async fn load_alma_builds(
    f: &Fetcher<'_>,
    cfg: &Config,
    resolved: &[(String, PackageRef)],
) -> (Option<ModuleBuilds>, Option<SourceReport>) {
    let source = &cfg.sources.alma_modules;
    let report = |status: SourceStatus, age: Duration| {
        report_of(SourceId::AlmaErrata, source.required, status, age)
    };
    let releases: std::collections::BTreeSet<u16> = resolved
        .iter()
        .filter_map(|(_, p)| match p.ecosystem {
            Ecosystem::Alma(release @ (8 | 9)) if p.in_module() => Some(release),
            _ => None,
        })
        .collect();
    if releases.is_empty() {
        return (None, None);
    }
    if !source.enabled {
        let why = "disabled, so the module fixes of AlmaLinux packages are judged by the product's major version";
        return (
            None,
            Some(report(SourceStatus::Skipped(why.into()), Duration::ZERO)),
        );
    }
    let base = source.url.as_deref().unwrap_or(apollo::ALMA_BASE_URL);
    let mut builds = ModuleBuilds::default();
    let mut status = SourceStatus::Ok;
    let mut age = Duration::ZERO;
    for release in releases {
        match alma_release(f, base, release).await {
            Ok((found, s, a)) => {
                builds.merge(found);
                status = worse(status, s);
                age = age.max(a);
            }
            Err(why) => {
                status = worse(
                    status,
                    SourceStatus::Failed(format!("the errata of AlmaLinux {release}: {why}")),
                );
            }
        }
    }
    (Some(builds), Some(report(status, age)))
}

/// The builds of one release: the reduced index of the cache while it is fresh,
/// else the file again, else what an older copy or the offline database holds.
async fn alma_release(
    f: &Fetcher<'_>,
    base: &str,
    release: u16,
) -> Result<(ModuleBuilds, SourceStatus, Duration), String> {
    use amivuln_cache::Lookup;
    let key = format!("alma-module-builds:v1:{release}");
    let age_of = |fetched_at: i64| {
        Duration::from_secs(u64::try_from(f.now.saturating_sub(fetched_at)).unwrap_or(0))
    };
    let read = |entry: &amivuln_cache::Entry, status: SourceStatus| {
        ModuleBuilds::from_reduced(&entry.body)
            .map(|b| (b, status, age_of(entry.fetched_at)))
            .ok_or_else(|| "the cached index is unreadable".to_owned())
    };
    let cached = f.cache.get(&key, f.now, f.policy).ok();
    if let Some(Lookup::Fresh(entry)) = &cached
        && let Ok(found) = read(entry, SourceStatus::Ok)
    {
        return Ok(found);
    }
    let fallback = |why: String| -> Result<(ModuleBuilds, SourceStatus, Duration), String> {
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
    let mut body = Vec::new();
    if let Err(e) = f
        .http
        .download(&apollo::alma_errata_url(base, release), &mut body)
        .await
    {
        return fallback(e.to_string());
    }
    let found = match apollo::alma_module_builds(&body) {
        Ok(found) => found,
        Err(e) => return fallback(e.to_string()),
    };
    // A cache that cannot be written only costs the next run a download.
    let _ = f.cache.put(&key, &found.to_reduced(), None, None, f.now);
    Ok((found, SourceStatus::Ok, Duration::ZERO))
}
