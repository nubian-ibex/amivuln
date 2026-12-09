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
