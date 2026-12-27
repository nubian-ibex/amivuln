// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The builds a vendor says fix a CVE, by binary package (ADR-0040).

use std::collections::BTreeMap;

use amivuln_core::{Severity, is_module_build};

use crate::is_cve_id;

/// Most `(package, build)` pairs kept; a release has well under a million.
const MAX_PAIRS: usize = 4_000_000;

/// The fixed builds of one release: advisories name many packages and many
/// CVEs, so each list of CVEs is kept once and the packages point at it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VendorFixes {
    groups: Vec<(Severity, Vec<String>)>,
    by_package: BTreeMap<String, Vec<(String, u32)>>,
    pairs: usize,
}

/// A name or version that fits a word of the reduced form.
fn is_word(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-~^:".contains(&b))
}

fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "important",
        Severity::Medium => "moderate",
        Severity::Low => "low",
        Severity::Unknown => "unknown",
    }
}

/// Red Hat's words for a severity, which Rocky Linux keeps, in any case.
#[must_use]
pub fn severity_of(text: &str) -> Severity {
    match text.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "important" => Severity::High,
        "moderate" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Unknown,
    }
}

impl VendorFixes {
    /// Records that each `(name, epoch:version-release)` of `packages` fixes
    /// `cves`. Module builds are left out: which stream one belongs to decides
    /// what it fixes (ADR-0035). False when the limit is reached.
    pub fn add<'a>(
        &mut self,
        severity: Severity,
        cves: &[String],
        packages: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> bool {
        let cves: Vec<String> = cves.iter().filter(|c| is_cve_id(c)).cloned().collect();
        if cves.is_empty() {
            return true;
        }
        let Ok(group) = u32::try_from(self.groups.len()) else {
            return false;
        };
        let mut used = false;
        for (name, build) in packages {
            if !is_word(name) || !is_word(build) || is_module_build(build) {
                continue;
            }
            let builds = self.by_package.entry(name.to_owned()).or_default();
            // An advisory lists a build once per architecture and repository.
            if builds
                .last()
                .is_some_and(|(b, g)| b == build && *g == group)
            {
                continue;
            }
            builds.push((build.to_owned(), group));
            self.pairs += 1;
            used = true;
            if self.pairs > MAX_PAIRS {
                return false;
            }
        }
        if used {
            self.groups.push((severity, cves));
        }
        true
    }

    /// Every `(CVE, fixed build, severity)` named for a binary package.
    pub fn for_package<'a>(
        &'a self,
        name: &str,
    ) -> impl Iterator<Item = (&'a str, &'a str, Severity)> + use<'a> {
        self.by_package
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|(build, group)| {
                let (severity, cves) = self.groups.get(*group as usize)?;
                Some(
                    cves.iter()
                        .map(move |c| (c.as_str(), build.as_str(), *severity)),
                )
            })
            .flatten()
    }

    /// Adds everything `other` holds.
    pub fn merge(&mut self, other: &Self) {
        let offset = u32::try_from(self.groups.len()).unwrap_or(u32::MAX);
        self.groups.extend(other.groups.iter().cloned());
        for (name, builds) in &other.by_package {
            self.by_package.entry(name.clone()).or_default().extend(
                builds
                    .iter()
                    .map(|(b, g)| (b.clone(), g.saturating_add(offset))),
            );
        }
        self.pairs += other.pairs;
    }

    /// Whether no fix is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_package.is_empty()
    }

    /// One line per advisory group: `fix`, severity, CVEs, `name=build` words.
    #[must_use]
    pub fn to_reduced(&self) -> String {
        let mut packages: Vec<Vec<String>> = vec![Vec::new(); self.groups.len()];
        for (name, builds) in &self.by_package {
            for (build, group) in builds {
                if let Some(list) = packages.get_mut(*group as usize) {
                    list.push(format!("{name}={build}"));
                }
            }
        }
        let mut out = String::new();
        for ((severity, cves), packages) in self.groups.iter().zip(&packages) {
            out.push_str("fix\t");
            out.push_str(severity_word(*severity));
            out.push('\t');
            out.push_str(&cves.join(" "));
            out.push('\t');
            out.push_str(&packages.join(" "));
            out.push('\n');
        }
        out
    }

    /// Reads one line [`Self::to_reduced`] wrote, without its `fix` word;
    /// false when it is not in that form.
    pub fn read_reduced(&mut self, rest: &str) -> bool {
        let mut fields = rest.split('\t');
        let (Some(severity), Some(cves), Some(packages), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return false;
        };
        let cves: Vec<String> = cves.split(' ').map(str::to_owned).collect();
        if !cves.iter().all(|c| is_cve_id(c)) {
            return false;
        }
        let mut pairs = Vec::new();
        for word in packages.split(' ') {
            match word.split_once('=') {
                Some((name, build)) if is_word(name) && is_word(build) => pairs.push((name, build)),
                _ => return false,
            }
        }
        self.add(severity_of(severity), &cves, pairs)
    }

    /// Reads a whole reduced document of `fix` lines.
    #[must_use]
    pub fn from_reduced(bytes: &[u8]) -> Option<Self> {
        let mut fixes = Self::default();
        for line in std::str::from_utf8(bytes).ok()?.lines() {
            if !fixes.read_reduced(line.strip_prefix("fix\t")?) {
                return None;
            }
        }
        Some(fixes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cves(list: &[&str]) -> Vec<String> {
        list.iter().map(|c| (*c).to_owned()).collect()
    }

    #[test]
    fn the_reduced_form_reads_back() {
        let mut fixes = VendorFixes::default();
        assert!(fixes.add(
            Severity::High,
            &cves(&["CVE-2024-0001", "CVE-2024-0002", "not-a-cve"]),
            [
                ("openssl", "1:3.0.7-27.el9"),
                ("openssl", "1:3.0.7-27.el9"),
                ("nginx", "1:1.22.1-3.module+el9.4.0+1+a"),
                ("bad name", "1-1"),
            ],
        ));
        let found: Vec<_> = fixes.for_package("openssl").collect();
        assert_eq!(
            found,
            [
                ("CVE-2024-0001", "1:3.0.7-27.el9", Severity::High),
                ("CVE-2024-0002", "1:3.0.7-27.el9", Severity::High),
            ]
        );
        assert_eq!(fixes.for_package("nginx").count(), 0);
        let back = VendorFixes::from_reduced(fixes.to_reduced().as_bytes()).unwrap();
        assert_eq!(back, fixes);
        for bad in [
            "fix\thigh\tCVE-2024-0001",
            "fix\thigh\tCVE-x\ta=1",
            "fix\thigh\tCVE-2024-0001\ta",
            "other\tline",
        ] {
            assert!(VendorFixes::from_reduced(bad.as_bytes()).is_none(), "{bad}");
        }
    }
}
