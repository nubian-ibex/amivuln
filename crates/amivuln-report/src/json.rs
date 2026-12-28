// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! JSON output, schema version 1.
//!
//! Field order is fixed by the struct definitions and keys never depend on
//! hash order, so the same run always serialises to the same bytes. The host
//! block holds only `os_id`, `os_version` and `arch`. Adding optional fields
//! does not bump the version; removing or retyping one does.

use std::io::{self, Write};

use amivuln_core::{
    Ecosystem, Finding, RunReport, Severity, SourceReport, SourceStatus, Summary, TargetReport,
    Verdict, Version,
};
use serde::Serialize;

/// Version of the JSON schema produced by [`render_json`].
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct JsonReport<'a> {
    schema_version: u32,
    tool: Tool<'a>,
    generated_at: &'a str,
    host: Host<'a>,
    complete: bool,
    score: JsonScore,
    suppressed: Vec<JsonSuppressedItem<'a>>,
    sources: Vec<JsonSource<'a>>,
    targets: Vec<JsonTarget<'a>>,
    unresolved: Vec<JsonUnresolved<'a>>,
}

#[derive(Serialize)]
struct JsonScore {
    points: u32,
    grade: char,
}

/// id -> reason for accepted findings.
type Suppressed = std::collections::BTreeMap<String, String>;

#[derive(Serialize)]
struct JsonSuppressedItem<'a> {
    id: &'a str,
    reason: &'a str,
}

fn unresolved_list(list: &[amivuln_core::Unresolved]) -> Vec<JsonUnresolved<'_>> {
    list.iter()
        .map(|u| JsonUnresolved {
            input: &u.input,
            reason: &u.reason,
        })
        .collect()
}

fn suppressed_list(m: &'_ Suppressed) -> Vec<JsonSuppressedItem<'_>> {
    m.iter()
        .map(|(id, reason)| JsonSuppressedItem { id, reason })
        .collect()
}

#[derive(Serialize)]
struct Tool<'a> {
    name: &'static str,
    version: &'a str,
}

#[derive(Serialize)]
struct Host<'a> {
    os_id: &'a str,
    os_version: &'a str,
    arch: &'a str,
}

#[derive(Serialize)]
struct JsonSource<'a> {
    id: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    age_s: u64,
    required: bool,
}

#[derive(Serialize)]
struct JsonUnresolved<'a> {
    input: &'a str,
    reason: &'a str,
}

#[derive(Serialize)]
struct JsonTarget<'a> {
    input: &'a str,
    package: JsonPackage<'a>,
    summary: JsonSummary,
    findings: Vec<JsonFinding<'a>>,
    unverified: Vec<JsonFinding<'a>>,
    /// Notices that state no flaw; absent when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    informational: Vec<JsonFinding<'a>>,
}

#[derive(Serialize)]
struct JsonPackage<'a> {
    name: &'a str,
    version: String,
    arch: Option<&'a str>,
    ecosystem: &'static str,
    purl: String,
    provenance: &'static str,
    /// Present (true) only on the package that owns the running kernel.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    running_kernel: bool,
}

#[derive(Serialize)]
struct JsonSummary {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    /// How many of `low` have unknown severity; absent when none has.
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown: Option<usize>,
    kev: usize,
    epss_max: Option<f64>,
    unverified: usize,
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    id: &'a str,
    severity: &'static str,
    distro_status: JsonStatus<'a>,
    kev: Option<JsonKev<'a>>,
    epss: Option<JsonEpss<'a>>,
    /// Present only when mitigations were asked for and the vendor states one.
    #[serde(skip_serializing_if = "Option::is_none")]
    mitigation: Option<JsonMitigation<'a>>,
}

#[derive(Serialize)]
struct JsonMitigation<'a> {
    source: &'static str,
    text: &'a str,
    url: &'a str,
}

#[derive(Serialize)]
struct JsonStatus<'a> {
    state: &'static str,
    fixed_in: Option<String>,
    /// Present only when the vendor lists the CVE as unfixed and says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor_state: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonKev<'a> {
    added: &'a str,
    ransomware: bool,
}

#[derive(Serialize)]
struct JsonEpss<'a> {
    score: f64,
    percentile: f64,
    date: &'a str,
}

/// The SARIF severity level for a CVSS-style severity.
#[must_use]
pub fn json_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Unknown => "unknown",
    }
}

/// Percent-encodes everything outside the purl-safe set.
fn purl_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub(crate) fn purl(p: &amivuln_core::PackageRef) -> String {
    let ns = p.ecosystem.purl_namespace();
    // Go module paths keep their slashes: they are namespace segments.
    let name = p
        .name
        .split('/')
        .map(purl_encode)
        .collect::<Vec<_>>()
        .join("/");
    let mut qualifiers = Vec::new();
    if let Some(slot) = &p.slot {
        qualifiers.push(format!("slot={}", purl_encode(slot)));
    }
    if let Some(a) = &p.arch {
        qualifiers.push(format!("arch={}", purl_encode(a)));
    }
    let version = match &p.version {
        Version::Rpm(evr) => {
            if evr.epoch() != "0" {
                qualifiers.push(format!("epoch={}", purl_encode(evr.epoch())));
            }
            match evr.release() {
                Some(r) => format!("{}-{}", evr.version(), r),
                None => evr.version().to_owned(),
            }
        }
        Version::Pacman(v) => v.to_string(),
        Version::Deb(v) => v.to_string(),
        Version::Apk(v) => v.to_string(),
        Version::Gentoo(v) => v.to_string(),
        Version::Upstream(v) => v.to_string(),
        Version::Semver(v) => v.to_string(),
    };
    let mut out = format!("{ns}/{name}@{}", purl_encode(&version));
    if !qualifiers.is_empty() {
        out.push('?');
        out.push_str(&qualifiers.join("&"));
    }
    out
}

fn finding(f: &Finding) -> JsonFinding<'_> {
    let (state, fixed_in) = match &f.verdict {
        Verdict::Affected { fixed_in } => ("affected", fixed_in.as_ref().map(ToString::to_string)),
        Verdict::Unverified => ("unknown", None),
        Verdict::Informational => ("informational", None),
        Verdict::Patched => ("fixed", None),
        Verdict::NotAffected(why) => ("not_affected", Some(why.clone())),
    };
    JsonFinding {
        id: &f.id,
        severity: json_severity(f.severity),
        distro_status: JsonStatus {
            state,
            fixed_in,
            vendor_state: f.vendor_state.as_deref(),
        },
        kev: f.kev.as_ref().map(|k| JsonKev {
            added: &k.added,
            ransomware: k.ransomware,
        }),
        epss: f.epss.as_ref().map(|e| JsonEpss {
            score: e.score,
            percentile: e.percentile,
            date: &e.date,
        }),
        mitigation: f.mitigation.as_ref().map(|m| JsonMitigation {
            source: "redhat",
            text: &m.text,
            url: &m.url,
        }),
    }
}

fn source(s: &SourceReport) -> JsonSource<'_> {
    JsonSource {
        id: s.source.as_str(),
        status: s.status.label(),
        detail: match &s.status {
            SourceStatus::Failed(w) | SourceStatus::Skipped(w) => Some(w),
            _ => None,
        },
        age_s: s.age.as_secs(),
        required: s.required,
    }
}

/// The schema name of how a package was identified.
pub(crate) fn provenance_name(p: amivuln_core::Provenance) -> &'static str {
    match p {
        amivuln_core::Provenance::PackageDb => "package_db",
        amivuln_core::Provenance::UserInput => "user_input",
        amivuln_core::Provenance::EmbeddedNote => "embedded_note",
        amivuln_core::Provenance::EmbeddedBuildInfo => "embedded_buildinfo",
        amivuln_core::Provenance::StringHeuristic => "string_heuristic",
    }
}

fn target(t: &TargetReport) -> JsonTarget<'_> {
    let sum = Summary::of(&t.findings);
    let (informational, findings): (Vec<&Finding>, Vec<&Finding>) = t
        .findings
        .iter()
        .partition(|f| f.verdict == Verdict::Informational);
    let (unverified, findings): (Vec<&Finding>, Vec<&Finding>) = findings
        .into_iter()
        .partition(|f| f.verdict == Verdict::Unverified);
    JsonTarget {
        input: &t.input,
        package: JsonPackage {
            name: &t.package.name,
            version: t.package.version.to_string(),
            arch: t.package.arch.as_deref(),
            ecosystem: ecosystem_name(t.package.ecosystem),
            purl: purl(&t.package),
            provenance: provenance_name(t.package.provenance),
            running_kernel: t.running_kernel,
        },
        summary: JsonSummary {
            critical: sum.critical,
            high: sum.high,
            medium: sum.medium,
            low: sum.low,
            unknown: (sum.unknown > 0).then_some(sum.unknown),
            kev: sum.kev,
            epss_max: sum.epss_max,
            unverified: sum.unverified,
        },
        findings: findings.into_iter().map(finding).collect(),
        unverified: unverified.into_iter().map(finding).collect(),
        informational: informational.into_iter().map(finding).collect(),
    }
}

/// Writes the report as pretty-printed JSON followed by a newline.
///
/// # Errors
///
/// Propagates write errors.
pub fn render_json(r: &RunReport, out: &mut dyn Write) -> io::Result<()> {
    let doc = JsonReport {
        schema_version: SCHEMA_VERSION,
        tool: Tool {
            name: "amivuln",
            version: &r.tool_version,
        },
        generated_at: &r.generated_at,
        host: Host {
            os_id: &r.host.os_id,
            os_version: &r.host.os_version,
            arch: &r.host.arch,
        },
        complete: r.complete,
        suppressed: suppressed_list(&r.suppressed),
        score: {
            let all: Vec<Finding> = r.targets.iter().flat_map(|t| t.findings.clone()).collect();
            let sc = amivuln_core::score(&all);
            JsonScore {
                points: sc.points,
                grade: sc.grade.letter(),
            }
        },
        sources: r.sources.iter().map(source).collect(),
        targets: r.targets.iter().map(target).collect(),
        unresolved: unresolved_list(&r.unresolved),
    };
    serde_json::to_writer_pretty(&mut *out, &doc).map_err(crate::write_error)?;
    writeln!(out)
}

#[derive(Serialize)]
struct JsonPendingReport<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool<'a>,
    generated_at: &'a str,
    host: Host<'a>,
    complete: bool,
    suppressed: Vec<JsonSuppressedItem<'a>>,
    sources: Vec<JsonSource<'a>>,
    summary: JsonPendingSummary,
    updates: Vec<JsonUpdate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unresolved: Vec<JsonUnresolved<'a>>,
}

#[derive(Serialize)]
struct JsonPendingSummary {
    updates: usize,
    findings_closed: usize,
    kev: usize,
    without_fix: usize,
}

#[derive(Serialize)]
struct JsonUpdate {
    package: JsonPackageOnly,
    also_upgrades: Vec<String>,
    target_version: String,
    closes: Vec<String>,
    severity: &'static str,
    kev: usize,
    epss_max: Option<f64>,
}

#[derive(Serialize)]
struct JsonPackageOnly {
    name: String,
    version: String,
    arch: Option<String>,
    ecosystem: &'static str,
    purl: String,
}

pub(crate) fn ecosystem_name(e: Ecosystem) -> &'static str {
    match e {
        Ecosystem::Fedora(_) => "fedora",
        Ecosystem::Arch => "arch",
        Ecosystem::Debian(_) => "debian",
        Ecosystem::Ubuntu(_) => "ubuntu",
        Ecosystem::Rocky(_) => "rocky",
        Ecosystem::Alma(_) => "alma",
        Ecosystem::Rhel(_) => "rhel",
        Ecosystem::Go => "go",
        Ecosystem::Crates => "crates",
        Ecosystem::Alpine(_) => "alpine",
        Ecosystem::Opensuse(_) => "opensuse",
        Ecosystem::Gentoo => "gentoo",
        Ecosystem::Flatpak => "flatpak",
    }
}

fn package_only(p: &amivuln_core::PackageRef) -> JsonPackageOnly {
    JsonPackageOnly {
        name: p.name.clone(),
        version: p.version.to_string(),
        arch: p.arch.clone(),
        ecosystem: ecosystem_name(p.ecosystem),
        purl: purl(p),
    }
}

/// Writes an `amivuln pending` report as JSON (`"kind": "pending"`).
///
/// # Errors
///
/// Propagates write errors.
pub fn render_pending_json(r: &amivuln_core::PendingReport, out: &mut dyn Write) -> io::Result<()> {
    let doc = JsonPendingReport {
        schema_version: SCHEMA_VERSION,
        kind: "pending",
        tool: Tool {
            name: "amivuln",
            version: &r.tool_version,
        },
        generated_at: &r.generated_at,
        host: Host {
            os_id: &r.host.os_id,
            os_version: &r.host.os_version,
            arch: &r.host.arch,
        },
        complete: r.complete,
        suppressed: suppressed_list(&r.suppressed),
        sources: r.sources.iter().map(source).collect(),
        unresolved: unresolved_list(&r.unresolved),
        summary: JsonPendingSummary {
            updates: r.updates.len(),
            findings_closed: r.updates.iter().map(|u| u.closes.len()).sum(),
            kev: r.updates.iter().map(|u| u.kev).sum(),
            without_fix: r.without_fix,
        },
        updates: r
            .updates
            .iter()
            .map(|u| JsonUpdate {
                package: package_only(&u.package),
                also_upgrades: u.also.clone(),
                target_version: u.target.to_string(),
                closes: u.closes.clone(),
                severity: json_severity(u.severity),
                kev: u.kev,
                epss_max: u.epss_max,
            })
            .collect(),
    };
    serde_json::to_writer_pretty(&mut *out, &doc).map_err(crate::write_error)?;
    writeln!(out)
}

#[derive(Serialize)]
struct JsonCveReport<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool<'a>,
    generated_at: &'a str,
    host: Host<'a>,
    complete: bool,
    suppressed: Vec<JsonSuppressedItem<'a>>,
    sources: Vec<JsonSource<'a>>,
    answers: Vec<JsonCveAnswer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unresolved: Vec<JsonUnresolved<'a>>,
}

#[derive(Serialize)]
struct JsonCveAnswer {
    id: String,
    state: &'static str,
    packages: Vec<JsonCveHit>,
}

#[derive(Serialize)]
struct JsonCveHit {
    package: JsonPackageOnly,
    severity: &'static str,
    fixed_in: Option<String>,
    kev: bool,
    epss: Option<f64>,
}

/// Writes an `amivuln cve` report as JSON (`"kind": "cve"`).
///
/// # Errors
///
/// Propagates write errors.
pub fn render_cve_json(r: &amivuln_core::CveReport, out: &mut dyn Write) -> io::Result<()> {
    use amivuln_core::CveState;
    let doc = JsonCveReport {
        schema_version: SCHEMA_VERSION,
        kind: "cve",
        tool: Tool {
            name: "amivuln",
            version: &r.tool_version,
        },
        generated_at: &r.generated_at,
        host: Host {
            os_id: &r.host.os_id,
            os_version: &r.host.os_version,
            arch: &r.host.arch,
        },
        complete: r.complete,
        suppressed: suppressed_list(&r.suppressed),
        sources: r.sources.iter().map(source).collect(),
        unresolved: unresolved_list(&r.unresolved),
        answers: r
            .answers
            .iter()
            .map(|a| JsonCveAnswer {
                id: a.id.clone(),
                state: match a.state {
                    CveState::Affected => "affected",
                    CveState::NotAffected => "not_affected",
                    CveState::Unknown => "unknown",
                },
                packages: a
                    .hits
                    .iter()
                    .map(|h| JsonCveHit {
                        package: package_only(&h.package),
                        severity: json_severity(h.finding.severity),
                        fixed_in: h.fixed_in.as_ref().map(ToString::to_string),
                        kev: h.finding.kev.is_some(),
                        epss: h.finding.epss.as_ref().map(|e| e.score),
                    })
                    .collect(),
            })
            .collect(),
    };
    serde_json::to_writer_pretty(&mut *out, &doc).map_err(crate::write_error)?;
    writeln!(out)
}

#[derive(Serialize)]
struct JsonRestartReport<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool<'a>,
    generated_at: &'a str,
    host: Host<'a>,
    complete: bool,
    inspected: usize,
    unreadable: usize,
    items: Vec<JsonRestartItem<'a>>,
}

#[derive(Serialize)]
struct JsonRestartItem<'a> {
    unit: Option<&'a str>,
    pids: &'a [u32],
    comm: &'a str,
    executable: Option<JsonReplaced<'a>>,
    libraries: Vec<JsonReplaced<'a>>,
}

#[derive(Serialize)]
struct JsonReplaced<'a> {
    path: &'a str,
    package: Option<&'a str>,
}

/// Writes an `amivuln restart` report as JSON (`"kind": "restart"`).
///
/// # Errors
///
/// Propagates write errors.
pub fn render_restart_json(r: &amivuln_core::RestartReport, out: &mut dyn Write) -> io::Result<()> {
    let doc = JsonRestartReport {
        schema_version: SCHEMA_VERSION,
        kind: "restart",
        tool: Tool {
            name: "amivuln",
            version: &r.tool_version,
        },
        generated_at: &r.generated_at,
        host: Host {
            os_id: &r.host.os_id,
            os_version: &r.host.os_version,
            arch: &r.host.arch,
        },
        complete: r.is_complete(),
        inspected: r.inspected,
        unreadable: r.unreadable,
        items: r
            .items
            .iter()
            .map(|i| JsonRestartItem {
                unit: i.unit.as_deref(),
                pids: &i.pids,
                comm: &i.comm,
                executable: i.exe.as_ref().map(|(p, o)| JsonReplaced {
                    path: p,
                    package: o.as_deref(),
                }),
                libraries: i
                    .libs
                    .iter()
                    .map(|(p, o)| JsonReplaced {
                        path: p,
                        package: o.as_deref(),
                    })
                    .collect(),
            })
            .collect(),
    };
    serde_json::to_writer_pretty(&mut *out, &doc).map_err(crate::write_error)?;
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::fixtures::report;

    fn json(complete: bool) -> serde_json::Value {
        let mut buf = Vec::new();
        render_json(&report(complete), &mut buf).unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    #[test]
    fn top_level_contract() {
        let v = json(true);
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["tool"]["name"], "amivuln");
        assert_eq!(v["complete"], true);
        assert_eq!(
            v["host"],
            serde_json::json!({"os_id":"fedora","os_version":"41","arch":"x86_64"})
        );
        assert_eq!(v["sources"][0]["id"], "fedora-updateinfo");
        assert_eq!(v["sources"][1]["status"], "failed");
        assert_eq!(v["unresolved"][0]["input"], "ghost");
    }

    #[test]
    fn the_vendor_state_is_there_only_when_the_vendor_gave_one() {
        let mut r = report(true);
        let t = r.targets.first_mut().unwrap();
        t.findings = vec![
            Finding::new(
                "CVE-2026-0001",
                Severity::High,
                Verdict::Affected { fixed_in: None },
            ),
            Finding::new(
                "CVE-2026-0002",
                Severity::High,
                Verdict::Affected { fixed_in: None },
            ),
        ];
        t.findings[1].vendor_state = Some("Will not fix".to_owned());
        let mut buf = Vec::new();
        render_json(&r, &mut buf).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        let f = &v["targets"][0]["findings"];
        assert!(f[0]["distro_status"].get("vendor_state").is_none(), "{f}");
        assert_eq!(f[1]["distro_status"]["vendor_state"], "Will not fix");
    }

    #[test]
    fn running_kernel_is_present_only_on_the_package_that_runs() {
        let mut r = report(true);
        let first = r.targets.first_mut().unwrap();
        let mut running = first.clone();
        first.running_kernel = false;
        running.running_kernel = true;
        r.targets.push(running);
        let mut buf = Vec::new();
        render_json(&r, &mut buf).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(v["targets"][0]["package"].get("running_kernel").is_none());
        assert_eq!(v["targets"][1]["package"]["running_kernel"], true);
    }

    #[test]
    fn incomplete_flag_is_carried() {
        assert_eq!(json(false)["complete"], false);
    }

    #[test]
    fn package_and_purl() {
        let p = &json(true)["targets"][0]["package"];
        assert_eq!(
            p["purl"],
            "pkg:rpm/fedora/nginx@1.26.2-1.fc41?arch=x86_64&epoch=1"
        );
        assert_eq!(p["provenance"], "package_db");
        assert_eq!(p["ecosystem"], "fedora");
    }

    #[test]
    fn affected_and_unverified_are_separate_lists() {
        let t = &json(true)["targets"][0];
        let ids = |k: &str| -> Vec<String> {
            t[k].as_array()
                .unwrap()
                .iter()
                .map(|f| f["id"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(ids("findings"), ["CVE-0000-0001", "CVE-0000-0002"]);
        assert_eq!(ids("unverified"), ["CVE-0000-0003"]);
        assert_eq!(t["summary"]["unverified"], 1);
        assert_eq!(
            t["findings"][0]["distro_status"]["fixed_in"],
            "1:1.26.3-1.fc41"
        );
        assert_eq!(t["findings"][0]["kev"]["ransomware"], true);
        assert_eq!(t["unverified"][0]["distro_status"]["state"], "unknown");
    }

    #[test]
    fn output_is_deterministic_and_has_no_host_identity() {
        let render = || {
            let mut b = Vec::new();
            render_json(&report(true), &mut b).unwrap();
            String::from_utf8(b).unwrap()
        };
        assert_eq!(render(), render());
        let text = render();
        for key in ["hostname", "\"user\"", "\"ip\""] {
            assert!(!text.contains(key), "{key}");
        }
        // Field order is the struct order, not alphabetical.
        assert!(text.find("schema_version").unwrap() < text.find("generated_at").unwrap());
        assert!(text.ends_with("}\n"));
    }

    #[test]
    fn control_characters_are_escaped() {
        let text = {
            let mut b = Vec::new();
            render_json(&report(true), &mut b).unwrap();
            String::from_utf8(b).unwrap()
        };
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("\\u001b"));
    }

    /// Compares rendered output with a committed document, byte for byte.
    /// Set `AMIVULN_UPDATE_GOLDEN=1` to rewrite the files after a deliberate
    /// change; the diff in review is then the contract change.
    fn assert_golden(name: &str, actual: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/golden")
            .join(name);
        if std::env::var_os("AMIVULN_UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).unwrap();
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            expected, actual,
            "{name} changed: the JSON output is a contract (schema v1). \
             Review the change; if it is deliberate and additive, regenerate with \
             AMIVULN_UPDATE_GOLDEN=1."
        );
    }

    fn rendered(complete: bool) -> String {
        let mut buf = Vec::new();
        render_json(&report(complete), &mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn json_output_matches_the_golden_documents() {
        assert_golden("report-complete.json", &rendered(true));
        assert_golden("report-incomplete.json", &rendered(false));
    }

    #[test]
    fn golden_documents_stay_valid_under_the_current_schema() {
        // Documents recorded under an earlier schema must keep validating:
        // a schema change that rejects them is a breaking change.
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/book/src/schema/v1.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for doc in [
            include_str!("../../../tests/golden/report-complete.json"),
            include_str!("../../../tests/golden/report-incomplete.json"),
        ] {
            let value: serde_json::Value = serde_json::from_str(doc).unwrap();
            let errors: Vec<String> = validator
                .iter_errors(&value)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{errors:?}");
        }
    }

    #[test]
    fn output_validates_against_the_published_schema() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/book/src/schema/v1.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for complete in [true, false] {
            let doc = json(complete);
            let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "schema violations: {errors:?}");
        }
        // The validator is not vacuous: a wrong version and an extra key fail.
        let mut bad = json(true);
        bad["schema_version"] = serde_json::json!(2);
        assert!(!validator.is_valid(&bad));
        let mut extra = json(true);
        extra["host"]["hostname"] = serde_json::json!("leak");
        assert!(!validator.is_valid(&extra));
    }

    /// Every value of the closed sets the tool can write. The matches are
    /// exhaustive on purpose: a new variant stops compiling here until the
    /// schema and this list know it.
    fn every_ecosystem() -> Vec<amivuln_core::Ecosystem> {
        use amivuln_core::Ecosystem as E;
        let all = vec![
            E::Fedora(44),
            E::Arch,
            E::Debian(12),
            E::Ubuntu(2404),
            E::Rocky(9),
            E::Alma(9),
            E::Rhel(9),
            E::Alpine(320),
            E::Opensuse(1506),
            E::Gentoo,
            E::Flatpak,
            E::Go,
            E::Crates,
        ];
        for e in &all {
            match e {
                E::Fedora(_)
                | E::Arch
                | E::Debian(_)
                | E::Ubuntu(_)
                | E::Rocky(_)
                | E::Alma(_)
                | E::Rhel(_)
                | E::Alpine(_)
                | E::Opensuse(_)
                | E::Gentoo
                | E::Flatpak
                | E::Go
                | E::Crates => {}
            }
        }
        all
    }

    /// Every source the tool can name. One list makes both the values and an
    /// exhaustive match, so a new source stops compiling here until it is
    /// listed, and listing it is what asks every schema for its id.
    fn every_source() -> Vec<amivuln_core::SourceId> {
        use amivuln_core::SourceId as S;
        macro_rules! every {
            ($($source:ident),* $(,)?) => {{
                let _exhaustive = |s: S| match s {
                    $(S::$source)|* => {}
                };
                vec![$(S::$source),*]
            }};
        }
        every![
            ArchTracker,
            FedoraUpdateinfo,
            FedoraChangelog,
            Osv,
            Bodhi,
            Kev,
            Epss,
            Nvd,
            Glsa,
            RedHatCve,
            RedHatOval,
            Apollo,
            AlmaErrata,
            RockyErrata,
            AlpineUnfixed,
            UpstreamRange,
        ]
    }

    fn every_provenance() -> Vec<amivuln_core::Provenance> {
        use amivuln_core::Provenance as P;
        let all = vec![
            P::PackageDb,
            P::UserInput,
            P::EmbeddedNote,
            P::EmbeddedBuildInfo,
            P::StringHeuristic,
        ];
        for p in &all {
            match p {
                P::PackageDb
                | P::UserInput
                | P::EmbeddedNote
                | P::EmbeddedBuildInfo
                | P::StringHeuristic => {}
            }
        }
        all
    }

    /// The contract: whatever the tool can write validates against the
    /// published schema, for every ecosystem, source, provenance and verdict.
    /// This is what a consumer of the JSON relies on.
    #[test]
    fn every_value_the_tool_can_write_validates_against_the_published_schema() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/book/src/schema/v1.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let check = |what: String, r: &amivuln_core::RunReport| {
            let mut buf = Vec::new();
            render_json(r, &mut buf).unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&buf).unwrap();
            let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "{what}: {errors:?}");
        };
        for eco in every_ecosystem() {
            let mut r = report(true);
            r.targets[0].package.ecosystem = eco;
            check(format!("ecosystem {eco:?}"), &r);
        }
        for prov in every_provenance() {
            let mut r = report(true);
            r.targets[0].package.provenance = prov;
            check(format!("provenance {prov:?}"), &r);
        }
        for source in every_source() {
            let mut r = report(true);
            r.sources[0].source = source;
            check(format!("source {source:?}"), &r);
        }
        for status in [
            amivuln_core::SourceStatus::Ok,
            amivuln_core::SourceStatus::Stale,
            amivuln_core::SourceStatus::Failed("why".into()),
            amivuln_core::SourceStatus::Skipped("why".into()),
        ] {
            let mut r = report(true);
            r.sources[0].status = status.clone();
            check(format!("status {status:?}"), &r);
        }
        // Each severity and each state a finding can have, with and without a
        // mitigation (the one optional member).
        for severity in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Unknown,
        ] {
            for verdict in [Verdict::Affected { fixed_in: None }, Verdict::Unverified] {
                for mitigation in [
                    None,
                    Some(amivuln_core::Mitigation {
                        text: "do not".into(),
                        url: "https://example.invalid".into(),
                    }),
                ] {
                    let mut r = report(true);
                    let mut f = Finding::new("CVE-0000-9999", severity, verdict.clone());
                    f.mitigation = mitigation;
                    r.targets[0].findings = vec![f];
                    check(format!("{severity:?} {verdict:?}"), &r);
                }
            }
        }
    }

    fn validate(schema: &str, doc: &serde_json::Value) {
        let schema: serde_json::Value = serde_json::from_str(schema).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "schema violations: {errors:?}");
    }

    fn pending_report() -> amivuln_core::PendingReport {
        let r = report(true);
        let t = &r.targets[0];
        amivuln_core::PendingReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            complete: true,
            suppressed: std::collections::BTreeMap::new(),
            sources: r.sources.clone(),
            updates: amivuln_core::pending_updates(
                std::slice::from_ref(t),
                &std::collections::BTreeMap::new(),
            ),
            without_fix: 2,
            unresolved: r.unresolved.clone(),
        }
    }

    /// `pending` and `cve` name packages too, so every ecosystem must be in their
    /// schemas as well (they listed only two when this was written).
    #[test]
    fn pending_and_cve_output_accept_every_ecosystem() {
        for eco in every_ecosystem() {
            let mut r = report(true);
            r.targets[0].package.ecosystem = eco;
            let pending = amivuln_core::PendingReport {
                tool_version: r.tool_version.clone(),
                generated_at: r.generated_at.clone(),
                host: r.host.clone(),
                complete: true,
                suppressed: std::collections::BTreeMap::new(),
                sources: r.sources.clone(),
                updates: amivuln_core::pending_updates(
                    &r.targets,
                    &std::collections::BTreeMap::new(),
                ),
                without_fix: 0,
                unresolved: Vec::new(),
            };
            let mut buf = Vec::new();
            render_pending_json(&pending, &mut buf).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
            validate(
                include_str!("../../../docs/book/src/schema/pending-v1.json"),
                &v,
            );
            let ids = vec!["CVE-0000-0001".to_owned()];
            let cve = amivuln_core::CveReport {
                tool_version: r.tool_version.clone(),
                generated_at: r.generated_at.clone(),
                host: r.host.clone(),
                complete: true,
                suppressed: std::collections::BTreeMap::new(),
                sources: r.sources.clone(),
                answers: amivuln_core::cve_answers(&ids, &r.targets, |_| false),
                unresolved: Vec::new(),
            };
            let mut buf = Vec::new();
            render_cve_json(&cve, &mut buf).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
            validate(
                include_str!("../../../docs/book/src/schema/cve-v1.json"),
                &v,
            );
        }
    }

    #[test]
    fn pending_and_cve_output_validate_against_their_schemas() {
        let mut buf = Vec::new();
        render_pending_json(&pending_report(), &mut buf).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        validate(
            include_str!("../../../docs/book/src/schema/pending-v1.json"),
            &v,
        );
        assert_eq!(v["kind"], "pending");
        assert_eq!(v["updates"][0]["target_version"], "1:1.26.3-1.fc41");
        assert_eq!(v["summary"]["without_fix"], 2);
        assert_eq!(v["unresolved"][0]["input"], "ghost");

        let r = report(true);
        let ids = vec![
            "CVE-0000-0001".to_owned(),
            "CVE-0000-0003".to_owned(),
            "CVE-9999-0001".to_owned(),
        ];
        let answers = amivuln_core::cve_answers(&ids, &r.targets, |id| id == "CVE-0000-0003");
        let cve = amivuln_core::CveReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            complete: r.complete,
            suppressed: std::collections::BTreeMap::new(),
            sources: r.sources.clone(),
            answers,
            unresolved: r.unresolved.clone(),
        };
        let mut buf = Vec::new();
        render_cve_json(&cve, &mut buf).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        validate(
            include_str!("../../../docs/book/src/schema/cve-v1.json"),
            &v,
        );
        assert_eq!(v["answers"][0]["state"], "affected");
        assert_eq!(v["answers"][1]["state"], "not_affected");
        assert_eq!(v["answers"][2]["state"], "unknown");
        assert_eq!(v["unresolved"][0]["input"], "ghost");
    }

    /// The published schemas, read from the directory so that a new one is
    /// held to the same rules.
    fn published_schemas() -> Vec<(String, serde_json::Value)> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/book/src/schema");
        let schemas: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let text = std::fs::read_to_string(&path).unwrap();
                (name, serde_json::from_str(&text).unwrap())
            })
            .collect();
        assert!(schemas.len() >= 4, "{dir}");
        schemas
    }

    /// Regression: `cve` and `pending` did not list `redhat-oval`, so their
    /// output on RHEL failed its own schema.
    #[test]
    fn every_schema_with_sources_lists_exactly_the_sources_of_the_tool() {
        let mut ids: Vec<&str> = every_source().iter().map(|s| s.as_str()).collect();
        ids.sort_unstable();
        let mut checked = Vec::new();
        for (name, schema) in published_schemas() {
            let Some(listed) = schema.pointer("/$defs/source/properties/id/enum") else {
                assert!(schema.pointer("/properties/sources").is_none(), "{name}");
                continue;
            };
            let mut listed: Vec<&str> = listed
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            listed.sort_unstable();
            assert_eq!(listed, ids, "{name}");
            checked.push(name);
        }
        checked.sort();
        assert_eq!(checked, ["cve-v1.json", "pending-v1.json", "v1.json"]);
    }

    /// A schema that allows unknown members would accept a field it never
    /// learned about, and the tests below would prove nothing.
    #[test]
    fn every_object_of_every_schema_is_closed() {
        fn open(value: &serde_json::Value, at: &str, found: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    if map
                        .get("properties")
                        .is_some_and(serde_json::Value::is_object)
                        && map.get("additionalProperties") != Some(&serde_json::json!(false))
                    {
                        found.push(at.to_owned());
                    }
                    for (key, inner) in map {
                        open(inner, &format!("{at}/{key}"), found);
                    }
                }
                serde_json::Value::Array(list) => {
                    for inner in list {
                        open(inner, at, found);
                    }
                }
                _ => {}
            }
        }
        for (name, schema) in published_schemas() {
            let mut found = Vec::new();
            open(&schema, &name, &mut found);
            assert!(found.is_empty(), "{found:?}");
        }
    }

    /// A report with every member the tool writes only sometimes. The literals
    /// name every field, so a new one stops compiling here.
    fn fullest_report(source: amivuln_core::SourceId) -> amivuln_core::RunReport {
        let mut r = report(true);
        r.sources = [
            amivuln_core::SourceStatus::Ok,
            amivuln_core::SourceStatus::Stale,
            amivuln_core::SourceStatus::Failed("why".into()),
            amivuln_core::SourceStatus::Skipped("why".into()),
        ]
        .into_iter()
        .map(|status| amivuln_core::SourceReport {
            source,
            status,
            age: core::time::Duration::from_secs(1),
            required: true,
        })
        .collect();
        let full = |id: &str, verdict: Verdict| Finding {
            id: id.to_owned(),
            severity: Severity::High,
            verdict,
            kev: Some(amivuln_core::KevInfo {
                added: "2026-10-30".into(),
                ransomware: true,
            }),
            epss: Some(amivuln_core::EpssInfo {
                score: 0.5,
                percentile: 0.5,
                date: "2026-11-06".into(),
            }),
            mitigation: Some(amivuln_core::Mitigation {
                text: "text".into(),
                url: "https://example.invalid".into(),
            }),
            vendor_state: Some("Affected".into()),
        };
        let fix = r.targets[0].findings.iter().find_map(|f| match &f.verdict {
            Verdict::Affected { fixed_in } => fixed_in.clone(),
            _ => None,
        });
        let target = &mut r.targets[0];
        target.running_kernel = true;
        target.findings = vec![
            full("CVE-0000-0001", Verdict::Affected { fixed_in: fix }),
            full("CVE-0000-0002", Verdict::Affected { fixed_in: None }),
            full("CVE-0000-0003", Verdict::Unverified),
            full("CVE-0000-0004", Verdict::Patched),
            full("CVE-0000-0005", Verdict::NotAffected("why".into())),
            Finding::new("CVE-0000-0006", Severity::Unknown, Verdict::Unverified),
            Finding::new(
                "CVE-0000-0007",
                Severity::Unknown,
                Verdict::Affected { fixed_in: None },
            ),
        ];
        // `pending` lists the other packages of the same source.
        let mut sibling = target.clone();
        sibling.package.name = "nginx-core".into();
        sibling.running_kernel = false;
        r.targets.push(sibling);
        r.suppressed
            .insert("CVE-0000-0002".into(), "accepted".into());
        r
    }

    #[test]
    fn the_fullest_documents_of_every_source_validate_against_their_schemas() {
        let run = include_str!("../../../docs/book/src/schema/v1.json");
        let pending = include_str!("../../../docs/book/src/schema/pending-v1.json");
        let cve = include_str!("../../../docs/book/src/schema/cve-v1.json");
        let parsed = |buf: &[u8]| -> serde_json::Value { serde_json::from_slice(buf).unwrap() };
        for source in every_source() {
            let r = fullest_report(source);
            assert!(!r.unresolved.is_empty(), "the optional member is not tried");
            let mut buf = Vec::new();
            render_json(&r, &mut buf).unwrap();
            validate(run, &parsed(&buf));
            assert_eq!(parsed(&buf)["targets"][0]["summary"]["unknown"], 1);

            let updates =
                amivuln_core::pending_updates(&r.targets, &std::collections::BTreeMap::new());
            assert!(updates.iter().any(|u| !u.also.is_empty()), "{updates:?}");
            let mut buf = Vec::new();
            render_pending_json(
                &amivuln_core::PendingReport {
                    tool_version: r.tool_version.clone(),
                    generated_at: r.generated_at.clone(),
                    host: r.host.clone(),
                    complete: false,
                    suppressed: r.suppressed.clone(),
                    sources: r.sources.clone(),
                    updates,
                    without_fix: 1,
                    unresolved: r.unresolved.clone(),
                },
                &mut buf,
            )
            .unwrap();
            validate(pending, &parsed(&buf));

            let ids: Vec<String> = ["CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0004"]
                .map(str::to_owned)
                .into();
            let mut answers = amivuln_core::cve_answers(&ids, &r.targets, |_| true);
            answers.extend(amivuln_core::cve_answers(
                &["CVE-9999-0001".to_owned()],
                &r.targets,
                |_| false,
            ));
            // A hit without any of what enrichment adds.
            if let Some(hit) = answers[0].hits.first_mut() {
                hit.finding.kev = None;
                hit.finding.epss = None;
            }
            let mut buf = Vec::new();
            render_cve_json(
                &amivuln_core::CveReport {
                    tool_version: r.tool_version.clone(),
                    generated_at: r.generated_at.clone(),
                    host: r.host.clone(),
                    complete: false,
                    suppressed: r.suppressed.clone(),
                    sources: r.sources.clone(),
                    answers,
                    unresolved: r.unresolved.clone(),
                },
                &mut buf,
            )
            .unwrap();
            validate(cve, &parsed(&buf));
        }
        // `restart` names no source; its optional members are the unit, the
        // executable and the packages.
        let r = report(true);
        let item = |unit: Option<&str>, owner: Option<&str>| amivuln_core::RestartItem {
            unit: unit.map(str::to_owned),
            pids: vec![1],
            comm: "x".into(),
            exe: owner.map(|o| ("/usr/bin/x".into(), Some(o.to_owned()))),
            libs: vec![("/usr/lib/x.so".into(), owner.map(str::to_owned))],
        };
        let mut buf = Vec::new();
        render_restart_json(
            &amivuln_core::RestartReport {
                tool_version: r.tool_version.clone(),
                generated_at: r.generated_at.clone(),
                host: r.host.clone(),
                inspected: 2,
                unreadable: 0,
                items: vec![item(Some("x.service"), Some("x")), item(None, None)],
            },
            &mut buf,
        )
        .unwrap();
        validate(
            include_str!("../../../docs/book/src/schema/restart-v1.json"),
            &parsed(&buf),
        );
    }

    #[test]
    fn restart_output_validates_against_its_schema() {
        let r = report(true);
        let rr = amivuln_core::RestartReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            inspected: 10,
            unreadable: 2,
            items: vec![amivuln_core::RestartItem {
                unit: Some("nginx.service".into()),
                pids: vec![10, 11],
                comm: "nginx".into(),
                exe: Some(("/usr/sbin/nginx".into(), Some("nginx".into()))),
                libs: vec![("/usr/lib64/libssl.so.3".into(), None)],
            }],
        };
        let mut buf = Vec::new();
        render_restart_json(&rr, &mut buf).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        validate(
            include_str!("../../../docs/book/src/schema/restart-v1.json"),
            &v,
        );
        assert_eq!(v["items"][0]["pids"], serde_json::json!([10, 11]));
        assert_eq!(v["unreadable"], 2);
        assert_eq!(v["complete"], false);
    }

    #[test]
    fn run_report_carries_the_score() {
        let v = json(true);
        assert_eq!(v["score"]["grade"], "D");
        assert_eq!(v["score"]["points"], 24);
    }

    #[test]
    fn purl_encoding() {
        assert_eq!(purl_encode("libstdc++"), "libstdc%2B%2B");
        assert_eq!(purl_encode("1:2.0-1"), "1%3A2.0-1");
    }
}
