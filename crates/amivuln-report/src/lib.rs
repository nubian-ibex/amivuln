// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Output formatters: summary, detail and JSON.
//!
//! Formatters write to an injected writer and never print on their own.
//! Text from outside the process is passed through [`sanitize_terminal`]
//! before it reaches a terminal; JSON relies on serde's escaping.

#![forbid(unsafe_code)]

mod explain;
mod json;
mod other;
mod prometheus;
mod sanitize;
mod sbom;
mod text;

pub use explain::explain;
pub use json::{
    SCHEMA_VERSION, json_severity, render_cve_json, render_json, render_pending_json,
    render_restart_json,
};
pub use other::{render_csv, render_markdown, render_sarif};
pub use prometheus::render_prometheus;
pub use sanitize::sanitize_terminal;
pub use sbom::{render_cyclonedx, render_openvex};
pub use text::{
    RenderOptions, ecosystem_label, render_cve, render_detail, render_pending, render_restart,
    render_summary,
};

/// Output format selected with `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Short human-readable summary per target.
    Summary,
    /// Summary plus every finding.
    Detail,
    /// Versioned JSON (`schema_version`).
    Json,
    /// SARIF 2.1.0, for code scanning integrations.
    Sarif,
    /// Markdown, for reports in issues and pull requests.
    Markdown,
    /// CSV, with formula-injection protection.
    Csv,
    /// Prometheus text metrics, for the `node_exporter` textfile collector.
    Prometheus,
    /// `CycloneDX` 1.6 BOM: the installed packages and their vulnerability analysis.
    CycloneDx,
    /// `OpenVEX` 0.2.0 document: one statement per package and vulnerability.
    OpenVex,
}

impl core::str::FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "summary" => Ok(Self::Summary),
            "detail" => Ok(Self::Detail),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "markdown" => Ok(Self::Markdown),
            "csv" => Ok(Self::Csv),
            "prometheus" => Ok(Self::Prometheus),
            "cyclonedx" => Ok(Self::CycloneDx),
            "openvex" => Ok(Self::OpenVex),
            other => Err(amivuln_core::i18n::tr_args(
                "arg.format",
                &[("value", &format!("{other:?}"))],
            )),
        }
    }
}

/// Maps a failed serde write to an `io::Error` that keeps its error kind, so
/// a closed pipe (`amivuln ... | head`) stays a `BrokenPipe` and is not
/// reported as a program failure.
pub(crate) fn write_error(e: serde_json::Error) -> std::io::Error {
    match e.io_error_kind() {
        Some(kind) => std::io::Error::new(kind, e),
        None => std::io::Error::other(e),
    }
}

/// Renders `report` in the chosen format.
///
/// # Errors
///
/// Propagates write errors from `out`.
pub fn render(
    report: &amivuln_core::RunReport,
    format: Format,
    options: RenderOptions,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    match format {
        Format::Summary => render_summary(report, options, out),
        Format::Detail => render_detail(report, options, out),
        Format::Json => render_json(report, out),
        Format::Sarif => render_sarif(report, out),
        Format::Markdown => render_markdown(report, out),
        Format::Csv => render_csv(report, out),
        Format::Prometheus => render_prometheus(report, out),
        Format::CycloneDx => render_cyclonedx(report, out),
        Format::OpenVex => render_openvex(report, out),
    }
}

/// Renders a pending-updates report. The detail format is the same as summary.
///
/// # Errors
///
/// Propagates write errors.
pub fn render_pending_report(
    report: &amivuln_core::PendingReport,
    format: Format,
    options: RenderOptions,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    match format {
        Format::Json => render_pending_json(report, out),
        Format::Summary | Format::Detail => render_pending(report, options, out),
        Format::Sarif
        | Format::Markdown
        | Format::Csv
        | Format::Prometheus
        | Format::CycloneDx
        | Format::OpenVex => Err(std::io::Error::other(
            "--format sarif|markdown|csv|prometheus|cyclonedx|openvex applies to check only",
        )),
    }
}

/// Renders a CVE report. The detail format is the same as summary.
///
/// # Errors
///
/// Propagates write errors.
pub fn render_cve_report(
    report: &amivuln_core::CveReport,
    format: Format,
    options: RenderOptions,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    match format {
        Format::Json => render_cve_json(report, out),
        Format::Summary | Format::Detail => render_cve(report, options, out),
        Format::Sarif
        | Format::Markdown
        | Format::Csv
        | Format::Prometheus
        | Format::CycloneDx
        | Format::OpenVex => Err(std::io::Error::other(
            "--format sarif|markdown|csv|prometheus|cyclonedx|openvex applies to check only",
        )),
    }
}

/// Renders a restart report. The detail format is the same as summary.
///
/// # Errors
///
/// Propagates write errors.
pub fn render_restart_report(
    report: &amivuln_core::RestartReport,
    format: Format,
    options: RenderOptions,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    match format {
        Format::Json => render_restart_json(report, out),
        Format::Summary | Format::Detail => render_restart(report, options, out),
        Format::Sarif
        | Format::Markdown
        | Format::Csv
        | Format::Prometheus
        | Format::CycloneDx
        | Format::OpenVex => Err(std::io::Error::other(
            "--format sarif|markdown|csv|prometheus|cyclonedx|openvex applies to check only",
        )),
    }
}

#[cfg(test)]
mod tests {
    use amivuln_core::{
        CveReport, KevInfo, Mitigation, PendingReport, RestartItem, RestartReport, RunReport,
        SourceStatus, Verdict, Version,
    };

    use super::*;
    use crate::text::fixtures::report;

    /// An OSC and a CSI sequence (the latter as one C1 character), and a
    /// carriage return.
    const H: &str = "\u{1b}]0;owned\u{7}\u{9b}2J\rfake";

    fn version() -> Version {
        Version::Rpm(format!("1{H}-1").parse().unwrap_or_else(|n| match n {}))
    }

    /// A report in which every string that comes from outside is hostile.
    fn hostile() -> RunReport {
        let mut r = report(false);
        r.sources[0].status = SourceStatus::Failed(H.into());
        r.unresolved[0].input = H.into();
        r.unresolved[0].reason = H.into();
        let t = &mut r.targets[0];
        t.input = H.into();
        t.package.name = H.into();
        t.package.version = version();
        for f in &mut t.findings {
            f.id = format!("CVE-0000-0001{H}");
            f.vendor_state = Some(H.into());
            f.kev = Some(KevInfo {
                added: H.into(),
                ransomware: false,
            });
            f.mitigation = Some(Mitigation {
                text: H.into(),
                url: H.into(),
            });
            if let Verdict::Affected { fixed_in } = &mut f.verdict {
                *fixed_in = Some(version());
            }
        }
        let accepted = (t.findings[0].id.clone(), H.to_owned());
        r.suppressed.extend([accepted]);
        r
    }

    /// Newlines end the lines the formats write; nothing else may act.
    fn assert_printable(what: &str, text: &str) {
        let bad = text.chars().find(|c| c.is_control() && *c != '\n');
        assert!(bad.is_none(), "{what} wrote {bad:?}: {text:?}");
    }

    /// The strings a SARIF reader decodes.
    fn strings(value: &serde_json::Value, into: &mut String) {
        match value {
            serde_json::Value::String(s) => into.push_str(s),
            serde_json::Value::Array(list) => list.iter().for_each(|v| strings(v, into)),
            serde_json::Value::Object(map) => map.values().for_each(|v| strings(v, into)),
            _ => {}
        }
    }

    #[test]
    fn no_format_for_people_or_code_scanning_writes_a_control_character() {
        let r = hostile();
        let options = RenderOptions {
            color: false,
            hide_clean: false,
            explain: true,
            atomic_update: None,
        };
        for format in [
            Format::Summary,
            Format::Detail,
            Format::Markdown,
            Format::Csv,
            Format::Sarif,
        ] {
            let mut out = Vec::new();
            render(&r, format, options, &mut out).unwrap();
            let mut text = String::from_utf8(out).unwrap();
            if format == Format::Sarif {
                let document: serde_json::Value = serde_json::from_str(&text).unwrap();
                text.clear();
                strings(&document, &mut text);
                assert!(text.contains("fake"), "the hostile text is in it");
            }
            assert_printable(&format!("{format:?}"), &text);
        }
    }

    #[test]
    fn the_other_reports_write_no_control_character() {
        let r = hostile();
        let ids = vec![r.targets[0].findings[0].id.clone(), H.to_owned()];
        let cve = CveReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            complete: false,
            sources: r.sources.clone(),
            suppressed: r.suppressed.clone(),
            answers: amivuln_core::cve_answers(&ids, &r.targets, |_| false),
            unresolved: r.unresolved.clone(),
        };
        let pending = PendingReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            complete: false,
            sources: r.sources.clone(),
            suppressed: std::collections::BTreeMap::new(),
            updates: amivuln_core::pending_updates(&r.targets, &std::collections::BTreeMap::new()),
            without_fix: 1,
            unresolved: r.unresolved.clone(),
        };
        assert!(!pending.updates.is_empty());
        let restart = RestartReport {
            tool_version: r.tool_version.clone(),
            generated_at: r.generated_at.clone(),
            host: r.host.clone(),
            inspected: 1,
            unreadable: 1,
            items: vec![
                RestartItem {
                    unit: Some(H.into()),
                    pids: vec![1],
                    comm: H.into(),
                    exe: Some((H.into(), Some(H.into()))),
                    libs: vec![(H.into(), Some(H.into()))],
                },
                RestartItem {
                    unit: None,
                    pids: vec![2],
                    comm: H.into(),
                    exe: None,
                    libs: Vec::new(),
                },
            ],
        };
        let options = RenderOptions::default();
        let mut out = Vec::new();
        render_cve(&cve, options, &mut out).unwrap();
        render_pending(&pending, options, &mut out).unwrap();
        render_restart(&restart, options, &mut out).unwrap();
        assert_printable("cve, pending and restart", &String::from_utf8(out).unwrap());
    }
}
