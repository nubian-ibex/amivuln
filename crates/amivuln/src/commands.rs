// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Commands that answer a question about the whole host: `cve` and `pending`.

use std::io::Write;

use amivuln_core::i18n::tr_args;
use amivuln_core::{
    Condition, CveReport, CveState, ExitCode, Finding, PendingReport, RestartItem, RestartReport,
    Verdict, cve_answers, exit_code, pending_updates,
};
use amivuln_report::{
    RenderOptions, render_cve_report, render_pending_report, render_restart_report,
};
use amivuln_resolve::scan_stale;

use crate::app::{
    CheckMode, Env, check_with, host_ecosystem, host_meta, result_complete, run_conditions, say,
    settings, today, usage,
};
use crate::cli::{Cli, Global};
use crate::scan::{evaluate, owners, resolve_scope, running_services};

fn now_string(env: &Env) -> String {
    jiff::Timestamp::from_second(env.now)
        .map_or_else(|_| "1970-01-01T00:00:00Z".to_owned(), |t| t.to_string())
}

/// Validates a CVE id from the command line.
fn valid_cve(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-").or_else(|| id.strip_prefix("cve-")) else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=12).contains(&seq.len())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// The single targets given on the command line.
fn targets_given(g: &Global) -> Vec<&'static str> {
    let given = [
        ("--package", !g.package.is_empty()),
        ("--file", !g.file.is_empty()),
        ("--pid", !g.pid.is_empty()),
        ("--purl", !g.purl.is_empty()),
    ];
    given
        .iter()
        .filter(|(_, on)| *on)
        .map(|(o, _)| *o)
        .collect()
}

/// Every option that adds to what is checked.
pub(crate) fn host_inputs(g: &Global) -> Vec<&'static str> {
    let given = [
        ("--packages-from", g.packages_from.is_some()),
        ("--sbom", g.sbom.is_some()),
        ("--container", !g.container.is_empty()),
        ("--kernel", g.extras.kernel),
        ("--flatpak", g.extras.flatpak),
    ];
    let mut list = targets_given(g);
    list.extend(given.iter().filter(|(_, on)| *on).map(|(o, _)| *o));
    list
}

/// Refuses inputs `command` would drop: its answer would be about something
/// other than what was asked, and would read as an answer about it.
pub(crate) fn refuse_unread(command: &str, options: &[&str]) -> Result<(), String> {
    if options.is_empty() {
        return Ok(());
    }
    Err(tr_args(
        "arg.input_unread",
        &[("command", &command), ("options", &options.join(", "))],
    ))
}

/// `amivuln cve CVE-ID...`: exit 1 when any installed package is affected.
pub(crate) fn cve(
    cli: &Cli,
    ids: &[String],
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let (s, _) = match settings(&cli.global, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let eco = match host_ecosystem(&cli.global, env) {
        Ok(e) => e,
        Err(m) => return usage(err, &m),
    };
    if let Some(bad) = ids.iter().find(|i| !valid_cve(i)) {
        return usage(
            err,
            &format!("{bad:?} is not a CVE id; expected a form like CVE-2024-6387"),
        );
    }
    let ids: Vec<String> = ids.iter().map(|i| i.to_ascii_uppercase()).collect();
    if let Err(m) = refuse_unread("cve", &targets_given(&cli.global)) {
        return usage(err, &m);
    }
    let (resolved, unresolved) = match resolve_scope(
        cli,
        &[],
        cli.global.packages_from.is_none()
            && cli.global.sbom.is_none()
            && cli.global.container.is_empty()
            && !cli.global.extras.flatpak
            && !cli.global.extras.kernel,
        eco,
        false,
        &mut Vec::new(),
    ) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let ev = match evaluate(cli, &s, env, eco, &resolved, &ids, err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let known = ev.known.clone();
    // An input that was not checked may hold an affected package, so no CVE is
    // "not affected" while there is one.
    let answers = cve_answers(&ids, &ev.targets, |id| {
        unresolved.is_empty() && known.iter().any(|k| k == id)
    });
    let all_findings: Vec<Finding> = ev.targets.iter().flat_map(|t| t.findings.clone()).collect();
    let suppressed = amivuln_core::suppress(&all_findings, &s.ignores, &today(env));
    let report = CveReport {
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: now_string(env),
        host: host_meta(eco),
        complete: result_complete(&ev.sources, &unresolved),
        suppressed,
        sources: ev.sources,
        answers,
        unresolved,
    };
    if let Err(e) = render_cve_report(
        &report,
        s.format,
        RenderOptions {
            color: s.color,
            hide_clean: false,
            explain: cli.global.annotations.explain,
            atomic_update: crate::app::atomic_update(&cli.global, env),
        },
        out,
    ) {
        // A closed pipe (`| head`) is not an error worth a message. The run
        // goes on to its exit code, which the reader does not change.
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            say(err, &tr_args("error.write_report", &[("error", &e)]));
            return ExitCode::Internal;
        }
    }
    let mut conditions = run_conditions(&s, &report.sources, !report.unresolved.is_empty());
    if report
        .answers
        .iter()
        .any(|a| a.state == CveState::Affected && !report.suppressed.contains_key(&a.id))
    {
        conditions.push(Condition::Violation);
    }
    exit_code(&conditions)
}

/// `amivuln pending`: ranks updates; exit 0 unless `--fail-on` is exceeded.
pub(crate) fn pending(cli: &Cli, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    let (s, _) = match settings(&cli.global, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let eco = match host_ecosystem(&cli.global, env) {
        Ok(e) => e,
        Err(m) => return usage(err, &m),
    };
    if let Err(m) = refuse_unread("pending", &targets_given(&cli.global)) {
        return usage(err, &m);
    }
    let (resolved, unresolved) = match resolve_scope(
        cli,
        &[],
        cli.global.packages_from.is_none()
            && cli.global.sbom.is_none()
            && cli.global.container.is_empty(),
        eco,
        false,
        &mut Vec::new(),
    ) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let ev = match evaluate(cli, &s, env, eco, &resolved, &[], err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let findings: Vec<_> = ev.targets.iter().flat_map(|t| t.findings.clone()).collect();
    let suppressed = amivuln_core::suppress(&findings, &s.ignores, &today(env));
    let without_fix = findings
        .iter()
        .filter(|f| matches!(f.verdict, Verdict::Affected { fixed_in: None }))
        .count();
    let report = PendingReport {
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: now_string(env),
        host: host_meta(eco),
        complete: result_complete(&ev.sources, &unresolved),
        suppressed: suppressed.clone(),
        updates: pending_updates(&ev.targets, &suppressed),
        without_fix,
        sources: ev.sources,
        unresolved,
    };
    if let Err(e) = render_pending_report(
        &report,
        s.format,
        RenderOptions {
            color: s.color,
            hide_clean: false,
            explain: cli.global.annotations.explain,
            atomic_update: crate::app::atomic_update(&cli.global, env),
        },
        out,
    ) {
        // A closed pipe (`| head`) is not an error worth a message. The run
        // goes on to its exit code, which the reader does not change.
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            say(err, &tr_args("error.write_report", &[("error", &e)]));
            return ExitCode::Internal;
        }
    }
    let mut conditions = run_conditions(&s, &report.sources, !report.unresolved.is_empty());
    let unsuppressed: Vec<Finding> = findings
        .iter()
        .filter(|f| !suppressed.contains_key(&f.id))
        .cloned()
        .collect();
    crate::app::warn_unjudged(cli, &s, &unsuppressed, err);
    if s.policy.violated_by(&unsuppressed) {
        conditions.push(Condition::Violation);
    }
    exit_code(&conditions)
}

/// `amivuln services`: check the package behind every running service.
pub(crate) fn services(cli: &Cli, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    let units = match running_services() {
        Ok(u) => u,
        Err(e) => {
            return usage(err, &tr_args("error.list_services", &[("error", &e)]));
        }
    };
    let mode = CheckMode {
        hide_clean: true,
        discovered: true,
    };
    check_with(cli, &units, false, mode, env, out, err)
}

/// `amivuln restart`: processes that run files an update replaced. Exit 1 when
/// one does; else 3 when not every process could be inspected.
pub(crate) fn restart(cli: &Cli, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    let (s, _) = match settings(&cli.global, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    if let Err(m) = refuse_unread("restart", &host_inputs(&cli.global)) {
        return usage(err, &m);
    }
    let scan = scan_stale(std::path::Path::new("/proc"));
    // Package ownership is a courtesy: on an unsupported distribution the scan
    // still works, it just cannot name packages.
    let eco = host_ecosystem(&cli.global, env).ok();
    let mut paths: Vec<String> = scan
        .stale
        .iter()
        .flat_map(|p| p.exe.iter().chain(p.libs.iter()).cloned())
        .collect();
    paths.sort();
    paths.dedup();
    let owner = eco.map(|e| owners(e, &paths)).unwrap_or_default();
    let owner_of = |p: &str| owner.get(p).cloned().flatten();

    let mut items: Vec<RestartItem> = Vec::new();
    for p in &scan.stale {
        let exe = p.exe.as_ref().map(|e| (e.clone(), owner_of(e)));
        let libs: Vec<(String, Option<String>)> =
            p.libs.iter().map(|l| (l.clone(), owner_of(l))).collect();
        match items
            .iter_mut()
            .find(|i| i.unit.is_some() && i.unit == p.unit)
        {
            Some(i) => {
                i.pids.push(p.pid);
                if i.exe.is_none() {
                    i.exe = exe;
                }
                for l in libs {
                    if !i.libs.contains(&l) {
                        i.libs.push(l);
                    }
                }
            }
            None => items.push(RestartItem {
                unit: p.unit.clone(),
                pids: vec![p.pid],
                comm: p.comm.clone(),
                exe,
                libs,
            }),
        }
    }
    let report = RestartReport {
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: now_string(env),
        host: host_meta(eco.unwrap_or(amivuln_core::Ecosystem::Arch)),
        inspected: scan.inspected,
        unreadable: scan.unreadable,
        items,
    };
    if let Err(e) = render_restart_report(
        &report,
        s.format,
        RenderOptions {
            color: s.color,
            hide_clean: false,
            explain: cli.global.annotations.explain,
            atomic_update: crate::app::atomic_update(&cli.global, env),
        },
        out,
    ) {
        // A closed pipe (`| head`) is not an error worth a message. The run
        // goes on to its exit code, which the reader does not change.
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            say(err, &tr_args("error.write_report", &[("error", &e)]));
            return ExitCode::Internal;
        }
    }
    // A restart that is needed is certain, whatever else was not seen.
    if !report.items.is_empty() {
        ExitCode::PolicyViolation
    } else if report.is_complete() {
        ExitCode::Success
    } else {
        ExitCode::TargetNotResolved
    }
}

#[cfg(test)]
mod tests {
    use super::valid_cve;

    #[test]
    fn cve_ids_are_validated() {
        assert!(valid_cve("CVE-2024-6387"));
        assert!(valid_cve("cve-2021-44228"));
        for bad in [
            "",
            "CVE-24-6387",
            "CVE-2024-12",
            "GHSA-xxxx",
            "CVE-2024-63a7",
            "CVE-2024-1234567890123",
        ] {
            assert!(!valid_cve(bad), "{bad:?}");
        }
    }
}
