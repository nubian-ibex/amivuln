// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Orchestration: settings, host detection, target resolution, source
//! fetching, policy and output. The only place that touches the outside world.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use amivuln_cache::Cache;
use amivuln_core::i18n::{tr, tr_args};
use amivuln_core::{
    Condition, Ecosystem, ExitCode, FailOn, Finding, HostMeta, PackageRef, Policy, RunReport,
    SourceReport, Unresolved, exit_code, is_complete,
};
use amivuln_report::{Format, RenderOptions, render, sanitize_terminal};
use amivuln_resolve::parse_os_release;
use clap::{CommandFactory, FromArgMatches};

use crate::cli::{CacheAction, Cli, Command, ConfigAction, DbAction, Global, Shell};
use crate::config::{self, Config, parse_duration};
use crate::notify::maybe_notify;
use crate::scan::{evaluate, expand_targets, resolve_scope};
use amivuln_sources::http::{HttpClient, HttpConfig};
use amivuln_sources::redact;

/// Process environment, injectable for tests.
#[derive(Debug, Clone, Default)]
pub struct Env {
    /// Current directory.
    pub cwd: PathBuf,
    /// `HOME`.
    pub home: Option<PathBuf>,
    /// `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<PathBuf>,
    /// `XDG_CACHE_HOME`.
    pub xdg_cache_home: Option<PathBuf>,
    /// `XDG_DATA_HOME`, or `$HOME/.local/share` when unset.
    pub xdg_data_home: Option<PathBuf>,
    /// Contents of `/etc/os-release`, when readable.
    pub os_release: Option<String>,
    /// `/run/ostree-booted` exists: the system is updated as a whole image.
    pub ostree_booted: bool,
    /// `NO_COLOR` is set and non-empty.
    pub no_color: bool,
    /// Standard output is a terminal.
    pub stdout_is_tty: bool,
    /// Current Unix time.
    pub now: i64,
}

impl Env {
    /// Reads the real process environment.
    #[must_use]
    pub fn from_process() -> Self {
        use std::io::IsTerminal;
        let var = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let os_release = std::fs::File::open("/etc/os-release").ok().and_then(|f| {
            use std::io::Read;
            let mut s = String::new();
            f.take(64 * 1024).read_to_string(&mut s).ok().map(|_| s)
        });
        Self {
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            home: var("HOME"),
            xdg_config_home: var("XDG_CONFIG_HOME"),
            xdg_cache_home: var("XDG_CACHE_HOME"),
            xdg_data_home: var("XDG_DATA_HOME")
                .or_else(|| var("HOME").map(|h| h.join(".local").join("share"))),
            os_release,
            ostree_booted: std::path::Path::new("/run/ostree-booted").exists(),
            no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            stdout_is_tty: std::io::stdout().is_terminal(),
            now: jiff::Timestamp::now().as_second(),
        }
    }
}

/// Resolved settings for one run.
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) config: Config,
    pub(crate) format: Format,
    pub(crate) color: bool,
    pub(crate) policy: Policy,
    pub(crate) offline: bool,
    pub(crate) cache_ttl: i64,
    pub(crate) stale_max_age: i64,
    pub(crate) timeout: Duration,
    /// Retry attempts, breaker cooldown and min interval for HTTP.
    pub(crate) net: crate::config::Network,
    /// Parsed cooldown, for the circuit breaker.
    pub(crate) cooldown: Duration,
    /// Parsed minimum spacing between requests to one host, when set.
    pub(crate) min_interval: Option<Duration>,
    /// Accepted findings from the ignore file (empty when none).
    pub(crate) ignores: Vec<amivuln_core::IgnoreEntry>,
    /// `OpenVEX` statements from the --vex files (empty when none).
    pub(crate) vex: Vec<amivuln_core::VexStatement>,
    /// The parsed `--baseline`, when given.
    pub(crate) baseline: Option<amivuln_core::Baseline>,
}

/// Text that may quote input, made safe for a terminal. Further lines (a TOML
/// error shows the line it stopped at) are indented, so what is quoted cannot
/// pass for a line of the program's own.
pub(crate) fn printable(text: &str) -> String {
    text.trim_end_matches('\n')
        .split('\n')
        .map(sanitize_terminal)
        .collect::<Vec<_>>()
        .join("\n  ")
}

/// Writes a message to the diagnostic stream. Every message goes through here:
/// paths, packages, files and servers put their own text into them.
pub(crate) fn say(stderr: &mut dyn Write, message: &str) {
    let _ = writeln!(stderr, "{}", printable(message));
}

pub(crate) fn usage(stderr: &mut dyn Write, msg: &str) -> ExitCode {
    say(stderr, &tr_args("error.line", &[("message", &msg)]));
    ExitCode::Usage
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

pub(crate) fn settings(g: &Global, env: &Env) -> Result<(Settings, Option<PathBuf>), String> {
    let candidates = config::search_path(
        &env.cwd,
        env.xdg_config_home.as_deref(),
        env.home.as_deref(),
    );
    let (mut cfg, from) = config::load(g.config.as_deref(), &candidates).map_err(|e| e.0)?;
    cfg.sources.mitigations.enabled |= g.annotations.mitigations;

    let format: Format = g.format.as_deref().unwrap_or(&cfg.output.format).parse()?;
    let color_mode = g.color.as_deref().unwrap_or(&cfg.output.color);
    let color = match color_mode {
        "always" => true,
        "never" => false,
        "auto" => env.stdout_is_tty && !env.no_color,
        other => {
            return Err(tr_args("arg.color", &[("value", &format!("{other:?}"))]));
        }
    };
    let fail_on: FailOn = g
        .fail_on
        .as_deref()
        .unwrap_or(&cfg.policy.fail_on)
        .parse()?;
    let fail_on_epss = g.fail_on_epss.or(cfg.policy.fail_on_epss);
    if let Some(e) = fail_on_epss
        && !(0.0..=1.0).contains(&e)
    {
        return Err(tr("arg.fail_on_epss"));
    }
    let ignores = config::load_ignore(&cfg, from.as_deref().and_then(|p| p.parent()), &today(env))
        .map_err(|e| format!("ignore file: {e}"))?;
    let baseline = g
        .baseline
        .as_deref()
        .map(|path| {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            amivuln_core::parse_baseline(text.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))
        })
        .transpose()
        .map_err(|e| format!("baseline: {e}"))?;
    let mut vex = Vec::new();
    for path in &g.vex {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let parsed = amivuln_core::parse_vex(text.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        vex.extend(parsed);
    }
    let ttl = parse_duration(&cfg.general.cache_ttl).map_err(|e| e.0)?;
    let stale = parse_duration(&cfg.general.stale_max_age).map_err(|e| e.0)?;
    let timeout = parse_duration(&cfg.general.timeout).map_err(|e| e.0)?;
    let cooldown = parse_duration(&cfg.network.cooldown).map_err(|e| e.0)?;
    let min_interval = cfg
        .network
        .min_interval
        .as_deref()
        .map(parse_duration)
        .transpose()
        .map_err(|e| e.0)?;
    Ok((
        Settings {
            format,
            color,
            policy: Policy {
                fail_on,
                fail_on_epss,
                strict: g.flags.strict || cfg.policy.strict,
            },
            offline: g.flags.offline || cfg.general.offline,
            cache_ttl: secs(ttl),
            stale_max_age: secs(stale),
            timeout,
            // Only what the transport needs beyond `timeout` is copied.
            net: cfg.network.clone(),
            cooldown,
            min_interval,
            ignores,
            vex,
            baseline,
            config: cfg,
        },
        from,
    ))
}

/// Parses `fedora:44` or `arch`.
pub(crate) fn parse_distro(s: &str) -> Result<Ecosystem, String> {
    match s.split_once(':') {
        Some(("fedora", v)) => v
            .parse()
            .map(Ecosystem::Fedora)
            .map_err(|_| tr_args("distro.fedora", &[("value", &format!("{v:?}"))])),
        Some(("rocky", v)) => v
            .parse::<u16>()
            .ok()
            .filter(|n| (8..=10).contains(n))
            .map(Ecosystem::Rocky)
            .ok_or_else(|| tr_args("distro.rocky", &[("value", &format!("{v:?}"))])),
        Some(("alma" | "almalinux", v)) => v
            .parse::<u16>()
            .ok()
            .filter(|n| (8..=10).contains(n))
            .map(Ecosystem::Alma)
            .ok_or_else(|| tr_args("distro.alma", &[("value", &format!("{v:?}"))])),
        Some(("rhel", v)) => {
            let mut parts = v.split('.');
            let major = parts
                .next()
                .and_then(|m| m.parse::<u16>().ok())
                .filter(|n| (8..=10).contains(n));
            let minor = parts.next().map(str::parse::<u16>).transpose();
            match (major, minor, parts.next()) {
                (Some(major), Ok(minor), None) => Ok(Ecosystem::rhel(major, minor)),
                _ => Err(tr_args("distro.rhel", &[("value", &format!("{v:?}"))])),
            }
        }
        Some(("debian", v)) => v
            .parse()
            .map(Ecosystem::Debian)
            .map_err(|_| tr_args("distro.debian", &[("value", &format!("{v:?}"))])),
        // Ubuntu releases are "24.04" or "24.10"; the OSV ecosystem keeps the
        // decimal form. Only LTS releases have OSV data.
        Some(("ubuntu", v)) => {
            // Ubuntu releases are "NN.04" or "NN.10"; the OSV ecosystem keeps
            // the decimal form and covers interim releases too.
            match v.replace('.', "").parse::<u16>() {
                Ok(n) if (404..=9904).contains(&n) && (n % 100 == 4 || n % 100 == 10) => {
                    Ok(Ecosystem::Ubuntu(n))
                }
                _ => Err(tr_args("distro.ubuntu", &[("value", &format!("{v:?}"))])),
            }
        }
        // Alpine releases are "3.20"; the OSV ecosystem is `Alpine:v3.20`.
        Some(("alpine", v)) => {
            let mut parts = v.split('.');
            match (
                parts.next().and_then(|m| m.parse::<u16>().ok()),
                parts.next().and_then(|m| m.parse::<u16>().ok()),
                parts.next(),
            ) {
                (Some(maj), Some(min), None) if maj >= 3 && min < 100 => {
                    Ok(Ecosystem::Alpine(maj * 100 + min))
                }
                _ => Err(tr_args("distro.alpine", &[("value", &format!("{v:?}"))])),
            }
        }
        // Leap releases are "15.6"; Tumbleweed has no release.
        Some(("opensuse", "tumbleweed")) => Ok(Ecosystem::Opensuse(0)),
        Some(("opensuse", v)) => {
            let mut parts = v.split('.');
            match (
                parts.next().and_then(|m| m.parse::<u16>().ok()),
                parts.next().and_then(|m| m.parse::<u16>().ok()),
                parts.next(),
            ) {
                (Some(maj), Some(min), None) if maj >= 15 && min < 100 => {
                    Ok(Ecosystem::Opensuse(maj * 100 + min))
                }
                _ => Err(tr_args("distro.opensuse", &[("value", &format!("{v:?}"))])),
            }
        }
        None if s == "arch" => Ok(Ecosystem::Arch),
        None if s == "gentoo" => Ok(Ecosystem::Gentoo),
        _ => Err(tr_args(
            "distro.unsupported",
            &[("value", &format!("{s:?}"))],
        )),
    }
}

/// Says why each input was not read, when none was.
fn unread(err: &mut dyn Write, unresolved: &[Unresolved]) -> ExitCode {
    for u in unresolved {
        let message = format!("{}: {}", u.input, u.reason);
        say(err, &tr_args("error.line", &[("message", &message)]));
    }
    ExitCode::TargetNotResolved
}

/// Whether the only inputs are containers, which name their own distribution.
fn containers_only(cli: &Cli, targets: &[String], all: bool) -> bool {
    let g = &cli.global;
    !g.container.is_empty()
        && targets.is_empty()
        && !all
        && g.packages_from.is_none()
        && g.sbom.is_none()
        && !g.extras.flatpak
        && !g.extras.kernel
}

pub(crate) fn host_ecosystem(g: &Global, env: &Env) -> Result<Ecosystem, String> {
    if let Some(d) = &g.distro {
        return parse_distro(d);
    }
    env.os_release
        .as_deref()
        .and_then(parse_os_release)
        .map(|h| h.ecosystem)
        .ok_or_else(|| tr("distro.host"))
}

pub(crate) fn cpu_arch() -> &'static str {
    match std::env::consts::ARCH {
        "powerpc64" => "ppc64le",
        other => other,
    }
}

/// Runs the program and returns the process exit code.
pub fn run(args: &[String], env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let cli = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            // clap prints help and version to stdout and errors to stderr.
            if e.exit_code() == 0 {
                let _ = stdout.write_all(e.render().to_string().as_bytes());
                return ExitCode::Success;
            }
            let _ = stderr.write_all(usage_error(args, &e).as_bytes());
            return ExitCode::Usage;
        }
    };
    let Some(target) = cli.global.output.clone() else {
        return dispatch(&cli, env, stdout, stderr);
    };
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(&cli, env, &mut buf, stderr);
    // An empty result (usage or internal error) must not replace a good file.
    if !buf.is_empty()
        && let Err(e) = write_atomic(&target, &buf)
    {
        say(
            stderr,
            &tr_args(
                "error.write_file",
                &[("path", &target.display()), ("error", &e)],
            ),
        );
        return ExitCode::Internal;
    }
    code
}

fn parse(args: &[String]) -> Result<Cli, clap::Error> {
    crate::help::localize(Cli::command())
        .try_get_matches_from_mut(crate::cli::normalize_args(args))
        .and_then(|m| Cli::from_arg_matches(&m))
}

/// The text of a rejected command line, which quotes its arguments. It is the
/// error for the sanitized arguments, so that an argument cannot add lines to
/// it; the lines are cleaned in any case.
fn usage_error(args: &[String], error: &clap::Error) -> String {
    let safe: Vec<String> = args.iter().map(|a| sanitize_terminal(a)).collect();
    let text = match parse(&safe) {
        Err(again) if again.exit_code() != 0 => again.render().to_string(),
        _ => error.render().to_string(),
    };
    text.split_inclusive('\n')
        .map(|line| match line.strip_suffix('\n') {
            Some(line) => format!("{}\n", sanitize_terminal(line)),
            None => sanitize_terminal(line),
        })
        .collect()
}

/// Writes through a temporary file in the same directory and renames it, so a
/// reader (for example the `node_exporter` textfile collector) never sees a
/// partial file.
fn write_atomic(target: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::other("the output path has no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".tmp");
    let tmp = target.with_file_name(tmp_name);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn dispatch(cli: &Cli, env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    match &cli.command {
        Some(Command::Version { json }) => version(*json, stdout),
        Some(Command::Completions { shell }) => completions(*shell, stdout),
        Some(Command::Config { action }) => config_cmd(action, &cli.global, env, stdout, stderr),
        Some(Command::Cache { action }) => cache_cmd(action, &cli.global, env, stdout, stderr),
        Some(Command::Check { targets, all }) => check(cli, targets, *all, env, stdout, stderr),
        Some(Command::Cve { ids }) => crate::commands::cve(cli, ids, env, stdout, stderr),
        Some(Command::Pending) => crate::commands::pending(cli, env, stdout, stderr),
        Some(Command::Services) => crate::commands::services(cli, env, stdout, stderr),
        Some(Command::Mcp) => mcp_cmd(cli, env, stdout, stderr),
        Some(Command::Tui) => crate::tui::run(cli, env, stderr),
        Some(Command::Db { action }) => db_cmd(action, &cli.global, env, stdout, stderr),
        Some(Command::Restart) => crate::commands::restart(cli, env, stdout, stderr),
        None => check(cli, &cli.targets, cli.all, env, stdout, stderr),
    }
}

fn version(json: bool, out: &mut dyn Write) -> ExitCode {
    let v = env!("CARGO_PKG_VERSION");
    let _ = if json {
        writeln!(
            out,
            "{{\"name\":\"amivuln\",\"version\":\"{v}\",\"schema_version\":{}}}",
            amivuln_report::SCHEMA_VERSION
        )
    } else {
        writeln!(out, "amivuln {v}")
    };
    ExitCode::Success
}

fn completions(shell: Shell, out: &mut dyn Write) -> ExitCode {
    use clap_complete::{Shell as S, generate};
    let s = match shell {
        Shell::Bash => S::Bash,
        Shell::Zsh => S::Zsh,
        Shell::Fish => S::Fish,
        Shell::Elvish => S::Elvish,
        Shell::Powershell => S::PowerShell,
    };
    generate(s, &mut Cli::command(), "amivuln", out);
    ExitCode::Success
}

fn config_cmd(
    action: &ConfigAction,
    g: &Global,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    if let ConfigAction::Init { path } = action {
        let target = path.clone().or_else(|| {
            config::user_config_path(env.xdg_config_home.as_deref(), env.home.as_deref())
        });
        let Some(target) = target else {
            return usage(
                err,
                "cannot determine the configuration directory; pass --path",
            );
        };
        if target.exists() {
            return usage(
                err,
                &format!("{} already exists; not overwriting", target.display()),
            );
        }
        if let Some(dir) = target.parent()
            && let Err(e) = std::fs::create_dir_all(dir)
        {
            return usage(err, &format!("{}: {e}", dir.display()));
        }
        return match std::fs::write(&target, config::TEMPLATE) {
            Ok(()) => {
                let _ = writeln!(out, "{}", printable(&format!("wrote {}", target.display())));
                ExitCode::Success
            }
            Err(e) => usage(err, &format!("{}: {e}", target.display())),
        };
    }
    let (s, from) = match settings(g, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let source = from.map_or_else(
        || "built-in defaults".to_owned(),
        |p| p.display().to_string(),
    );
    if matches!(action, ConfigAction::Validate) {
        let _ = writeln!(
            out,
            "configuration is valid ({})",
            sanitize_terminal(&source)
        );
        return ExitCode::Success;
    }
    let _ = writeln!(out, "# source: {}", sanitize_terminal(&source));
    let shown = s.config.redacted();
    if shown != s.config {
        let _ = writeln!(
            out,
            "# hidden values: URL credentials and queries, and the webhook path"
        );
    }
    match shown.to_toml() {
        Ok(t) => {
            // A configuration found in the working directory is not the user's
            // own text.
            for line in t.lines() {
                let _ = writeln!(out, "{}", sanitize_terminal(line));
            }
            ExitCode::Success
        }
        Err(e) => usage(err, &e.0),
    }
}

pub(crate) fn cache_path(cfg: &Config, env: &Env) -> Option<PathBuf> {
    let dir = cfg
        .general
        .cache_dir
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| {
            config::default_cache_dir(env.xdg_cache_home.as_deref(), env.home.as_deref())
        })?;
    Some(dir.join("cache.sqlite"))
}

/// `amivuln db ...`: build, pull, verify and inspect the offline database.
fn db_cmd(
    action: &DbAction,
    g: &Global,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let (s, _) = match settings(g, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    match action {
        DbAction::Build { archive: output } => {
            let Some(path) = cache_path(&s.config, env) else {
                return usage(
                    err,
                    "cannot determine the cache directory; set general.cache_dir",
                );
            };
            if !path.is_file() {
                return usage(
                    err,
                    &format!(
                        "no cache at {}; run a scan first so the database has advisories",
                        path.display()
                    ),
                );
            }
            // The database goes to other machines: no secret an earlier version
            // left in a key, or in the free pages of the file, goes with it.
            if let Err(e) = Cache::open(&path).and_then(|c| c.forget(redact::key_holds_secret)) {
                return usage(err, &format!("{}: {e}", path.display()));
            }
            let manifest =
                amivuln_cache::offline::pack(&path, output, env!("CARGO_PKG_VERSION"), env.now);
            match manifest {
                Ok(m) => print_manifest(out, &m, output),
                Err(e) => return data_or_usage_error(err, &e, output),
            }
        }
        DbAction::Pull {
            source,
            force,
            key,
            sig,
        } => {
            let Some(dir) = amivuln_cache::offline::default_dir(
                env.xdg_data_home.as_deref(),
                env.home.as_deref(),
            ) else {
                return usage(
                    err,
                    "cannot determine the data directory; set XDG_DATA_HOME",
                );
            };
            let (staged, temporary) = match fetch_archive(source, env, err) {
                Ok(v) => v,
                Err(ExitCode::Success) => return ExitCode::Success,
                Err(code) => return code,
            };
            let cleanup = || {
                if temporary {
                    let _ = std::fs::remove_file(&staged);
                }
            };
            let verified = match amivuln_cache::offline::verify_archive(
                &staged,
                key.as_deref(),
                sig.as_deref(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    cleanup();
                    return data_or_usage_error(err, &e, &staged);
                }
            };
            if let Err(e) = amivuln_cache::offline::install(&dir, &verified, *force) {
                cleanup();
                return data_or_usage_error(err, &e, &staged);
            }
            cleanup();
            print_manifest(out, &verified.manifest, &dir.join("db.sqlite"));
        }
        DbAction::Verify { archive, key, sig } => {
            match amivuln_cache::offline::verify_archive(archive, key.as_deref(), sig.as_deref()) {
                Ok(v) => print_manifest(out, &v.manifest, archive),
                Err(e) => return data_or_usage_error(err, &e, archive),
            }
        }
        DbAction::Info { archive } => {
            // Info runs the same integrity checks: a tampered archive has no
            // meaningful manifest to print.
            match amivuln_cache::offline::verify_archive(archive, None, None) {
                Ok(v) => print_manifest(out, &v.manifest, archive),
                Err(e) => return data_or_usage_error(err, &e, archive),
            }
        }
    }
    ExitCode::Success
}

fn print_manifest(out: &mut dyn Write, manifest: &amivuln_cache::offline::Manifest, path: &Path) {
    // Whoever built the archive wrote the manifest.
    let text = tr_args(
        "info.manifest",
        &[
            ("path", &sanitize_terminal(&path.display().to_string())),
            ("created", &sanitize_terminal(&manifest.created_at)),
            ("tool", &sanitize_terminal(&manifest.tool_version)),
            ("entries", &manifest.entries),
            ("bytes", &manifest.bytes),
            ("sha256", &sanitize_terminal(&manifest.db_sha256)),
        ],
    );
    let _ = writeln!(out, "{text}");
}

/// `given`, a path from the command line, as it may be shown: someone may put a
/// URL where a file is expected, and its secrets are not repeated.
fn shown_path(given: &str) -> String {
    if given.contains("://") {
        redact::url(given)
    } else {
        given.to_owned()
    }
}

/// Usage for missing files, data error for integrity failures.
fn data_or_usage_error(
    err: &mut dyn Write,
    e: &amivuln_cache::offline::OfflineError,
    archive: &Path,
) -> ExitCode {
    let given = archive.display().to_string();
    let message = e.to_string().replace(&given, &shown_path(&given));
    say(err, &tr_args("error.line", &[("message", &message)]));
    match e {
        // A missing input is a usage error; corrupted content is data error.
        amivuln_cache::offline::OfflineError::NotFound(_) => ExitCode::Usage,
        _ => ExitCode::DataError,
    }
}

/// Downloads `source` when it is an `https://` URL, otherwise treats it as a
/// local path. Returns the file to verify and whether it is a temporary copy
/// the caller must remove.
fn fetch_archive(
    source: &str,
    env: &Env,
    err: &mut dyn Write,
) -> Result<(PathBuf, bool), ExitCode> {
    if !source.starts_with("https://") {
        let path = PathBuf::from(source);
        if !path.is_file() {
            say(
                err,
                &tr_args("error.not_exist", &[("path", &shown_path(source))]),
            );
            return Err(ExitCode::Usage);
        }
        return Ok((path, false));
    }
    let http = HttpClient::new(HttpConfig {
        timeout: Duration::from_secs(600),
        ..HttpConfig::default()
    })
    .map_err(|e| {
        say(err, &tr_args("error.line", &[("message", &e)]));
        ExitCode::Usage
    })?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()
        .map_err(|e| {
            say(err, &tr_args("error.runtime", &[("error", &e)]));
            ExitCode::Internal
        })?;
    let staged = env
        .cwd
        .join(format!(".amivuln-db-{}.tar.zst", std::process::id()));
    let target = staged.clone();
    let result: Result<u64, String> = rt.block_on(async {
        let file =
            std::fs::File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
        let mut writer = std::io::BufWriter::new(file);
        let n = http
            .download(source, &mut writer)
            .await
            .map_err(|e| e.to_string())?;
        writer
            .flush()
            .map_err(|e| tr_args("download.failed", &[("error", &e)]))?;
        Ok(n)
    });
    match result {
        Ok(_) => Ok((staged, true)),
        Err(msg) => {
            let _ = std::fs::remove_file(&staged);
            say(err, &tr_args("error.line", &[("message", &msg)]));
            Err(ExitCode::Internal)
        }
    }
}

fn cache_cmd(
    action: &CacheAction,
    g: &Global,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let (s, _) = match settings(g, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let Some(path) = cache_path(&s.config, env) else {
        return usage(
            err,
            "cannot determine the cache directory; set general.cache_dir",
        );
    };
    let cache = match Cache::open(&path) {
        Ok(c) => c,
        Err(e) => return usage(err, &format!("{}: {e}", path.display())),
    };
    let result = match action {
        CacheAction::Info => cache.info().map(|i| {
            let text = tr_args(
                "info.cache",
                &[
                    ("path", &path.display()),
                    ("entries", &i.entries),
                    ("bytes", &i.bytes),
                ],
            );
            let _ = writeln!(out, "{}", printable(&text));
        }),
        CacheAction::Clear => cache.clear().map(|()| {
            let _ = writeln!(out, "{}", printable(&format!("cleared {}", path.display())));
        }),
    };
    match result {
        Ok(()) => ExitCode::Success,
        Err(e) => usage(err, &e.to_string()),
    }
}

/// The UTC date, `YYYY-MM-DD`, for ignore-file expiry checks.
pub(crate) fn today(env: &Env) -> String {
    jiff::Timestamp::from_second(env.now).map_or_else(
        |_| "1970-01-01".to_owned(),
        |t| t.strftime("%Y-%m-%d").to_string(),
    )
}

/// How a scan is presented and judged.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CheckMode {
    /// Whole-scope scan: leave out clean targets and total them.
    pub(crate) hide_clean: bool,
    /// The command's own targets were found on the host, not asked for:
    /// services, where one that no package owns does not fail the run.
    pub(crate) discovered: bool,
}

/// True only when every required source answered and every input was checked:
/// anything else must not read as a clean result.
pub(crate) fn result_complete(sources: &[SourceReport], unresolved: &[Unresolved]) -> bool {
    is_complete(sources) && unresolved.is_empty()
}

/// Whether the inputs that stayed unresolved fail the run (exit 3). Of the
/// `discovered` targets, one that no package owns (`not_owned`) is listed and
/// not fatal. Everything else is: an input the user asked for, a lookup that
/// broke, or discovered targets of which not one could be checked.
fn unresolved_fails(
    resolved: &[(String, PackageRef)],
    unresolved: &[Unresolved],
    discovered: &[String],
    not_owned: &[String],
) -> bool {
    let tolerated = |input: &String| discovered.contains(input) && not_owned.contains(input);
    unresolved.iter().any(|u| !tolerated(&u.input))
        || (!discovered.is_empty() && !resolved.iter().any(|(input, _)| discovered.contains(input)))
}

fn check(
    cli: &Cli,
    subcommand_targets: &[String],
    all: bool,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let mode = CheckMode {
        hide_clean: all,
        discovered: false,
    };
    check_with(cli, subcommand_targets, all, mode, env, out, err)
}

pub(crate) fn check_with(
    cli: &Cli,
    subcommand_targets: &[String],
    all: bool,
    mode: CheckMode,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let (s, _) = match settings(&cli.global, env) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    let targets = expand_targets(cli, subcommand_targets);
    // A run of containers alone does not need the host to be known: each says
    // what it is. The first one then stands for the host in the report.
    let mut unknown_host = None;
    let mut eco = match host_ecosystem(&cli.global, env) {
        Ok(e) => e,
        Err(m) if containers_only(cli, &targets, all) => {
            unknown_host = Some(m);
            Ecosystem::Gentoo
        }
        Err(m) => return usage(err, &m),
    };
    if targets.is_empty()
        && !all
        && cli.global.packages_from.is_none()
        && cli.global.sbom.is_none()
        && cli.global.container.is_empty()
        && !cli.global.extras.flatpak
        && !cli.global.extras.kernel
    {
        return usage(
            err,
            "no target given; pass a package, a file path, name@version, a purl, --all, --packages-from, --container, --kernel or --flatpak (see --help)",
        );
    }

    let mut not_owned = Vec::new();
    let (resolved, unresolved) = match resolve_scope(
        cli,
        &targets,
        all,
        eco,
        s.config.general.exec_version_probe,
        &mut not_owned,
    ) {
        Ok(v) => v,
        Err(m) => return usage(err, &m),
    };
    if let Some(m) = unknown_host {
        match resolved.first() {
            Some((_, p)) => eco = p.ecosystem,
            // Nothing was read: what failed is the containers, not the host.
            None if !unresolved.is_empty() => return unread(err, &unresolved),
            None => return usage(err, &m),
        }
    }
    let discovered = if mode.discovered {
        subcommand_targets
    } else {
        &[]
    };
    let fatal = unresolved_fails(&resolved, &unresolved, discovered, &not_owned);
    let ev = match evaluate(cli, &s, env, eco, &resolved, &[], err) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (mut targets_out, sources) = (ev.targets, ev.sources);
    // A full report lists every installed kernel; say which one runs.
    if all || cli.global.extras.kernel {
        crate::scan::mark_running_kernel(&mut targets_out, eco);
    }
    let all_findings: Vec<Finding> = targets_out
        .iter()
        .flat_map(|t| t.findings.clone())
        .collect();
    let suppressed = amivuln_core::suppress(&all_findings, &s.ignores, &today(env));
    let report = RunReport {
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: jiff::Timestamp::from_second(env.now)
            .map_or_else(|_| "1970-01-01T00:00:00Z".to_owned(), |t| t.to_string()),
        host: host_meta(eco),
        complete: result_complete(&sources, &unresolved),
        suppressed,
        sources,
        targets: targets_out,
        unresolved,
    };

    if let Err(e) = render(
        &report,
        s.format,
        RenderOptions {
            color: s.color,
            hide_clean: mode.hide_clean,
            explain: cli.global.annotations.explain,
            atomic_update: atomic_update(&cli.global, env),
        },
        out,
    ) {
        // A closed pipe (`| head`) is not an error worth a message. The run
        // goes on to its verdict: a reader that stops early must not turn a
        // violating run into a passing one.
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            say(err, &tr_args("error.write_report", &[("error", &e)]));
            return ExitCode::Internal;
        }
    }
    let judged = policy_findings(&report, &s);
    warn_unjudged(cli, &s, &judged, err);
    let violated = s.policy.violated_by(&judged);
    maybe_notify(&report, &s, violated, err);
    exit_for(&report, &s, fatal)
}

/// Says on stderr when `--fail-on` passes over findings only because no source
/// rates them, so a clean exit code is not read as "nothing that bad".
pub(crate) fn warn_unjudged(cli: &Cli, s: &Settings, findings: &[Finding], err: &mut dyn Write) {
    let n = s.policy.unjudged(findings);
    if n > 0 && !cli.global.quiet {
        say(err, &tr_args("warning.unjudged", &[("n", &n)]));
    }
}

#[allow(clippy::too_many_lines)]
/// The report's findings that count against the policy: suppressed entries
/// removed and, with a baseline, only findings that are new.
fn policy_findings(report: &RunReport, s: &Settings) -> Vec<Finding> {
    let findings: Vec<Finding> = report
        .targets
        .iter()
        .flat_map(|t| t.findings.clone())
        .filter(|f| !report.suppressed.contains_key(&f.id))
        .collect();
    match &s.baseline {
        Some(b) => {
            // With a baseline only new findings violate the policy.
            let new: std::collections::BTreeSet<String> = b
                .new_findings(&report.targets)
                .into_values()
                .flatten()
                .collect();
            findings
                .into_iter()
                .filter(|f| new.contains(&f.id))
                .collect()
        }
        None => findings,
    }
}

fn exit_for(report: &RunReport, s: &Settings, unresolved: bool) -> ExitCode {
    let mut conditions = run_conditions(s, &report.sources, unresolved);
    let findings: Vec<Finding> = policy_findings(report, s);
    if s.policy.violated_by(&findings) {
        conditions.push(Condition::Violation);
    }
    exit_code(&conditions)
}

/// The command that updates this host when its packages cannot be updated one
/// by one. `None` for any input other than the host itself: a container or a
/// list is not updated the way the machine that reads it is.
pub(crate) fn atomic_update(g: &crate::cli::Global, env: &Env) -> Option<&'static str> {
    if g.distro.is_some()
        || g.packages_from.is_some()
        || g.sbom.is_some()
        || !g.container.is_empty()
    {
        return None;
    }
    let os_release = env.os_release.as_deref()?;
    let id = os_release.lines().find_map(|l| l.strip_prefix("ID="))?;
    match id.trim().trim_matches(['"', '\'']) {
        "opensuse-microos" => Some("transactional-update dup"),
        "fedora" if env.ostree_booted => Some("rpm-ostree upgrade"),
        _ => None,
    }
}

/// What a run could not see: a required source (exit 2) and, when
/// `unresolved`, an input (exit 3).
pub(crate) fn run_conditions(
    s: &Settings,
    sources: &[SourceReport],
    unresolved: bool,
) -> Vec<Condition> {
    let mut conditions = Vec::new();
    if !is_complete(sources) && s.config.policy.fail_on_incomplete {
        conditions.push(Condition::Incomplete);
    }
    if unresolved {
        conditions.push(Condition::Unresolved);
    }
    conditions
}

pub(crate) fn host_meta(eco: Ecosystem) -> HostMeta {
    let (os_id, os_version) = match eco {
        Ecosystem::Fedora(v) => ("fedora".to_owned(), v.to_string()),
        Ecosystem::Arch => ("arch".to_owned(), "rolling".to_owned()),
        Ecosystem::Debian(v) => ("debian".to_owned(), v.to_string()),
        Ecosystem::Ubuntu(v) => ("ubuntu".to_owned(), format!("{}.{:02}", v / 100, v % 100)),
        Ecosystem::Rocky(v) => ("rocky".to_owned(), v.to_string()),
        Ecosystem::Rhel(v) => ("rhel".to_owned(), Ecosystem::rhel_version(v)),
        Ecosystem::Alma(v) => ("almalinux".to_owned(), v.to_string()),
        // A host is never a language ecosystem; kept total for the match.
        Ecosystem::Go => ("go".to_owned(), "n/a".to_owned()),
        Ecosystem::Crates => ("crates".to_owned(), "n/a".to_owned()),
        Ecosystem::Alpine(v) => ("alpine".to_owned(), format!("{}.{}", v / 100, v % 100)),
        Ecosystem::Gentoo => ("gentoo".to_owned(), "rolling".to_owned()),
        // A host is never a Flatpak runtime; kept total for the match.
        Ecosystem::Flatpak => ("flatpak".to_owned(), "n/a".to_owned()),
        Ecosystem::Opensuse(0) => ("opensuse-tumbleweed".to_owned(), "rolling".to_owned()),
        Ecosystem::Opensuse(v) => (
            "opensuse-leap".to_owned(),
            format!("{}.{}", v / 100, v % 100),
        ),
    };
    HostMeta {
        os_id,
        os_version,
        arch: cpu_arch().to_owned(),
    }
}

/// Runs `amivuln mcp`: reads requests from stdin, answers on `stdout`. Each
/// tool call re-enters [`run`] with a fixed command line and the settings
/// that make sense for an agent (`--config`, `--offline`, `--no-cache`).
fn mcp_cmd(cli: &Cli, env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    // Each tool names its own inputs; one given here would be dropped.
    let mut unread = crate::commands::host_inputs(&cli.global);
    if cli.global.distro.is_some() {
        unread.push("--distro");
    }
    if let Err(m) = crate::commands::refuse_unread("mcp", &unread) {
        return usage(stderr, &m);
    }
    let mut forwarded: Vec<String> = Vec::new();
    if let Some(c) = &cli.global.config {
        forwarded.extend(["--config".to_owned(), c.display().to_string()]);
    }
    if cli.global.flags.offline {
        forwarded.push("--offline".to_owned());
    }
    if cli.global.flags.no_cache {
        forwarded.push("--no-cache".to_owned());
    }
    let mut runner = |tool: &[String]| -> crate::mcp::ToolOutput {
        let mut args = vec!["amivuln".to_owned()];
        args.extend(tool.iter().cloned());
        args.extend([
            "-f".to_owned(),
            "json".to_owned(),
            "--color".to_owned(),
            "never".to_owned(),
        ]);
        args.extend(forwarded.iter().cloned());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args, env, &mut out, &mut err);
        (code as i32, out, err)
    };
    let stdin = std::io::stdin();
    crate::mcp::serve(&mut stdin.lock(), stdout, &mut runner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host that cannot be identified is only fatal when something is judged
    /// by it: containers name their own distribution.
    #[test]
    fn only_the_image_based_host_itself_gets_a_whole_system_update() {
        let mut env = Env {
            cwd: "/".into(),
            home: None,
            xdg_config_home: None,
            xdg_cache_home: None,
            xdg_data_home: None,
            os_release: Some("ID=fedora\nVARIANT_ID=coreos\n".into()),
            ostree_booted: true,
            no_color: true,
            stdout_is_tty: false,
            now: 0,
        };
        let command = |args: &[&str], env: &Env| {
            let args = ["amivuln"].iter().chain(args);
            atomic_update(
                &<Cli as clap::Parser>::try_parse_from(args).unwrap().global,
                env,
            )
        };
        assert_eq!(command(&["--all"], &env), Some("rpm-ostree upgrade"));
        for other in [
            &["--container", "x"][..],
            &["--distro", "fedora:44"],
            &["--packages-from", "list"],
            &["--sbom", "bom.json"],
        ] {
            assert_eq!(command(other, &env), None, "{other:?}");
        }
        env.ostree_booted = false;
        assert_eq!(command(&["--all"], &env), None);
        env.os_release = Some("ID=\"opensuse-microos\"\n".into());
        assert_eq!(command(&["--all"], &env), Some("transactional-update dup"));
    }

    #[test]
    fn only_containers_alone_do_not_need_a_known_host() {
        let only = |args: &[&str]| {
            let args: Vec<String> = std::iter::once("amivuln")
                .chain(args.iter().copied())
                .map(str::to_owned)
                .collect();
            let cli = parse(&args).unwrap();
            let targets = expand_targets(&cli, &[]);
            containers_only(&cli, &targets, false)
        };
        assert!(only(&["--container", "web"]));
        assert!(only(&["--container", "web", "--container", "db"]));
        assert!(!only(&["--package", "openssl", "--container", "web"]));
        assert!(!only(&["--container", "web", "--kernel"]));
        assert!(!only(&["--container", "web", "--packages-from", "list"]));
        assert!(!only(&["--container", "web", "--sbom", "bom.json"]));
        assert!(!only(&["--package", "openssl"]));
    }

    fn missed(input: &str) -> amivuln_core::Unresolved {
        amivuln_core::Unresolved {
            input: input.to_owned(),
            reason: "why".to_owned(),
        }
    }

    /// `services` lists a service no package owns without failing; an input the
    /// user asked for, a broken lookup, or no service checked at all do fail.
    #[test]
    fn only_a_service_no_package_owns_is_not_fatal() {
        let pkg = amivuln_resolve::from_name_version(Ecosystem::Fedora(44), "a", "1-1").unwrap();
        let checked = [("a.service".to_owned(), pkg)];
        let units = ["a.service".to_owned(), "own.service".to_owned()];
        let owned = ["own.service".to_owned()];
        let fails = |unresolved: &[amivuln_core::Unresolved]| {
            unresolved_fails(&checked, unresolved, &units, &owned)
        };
        assert!(!fails(&[]));
        assert!(!fails(&[missed("own.service")]));
        // Another kind of failure of a service, and an input the user named.
        assert!(fails(&[missed("slow.service")]));
        assert!(fails(&[missed("own.service"), missed("--container web")]));
        // Not one service was checked.
        assert!(unresolved_fails(
            &[],
            &[missed("own.service")],
            &units,
            &owned
        ));
        // `check`: every target was asked for.
        assert!(unresolved_fails(&checked, &[missed("ghost")], &[], &owned));
        assert!(!unresolved_fails(&checked, &[], &[], &[]));
    }

    /// A release written with a leading zero keeps it: this is the string a
    /// consumer of the JSON compares with /etc/os-release.
    #[test]
    fn the_host_release_is_written_as_the_distribution_writes_it() {
        for (eco, id, version) in [
            (Ecosystem::Ubuntu(2404), "ubuntu", "24.04"),
            (Ecosystem::Ubuntu(2010), "ubuntu", "20.10"),
            (Ecosystem::Alpine(320), "alpine", "3.20"),
            (Ecosystem::Alpine(319), "alpine", "3.19"),
            (Ecosystem::Opensuse(1506), "opensuse-leap", "15.6"),
            (Ecosystem::Debian(12), "debian", "12"),
        ] {
            let meta = host_meta(eco);
            assert_eq!(
                (meta.os_id.as_str(), meta.os_version.as_str()),
                (id, version)
            );
        }
    }

    #[test]
    fn rocky_and_alma_releases_are_parsed() {
        for release in [8, 9, 10] {
            assert_eq!(
                parse_distro(&format!("rocky:{release}")),
                Ok(Ecosystem::Rocky(release))
            );
            assert_eq!(
                parse_distro(&format!("alma:{release}")),
                Ok(Ecosystem::Alma(release))
            );
        }
        for bad in ["rocky:7", "rocky:11", "alma:7", "alma:11", "rocky:10.3"] {
            assert!(parse_distro(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn opensuse_releases_are_parsed() {
        assert_eq!(parse_distro("opensuse:15.6"), Ok(Ecosystem::Opensuse(1506)));
        assert_eq!(parse_distro("opensuse:16.0"), Ok(Ecosystem::Opensuse(1600)));
        assert_eq!(
            parse_distro("opensuse:tumbleweed"),
            Ok(Ecosystem::Opensuse(0))
        );
        for bad in [
            "opensuse",
            "opensuse:15",
            "opensuse:15.6.1",
            "opensuse:leap",
            "opensuse:14.3",
            "opensuse:15.x",
        ] {
            assert!(parse_distro(bad).is_err(), "{bad}");
        }
    }
}
