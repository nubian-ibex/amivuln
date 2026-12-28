// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Configuration: file format, search path, environment and validation.
//!
//! Precedence, highest first: command-line flags, `AMIVULN_*` environment
//! variables (both handled by clap), the first configuration file found
//! (`./.amivuln.toml`, `$XDG_CONFIG_HOME/amivuln/config.toml`,
//! `/etc/amivuln/config.toml`), then built-in defaults. Files are not merged:
//! the first one found wins, which keeps the effective value easy to predict.

use amivuln_sources::redact;
use std::path::{Path, PathBuf};
use std::time::Duration;

use amivuln_core::i18n::tr_args;
use serde::{Deserialize, Serialize};

/// Largest configuration file accepted.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// A configuration problem, written for the user.
#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::error::Error for ConfigError {}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

/// The file format. Unknown keys are rejected so typos do not pass silently.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Format version of this file.
    pub schema_version: u32,
    /// Accepted findings (ignore file), path relative to the config file.
    pub ignore_file: Option<String>,
    /// General behavior.
    pub general: General,
    /// Output defaults.
    pub output: Output,
    /// Failure policy.
    pub policy: PolicySection,
    /// Network options.
    pub network: Network,
    /// Webhook notifications (`[notify]`).
    pub notify: Notify,
    /// Per-source settings.
    pub sources: Sources,
}

/// `[general]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct General {
    /// Never use the network.
    pub offline: bool,
    /// Cache directory; defaults to `$XDG_CACHE_HOME/amivuln`.
    pub cache_dir: Option<String>,
    /// How long a cached response is fresh, for example `6h`.
    pub cache_ttl: String,
    /// How old a cached response may be when the network fails, for example `72h`.
    pub stale_max_age: String,
    /// Per-request timeout, for example `10s`. An OSV query waits at least
    /// 45 s for its answer (ADR-0028).
    pub timeout: String,
    /// Run `--version` on files no package owns, inside a Landlock and
    /// seccomp sandbox, and read the banners it prints. Off by default.
    pub exec_version_probe: bool,
}

/// `[output]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Output {
    /// `summary`, `detail` or `json`.
    pub format: String,
    /// `auto`, `always` or `never`.
    pub color: String,
}

/// `[notify]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Notify {
    /// POST a compact summary to this URL when the run trips the condition.
    pub webhook: Option<String>,
    /// File with a bearer token sent as `Authorization: Bearer ...`.
    pub bearer_file: Option<String>,
    /// `violation` (default), `incomplete` or `always`.
    pub on: String,
}

impl Default for Notify {
    fn default() -> Self {
        Self {
            webhook: None,
            bearer_file: None,
            on: "violation".to_owned(),
        }
    }
}

/// `[policy]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicySection {
    /// `none`, `low`, `medium`, `high`, `critical` or `kev`.
    pub fail_on: String,
    /// Fail when an affected finding reaches this EPSS score.
    pub fail_on_epss: Option<f64>,
    /// Exit 2 when a required source failed.
    pub fail_on_incomplete: bool,
    /// Count unverified findings as violations.
    pub strict: bool,
}

/// `[network]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Network {
    /// Allow plain `http://` source URLs (only for a trusted internal mirror).
    pub allow_insecure_http: bool,
    /// Explicit proxy URL (`http://` or `https://`). Credentials in the URL
    /// are never printed. Without it `HTTPS_PROXY` and `NO_PROXY` apply.
    pub proxy: Option<String>,
    /// PEM file with extra trusted root certificates (a corporate CA).
    pub ca_file: Option<String>,
    /// Text appended to the `User-Agent` (printable ASCII, at most 64 bytes).
    pub user_agent_suffix: Option<String>,
    /// Retry attempts per failing call (timeouts, 5xx and 429).
    pub retries: u32,
    /// How long a failing endpoint is skipped before a trial (circuit
    /// breaker cooldown).
    pub cooldown: String,
    /// Minimum spacing between requests to one host, for example `"100ms"`.
    /// None by default.
    pub min_interval: Option<String>,
}

/// `[sources]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sources {
    /// Distribution data (Arch Security Tracker, Fedora updateinfo).
    pub distro: DistroCfg,
    /// CISA Known Exploited Vulnerabilities.
    pub kev: SourceCfg,
    /// FIRST EPSS.
    pub epss: SourceCfg,
    /// OSV, for Go modules and Rust crates found inside files. Distro hosts
    /// that already use OSV (Debian, Ubuntu, Rocky, `AlmaLinux`) take their
    /// endpoint from `sources.distro` instead.
    pub osv: SourceCfg,
    /// NVD 2.0 API, for products with no distro data (the string heuristic
    /// targets). The endpoint is the official API base; a mirror can be set
    /// with `url`.
    pub nvd: SourceCfg,
    /// Red Hat's CVE data, for the mitigations it publishes. Off by default:
    /// it sends the id of every CVE found to access.redhat.com. `--mitigations`
    /// turns it on for one run.
    pub mitigations: OptInSource,
    /// What Alpine has not fixed (ADR-0045): its security tracker, asked by
    /// source package name, its `secdb`, and OSV by upstream version. A
    /// `url` serves both Alpine paths.
    pub alpine_unfixed: SourceCfg,
    /// The CVE records (cveawg.mitre.org), read for the findings a rebase
    /// brought into a RHEL-family package (ADR-0046). Only CVE ids are sent.
    pub upstream_range: SourceCfg,
    /// Red Hat's OVAL file with the CVEs it has not fixed (RHEL 8 and 9 and
    /// their rebuilds),
    /// 11 MB read once per cache refresh. Nothing about the host is sent.
    pub rhel_unpatched: SourceCfg,
    /// Rocky Linux's Apollo, for the module stream of each Rocky module build
    /// (ADR-0035). One small request per advisory of a module package found;
    /// only advisory ids are sent.
    pub rocky_modules: SourceCfg,
    /// `AlmaLinux`'s errata, for the module stream of each Alma module build
    /// (ADR-0036): the errata file of a release, about 35 MB, read once per
    /// cache refresh and reduced. Nothing about the host is sent.
    pub alma_modules: SourceCfg,
    /// Rocky Linux's updateinfo from Apollo, a second source of fixes beside
    /// OSV (ADR-0040): three files per release and architecture, read once per
    /// cache refresh and reduced. Only the release and architecture are sent.
    pub rocky_errata: SourceCfg,
}

/// A source that sends data out and so is off until asked for: a table that
/// names only `url` does not turn it on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OptInSource {
    /// Query this source.
    pub enabled: bool,
    /// A failure makes the result incomplete (exit 2).
    pub required: bool,
    /// Override the endpoint (a mirror).
    pub url: Option<String>,
}

/// The distribution source. It is required by default: without it a result
/// would be a guess, so a failure must not look like a clean scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DistroCfg {
    /// Query this source.
    pub enabled: bool,
    /// A failure makes the result incomplete (exit 2).
    pub required: bool,
    /// Override the endpoint (internal mirror). On Fedora this is the
    /// `updates` directory; on Arch it is the `issues/all.json` URL.
    pub url: Option<String>,
    /// Ordered mirrors tried after the primary endpoint fails.
    pub fallback: Vec<String>,
    /// On Gentoo, the directory with the advisories (`glsa-*.xml`). Without it
    /// the host's own Portage tree is used.
    pub path: Option<String>,
}

impl Default for DistroCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            required: true,
            url: None,
            fallback: Vec::new(),
            path: None,
        }
    }
}

/// One source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SourceCfg {
    /// Query this source.
    pub enabled: bool,
    /// A failure makes the result incomplete (exit 2).
    pub required: bool,
    /// Override the endpoint (internal mirror).
    pub url: Option<String>,
    /// Ordered mirrors tried after the primary endpoint fails.
    pub fallback: Vec<String>,
    /// A file holding the API key of the service (only the NVD uses one).
    pub api_key_file: Option<String>,
}

/// A source that is asked by default and whose failure leaves the result
/// complete.
const fn optional_source() -> SourceCfg {
    SourceCfg {
        enabled: true,
        required: false,
        url: None,
        fallback: Vec::new(),
        api_key_file: None,
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            general: General {
                offline: false,
                cache_dir: None,
                cache_ttl: "6h".into(),
                stale_max_age: "72h".into(),
                timeout: "10s".into(),
                exec_version_probe: false,
            },
            output: Output {
                format: "summary".into(),
                color: "auto".into(),
            },
            policy: PolicySection {
                fail_on: "none".into(),
                fail_on_epss: None,
                fail_on_incomplete: true,
                strict: false,
            },
            ignore_file: None,
            network: Network {
                allow_insecure_http: false,
                proxy: None,
                ca_file: None,
                user_agent_suffix: None,
                retries: 2,
                cooldown: "30s".into(),
                min_interval: None,
            },
            notify: Notify::default(),
            sources: Sources {
                distro: DistroCfg::default(),
                kev: SourceCfg {
                    enabled: true,
                    required: false,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                epss: SourceCfg {
                    enabled: true,
                    required: false,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                // Required: a language pass that fails leaves those packages
                // unjudged, which must not read as a clean scan.
                osv: SourceCfg {
                    enabled: true,
                    required: true,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                // Optional: the string heuristic targets are a bonus signal,
                // not the primary answer.
                nvd: SourceCfg {
                    enabled: true,
                    required: false,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                mitigations: OptInSource::default(),
                // Required: without it an Alpine result misses the CVEs with
                // no fix.
                alpine_unfixed: SourceCfg {
                    enabled: true,
                    required: true,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                // Optional: without it those findings stay affected.
                upstream_range: optional_source(),
                // Optional: OSV already gives the CVEs that have a fix.
                rhel_unpatched: SourceCfg {
                    enabled: true,
                    required: false,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                // Required: without the streams a Rocky module fix cannot be
                // judged, and the result must say so.
                rocky_modules: SourceCfg {
                    enabled: true,
                    required: true,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                alma_modules: SourceCfg {
                    enabled: true,
                    required: true,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
                // Required: without it a Rocky Linux package can read as clean.
                rocky_errata: SourceCfg {
                    enabled: true,
                    required: true,
                    url: None,
                    fallback: Vec::new(),
                    api_key_file: None,
                },
            },
        }
    }
}

impl Default for General {
    fn default() -> Self {
        Config::default().general
    }
}
impl Default for Output {
    fn default() -> Self {
        Config::default().output
    }
}
impl Default for PolicySection {
    fn default() -> Self {
        Config::default().policy
    }
}
impl Default for Network {
    fn default() -> Self {
        Config::default().network
    }
}
impl Default for Sources {
    fn default() -> Self {
        Config::default().sources
    }
}
impl Default for SourceCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            url: None,
            fallback: Vec::new(),
            api_key_file: None,
        }
    }
}

/// Parses `10s`, `5m`, `6h` or `3d`.
///
/// # Errors
///
/// Fails on any other shape or a zero value.
pub fn parse_duration(s: &str) -> Result<Duration, ConfigError> {
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: u64 = num
        .parse()
        .map_err(|_| ConfigError(tr_args("duration.invalid", &[("value", &format!("{s:?}"))])))?;
    let secs = match unit {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        _ => {
            return err(tr_args("duration.invalid", &[("value", &format!("{s:?}"))]));
        }
    };
    if secs == 0 {
        return err(tr_args("duration.zero", &[("value", &format!("{s:?}"))]));
    }
    Ok(Duration::from_secs(secs))
}

impl Config {
    /// Parses and validates a TOML document.
    ///
    /// # Errors
    ///
    /// Fails on syntax errors, unknown keys and invalid values.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(text).map_err(|e| ConfigError(parse_error(text, &e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks values that serde cannot.
    ///
    /// # Errors
    ///
    /// Describes the first invalid value.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 1 {
            return err(format!(
                "unsupported schema_version {}; this amivuln reads 1",
                self.schema_version
            ));
        }
        let ttl = parse_duration(&self.general.cache_ttl)?;
        let stale = parse_duration(&self.general.stale_max_age)?;
        if stale < ttl {
            return err("general.stale_max_age must not be shorter than general.cache_ttl");
        }
        parse_duration(&self.general.timeout)?;
        check_network(&self.network)?;
        if let Some(p) = &self.network.proxy
            && !(p.starts_with("http://") || p.starts_with("https://"))
        {
            return err("network.proxy must be an http:// or https:// URL");
        }
        if let Some(w) = &self.notify.webhook
            && !(w.starts_with("https://")
                || (self.network.allow_insecure_http && w.starts_with("http://")))
        {
            return err(
                "notify.webhook must be an https:// URL (or http:// with network.allow_insecure_http)",
            );
        }
        if !matches!(
            self.notify.on.as_str(),
            "violation" | "incomplete" | "always"
        ) {
            return err("notify.on must be violation, incomplete or always");
        }
        if let Some(ua) = &self.network.user_agent_suffix
            && (ua.is_empty()
                || ua.len() > 64
                || !ua.bytes().all(|b| b == b' ' || b.is_ascii_graphic()))
        {
            return err("network.user_agent_suffix must be 1 to 64 printable ASCII characters");
        }
        self.output
            .format
            .parse::<amivuln_report::Format>()
            .map_err(ConfigError)?;
        if !matches!(self.output.color.as_str(), "auto" | "always" | "never") {
            return err(format!(
                "output.color {:?} is invalid; use auto, always or never",
                self.output.color
            ));
        }
        self.policy
            .fail_on
            .parse::<amivuln_core::FailOn>()
            .map_err(ConfigError)?;
        if let Some(e) = self.policy.fail_on_epss
            && !(0.0..=1.0).contains(&e)
        {
            return err("policy.fail_on_epss must be between 0.0 and 1.0");
        }
        check_sources(self)?;
        Ok(())
    }

    /// A copy that may be shown: no URL keeps its credentials or query, and the
    /// webhook keeps its host alone.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut shown = self.clone();
        let s = &mut shown.sources;
        let mut urls: Vec<&mut String> = Vec::new();
        urls.extend(shown.network.proxy.as_mut());
        urls.extend(s.distro.url.as_mut());
        urls.extend(s.distro.fallback.iter_mut());
        urls.extend(s.mitigations.url.as_mut());
        for source in [
            &mut s.kev,
            &mut s.epss,
            &mut s.osv,
            &mut s.nvd,
            &mut s.rhel_unpatched,
            &mut s.alpine_unfixed,
            &mut s.upstream_range,
            &mut s.rocky_modules,
            &mut s.alma_modules,
            &mut s.rocky_errata,
        ] {
            urls.extend(source.url.as_mut());
            urls.extend(source.fallback.iter_mut());
        }
        for url in urls {
            *url = redact::url(url);
        }
        if let Some(webhook) = &mut shown.notify.webhook {
            *webhook = redact::webhook(webhook);
        }
        shown
    }

    /// Serialises to TOML for `config show`.
    ///
    /// # Errors
    ///
    /// Fails only on an internal serialisation problem.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string(self).map_err(|e| ConfigError(e.to_string()))
    }
}

/// Why a document did not parse, with its place but without the line itself:
/// any line may hold a secret, and so may a file given by mistake. A string the
/// message quotes is hidden too, all but the host of a URL.
fn parse_error(text: &str, error: &toml::de::Error) -> String {
    let mut message = error.message().to_owned();
    if let (Some(open), Some(close)) = (message.find('"'), message.rfind('"'))
        && open < close
    {
        let quoted = &message[open + 1..close];
        let shown = if quoted.contains("://") {
            redact::webhook(quoted)
        } else {
            redact::HIDDEN.to_owned()
        };
        message.replace_range(open + 1..close, &shown);
    }
    let Some(before) = error.span().and_then(|s| text.get(..s.start)) else {
        return format!("TOML parse error: {message}");
    };
    let line = before.matches('\n').count() + 1;
    let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
    format!("TOML parse error at line {line}, column {column}: {message}")
}

/// Where configuration files are searched, in order.
#[must_use]
pub fn search_path(
    cwd: &Path,
    xdg_config_home: Option<&Path>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut v = vec![cwd.join(".amivuln.toml")];
    if let Some(x) = xdg_config_home.filter(|p| p.is_absolute()) {
        v.push(x.join("amivuln/config.toml"));
    } else if let Some(h) = home {
        v.push(h.join(".config/amivuln/config.toml"));
    }
    v.push(PathBuf::from("/etc/amivuln/config.toml"));
    v
}

/// The user configuration path used by `config init`.
#[must_use]
pub fn user_config_path(xdg_config_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(x) = xdg_config_home.filter(|p| p.is_absolute()) {
        return Some(x.join("amivuln/config.toml"));
    }
    home.map(|h| h.join(".config/amivuln/config.toml"))
}

/// Default cache directory.
#[must_use]
pub fn default_cache_dir(xdg_cache_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(x) = xdg_cache_home.filter(|p| p.is_absolute()) {
        return Some(x.join("amivuln"));
    }
    home.map(|h| h.join(".cache/amivuln"))
}

/// Loads the first configuration file found, or the defaults.
///
/// Returns the configuration and the file it came from.
///
/// # Errors
///
/// Fails when an explicit path is unreadable, or a found file is invalid,
/// unreadable or too large.
pub fn load(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
) -> Result<(Config, Option<PathBuf>), ConfigError> {
    let try_read = |path: &Path| -> Result<Config, ConfigError> {
        let meta =
            std::fs::metadata(path).map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
        if meta.len() > MAX_CONFIG_BYTES {
            return err(format!(
                "{} is larger than {MAX_CONFIG_BYTES} bytes",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
        Config::from_toml(&text).map_err(|e| ConfigError(format!("{}: {}", path.display(), e.0)))
    };
    if let Some(path) = explicit {
        return Ok((try_read(path)?, Some(path.to_path_buf())));
    }
    for path in candidates {
        if path.is_file() {
            return Ok((try_read(path)?, Some(path.clone())));
        }
    }
    Ok((Config::default(), None))
}

/// Loads and validates the ignore file.
///
/// `base` is the directory of the configuration file (or the working directory
/// when no file was read), so a relative `ignore_file` sits next to it.
///
/// # Errors
///
/// An error when the file exists but is invalid or has an expired entry.
/// A missing file is not an error (empty list).
pub fn load_ignore(
    cfg: &Config,
    config_dir: Option<&Path>,
    today: &str,
) -> Result<Vec<amivuln_core::IgnoreEntry>, String> {
    let Some(rel) = &cfg.ignore_file else {
        return Ok(Vec::new());
    };
    let path: PathBuf = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        config_dir.unwrap_or(Path::new(".")).join(rel)
    };
    let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(tr_args(
            "file.too_large",
            &[("path", &path.display()), ("limit", &MAX_CONFIG_BYTES)],
        ));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let entries =
        amivuln_core::parse_ignore(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    for e in &entries {
        if !e.active_on(today) {
            return Err(tr_args(
                "ignore.expired",
                &[
                    ("path", &path.display()),
                    ("id", &e.id),
                    ("date", &e.expires),
                ],
            ));
        }
    }
    Ok(entries)
}

/// The commented template written by `config init`.
pub const TEMPLATE: &str = "\
# amivuln configuration. Every key is optional; these are the defaults.
schema_version = 1
# Accepted findings, relative to this file; an expired entry is an error.
# ignore_file = \".amivuln-ignore.toml\"

[general]
offline = false
# cache_dir = \"~/.cache/amivuln\"
cache_ttl = \"6h\"        # a cached response younger than this is used without asking the network
stale_max_age = \"72h\"   # when the network fails, a response up to this old is still used (reported as stale)
timeout = \"10s\"           # per request, and to connect; an OSV query waits at least 45 s for its answer
exec_version_probe = false  # run `--version` on unowned files in a Landlock + seccomp sandbox

[output]
format = \"summary\"      # summary, detail, json, sarif, markdown, csv, prometheus, cyclonedx or openvex
color = \"auto\"          # auto, always or never (NO_COLOR is honored)

[policy]
fail_on = \"none\"        # none, low, medium, high, critical or kev
# fail_on_epss = 0.5
fail_on_incomplete = true
strict = false          # count findings without a distro statement

[notify]
# webhook = \"https://ntfy.sh/example-topic\"    # POSTed a compact summary
# bearer_file = \"/etc/amivuln/notify-token\"   # sent as Authorization: Bearer
on = \"violation\"                              # violation | incomplete | always

[network]
allow_insecure_http = false
retries = 2
# cooldown = \"30s\"   # breaker cooldown for a dead endpoint
# min_interval = \"100ms\"
# proxy = \"http://proxy.corp.example:3128\"   # default: HTTPS_PROXY / NO_PROXY
# ca_file = \"/etc/pki/ca-trust/source/anchors/corp.pem\"
# user_agent_suffix = \"team-sre\"

# A required source that fails makes the result incomplete (exit code 2).
[sources.distro]
enabled = true
required = true
# url = \"https://mirror.example/fedora/linux/updates\"
# fallback = [\"https://mirror2.example/fedora/linux/updates\"]
# On Gentoo the advisories are read from this directory (default: the host's
# Portage tree, /var/db/repos/gentoo/metadata/glsa).
# path = \"/var/db/repos/gentoo/metadata/glsa\"

[sources.kev]
enabled = true
required = false

[sources.epss]
enabled = true
required = false

# Go modules and Rust crates found inside files are judged by OSV.
[sources.osv]
enabled = true
required = true
# url = \"https://osv-mirror.example\"

# NVD 2.0, for products with no distro data (string heuristic targets).
# The optional API key raises the rate limit from 5 to 50 requests per 30 s;
# with --flatpak, hundreds of components are asked about. The key goes to
# services.nvd.nist.gov alone, never to a mirror named in url.
[sources.nvd]
enabled = true
required = false
# api_key_file = \"/etc/amivuln/nvd-api-key\"

# CVEs Alpine has not fixed: its security tracker (asked for each source
# package name), its secdb, and OSV by upstream repository and version.
[sources.alpine_unfixed]
enabled = true
required = true
# url = \"https://security.alpinelinux.org\"

# What the CVE's own record says of an upstream version, asked for the
# findings of a rebased RHEL-family package.
[sources.upstream_range]
enabled = true
required = false
# url = \"https://cveawg.mitre.org\"

# CVEs Red Hat has not fixed (RHEL, Rocky Linux and AlmaLinux 8 and 9; OSV
# lists fixed ones; Red Hat publishes no such file for 10). One
# 11 MB download, read again only when the cache expires. Nothing about the
# host is sent.
[sources.rhel_unpatched]
enabled = true
required = false
# url = \"https://security.access.redhat.com\"

# The module stream of each Rocky Linux module build, from Rocky's advisory
# service: one small request per advisory of a module package found. Only
# advisory ids are sent, nothing about the host.
[sources.rocky_modules]
enabled = true
required = true
# url = \"https://apollo.build.resf.org\"

# The module stream of each AlmaLinux 8 and 9 module build, from AlmaLinux's
# errata: one file of about 35 MB per release, read again only when the cache
# expires. Nothing about the host is sent.
[sources.alma_modules]
enabled = true
required = true
# url = \"https://errata.almalinux.org\"

# Rocky Linux's updateinfo, a second source of fixes beside OSV, which leaves
# some out: about 32 MB per release and architecture, read again only when the
# cache expires. Only the release and architecture are sent.
[sources.rocky_errata]
enabled = true
required = true
# url = \"https://apollo.build.resf.org\"

# Mitigations Red Hat publishes for a CVE (what to do while the fix is not
# installed). Off by default because it sends each CVE id found to
# access.redhat.com; --mitigations turns it on for one run.
[sources.mitigations]
enabled = false
required = false
# url = \"https://access.redhat.com\"
";

/// The `[network]` retry, cooldown and rate rules serde cannot express.
fn check_network(net: &Network) -> Result<(), ConfigError> {
    if net.retries > 10 {
        return err("network.retries must be at most 10");
    }
    if parse_duration(&net.cooldown).is_ok_and(|d| d.is_zero()) {
        return err("network.cooldown must not be zero");
    }
    if let Some(rate) = &net.min_interval
        && parse_duration(rate).is_ok_and(|d| d.is_zero())
    {
        return err("network.min_interval must not be zero");
    }
    Ok(())
}

/// The `[sources]` rules: mirrors follow the endpoint rules, and `required`
/// needs `enabled` (a required source that is disabled fails every scan).
fn check_sources(cfg: &Config) -> Result<(), ConfigError> {
    let https = |u: &str, what: &str, name: &str| -> Result<(), ConfigError> {
        if !(u.starts_with("https://")
            || (cfg.network.allow_insecure_http && u.starts_with("http://")))
        {
            return err(format!(
                "sources.{name}.{what} {:?} must be an https:// URL (or http:// with network.allow_insecure_http)",
                redact::url(u)
            ));
        }
        Ok(())
    };
    if !cfg.sources.distro.enabled && cfg.sources.distro.required {
        return err("sources.distro is required but disabled");
    }
    if let Some(u) = &cfg.sources.distro.url {
        https(u, "url", "distro")?;
    }
    for mirror in &cfg.sources.distro.fallback {
        https(mirror, "fallback", "distro")?;
    }
    for (name, source) in [
        (&"kev", &cfg.sources.kev),
        (&"epss", &cfg.sources.epss),
        (&"osv", &cfg.sources.osv),
        (&"rhel_unpatched", &cfg.sources.rhel_unpatched),
        (&"alpine_unfixed", &cfg.sources.alpine_unfixed),
        (&"upstream_range", &cfg.sources.upstream_range),
        (&"rocky_modules", &cfg.sources.rocky_modules),
        (&"alma_modules", &cfg.sources.alma_modules),
        (&"rocky_errata", &cfg.sources.rocky_errata),
    ] {
        let (name, source): (&str, &SourceCfg) = (*name, source);
        if !source.enabled && source.required {
            return err(format!(
                "sources.{name}: required requires enabled (a required source that is disabled would fail every scan)"
            ));
        }
        if let Some(u) = &source.url {
            https(u, "url", name)?;
        }
        for mirror in &source.fallback {
            https(mirror, "fallback", name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The optional keys have no default to record, but `config init` names them
    /// in commented lines. With every one of those lines uncommented the file
    /// must still load: a renamed or removed optional key fails here.
    #[test]
    fn every_optional_key_of_the_template_still_loads() {
        let mut uncommented = Vec::new();
        for line in TEMPLATE.lines() {
            let key_line = line.strip_prefix("# ").is_some_and(|rest| {
                rest.split_once(" = ").is_some_and(|(k, _)| {
                    !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                })
            });
            uncommented.push(if key_line {
                line[2..].to_owned()
            } else {
                line.to_owned()
            });
        }
        let text = uncommented.join("\n");
        let loaded = toml::from_str::<Config>(&text);
        assert!(loaded.is_ok(), "{loaded:?}\n{text}");
        let cfg = loaded.unwrap();
        assert!(cfg.general.cache_dir.is_some());
        assert!(cfg.sources.nvd.api_key_file.is_some());
        assert!(cfg.sources.distro.path.is_some());
        assert!(cfg.sources.mitigations.url.is_some());
        assert!(cfg.sources.rhel_unpatched.url.is_some());
        assert!(cfg.network.proxy.is_some());
    }

    /// The configuration keys are part of the 1.0 contract. The default
    /// configuration, with every key it has, is kept as a golden file: a key
    /// that disappears or changes its default shows up as a diff to review, and
    /// a key kept only in the golden file fails to load.
    #[test]
    fn the_configuration_keys_match_the_golden_file() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/golden/config-default.toml");
        let actual = Config::default().to_toml().unwrap();
        if std::env::var_os("AMIVULN_UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, &actual).unwrap();
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            expected, actual,
            "the configuration changed: its keys are a contract. Review the change; if it is \
             deliberate and additive, regenerate with AMIVULN_UPDATE_GOLDEN=1."
        );
        // And what was recorded still loads (unknown keys are refused).
        let loaded: Config = toml::from_str(&expected).unwrap();
        assert_eq!(loaded, Config::default());
    }

    #[test]
    fn a_source_that_sends_data_out_stays_off_when_only_its_url_is_set() {
        let cfg: Config =
            toml::from_str("[sources.mitigations]\nurl = \"https://mirror.example\"\n").unwrap();
        assert!(!cfg.sources.mitigations.enabled);
        assert_eq!(
            cfg.sources.mitigations.url.as_deref(),
            Some("https://mirror.example")
        );
        assert!(!Config::default().sources.mitigations.enabled);
        let on: Config = toml::from_str("[sources.mitigations]\nenabled = true\n").unwrap();
        assert!(on.sources.mitigations.enabled);
        // An unknown key is still refused.
        assert!(toml::from_str::<Config>("[sources.mitigations]\nfallback = []\n").is_err());
    }

    #[test]
    fn a_file_that_does_not_load_is_reported_without_its_values() {
        for (text, kept) in [
            // A misspelled key, a value of the wrong type, a key that does not
            // exist, a line left open and a file that is no configuration.
            (
                "[network]\nproxi = \"http://u:FAKE@proxy.example\"\n",
                "line 2, column 1: unknown field `proxi`",
            ),
            (
                "[sources.kev]\nfallback = \"https://u:FAKE@mirror.example/FAKE?t=FAKE\"\n",
                "https://<redacted>@mirror.example/<redacted>",
            ),
            ("[network]\nretries = \"FAKE\"\n", "line 2"),
            (
                "[sources.nvd]\napi_key = \"FAKE\"\n",
                "unknown field `api_key`",
            ),
            (
                "[notify]\nwebhook = \"https://hooks.example/FAKE\n",
                "line 2",
            ),
            ("FAKE-token-of-another-file\n", "line 1"),
            (
                "[network]\nproxy = \"http://a\"\nproxy = \"http://u:FAKE@b\"\n",
                "line 3",
            ),
        ] {
            let error = Config::from_toml(text).unwrap_err().0;
            assert!(!error.contains("FAKE"), "{text}: {error}");
            assert!(error.contains(kept), "{text}: {error}");
        }
    }

    #[test]
    fn a_refused_url_is_reported_without_its_secrets() {
        for table in [
            "[sources.distro]\nurl",
            "[sources.kev]\nurl",
            "[sources.osv]\nurl",
            "[sources.rhel_unpatched]\nurl",
        ] {
            let text = format!("{table} = \"http://u:FAKE@mirror.example/x?t=FAKE\"\n");
            let error = Config::from_toml(&text).unwrap_err().0;
            assert!(!error.contains("FAKE"), "{error}");
            assert!(
                error.contains("http://<redacted>@mirror.example/x?<redacted>"),
                "{error}"
            );
        }
        let text = "[sources.distro]\nfallback = [\"u:FAKE@mirror.example\"]\n";
        let error = Config::from_toml(text).unwrap_err().0;
        assert!(!error.contains("FAKE"), "{error}");
        assert!(error.contains("mirror.example"), "{error}");
    }

    #[test]
    fn defaults_are_valid_and_roundtrip() {
        let d = Config::default();
        d.validate().unwrap();
        let back = Config::from_toml(&d.to_toml().unwrap()).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn template_is_valid_and_equals_defaults() {
        assert_eq!(Config::from_toml(TEMPLATE).unwrap(), Config::default());
    }

    #[test]
    fn partial_files_fill_in_defaults() {
        let c = Config::from_toml("[policy]\nfail_on = \"high\"\n").unwrap();
        assert_eq!(c.policy.fail_on, "high");
        assert_eq!(c.general.cache_ttl, "6h");
    }

    #[test]
    fn unknown_keys_and_bad_values_are_rejected() {
        assert!(Config::from_toml("bogus = 1").is_err());
        assert!(Config::from_toml("[general]\ncache_tll = \"1h\"").is_err());
        assert!(Config::from_toml("[output]\nformat = \"xml\"").is_err());
        assert!(Config::from_toml("[policy]\nfail_on = \"urgent\"").is_err());
        assert!(Config::from_toml("[policy]\nfail_on_epss = 2.0").is_err());
        assert!(Config::from_toml("schema_version = 2").is_err());
        assert!(Config::from_toml("[general]\ncache_ttl = \"5y\"").is_err());
        assert!(
            Config::from_toml("[general]\ncache_ttl = \"2h\"\nstale_max_age = \"1h\"").is_err()
        );
        assert!(Config::from_toml("[sources.kev]\nurl = \"http://x\"").is_err());
        assert!(Config::from_toml("[sources.distro]\nenabled = false").is_err());
    }

    #[test]
    fn insecure_mirror_needs_an_explicit_opt_in() {
        let ok = "[network]\nallow_insecure_http = true\n[sources.kev]\nurl = \"http://mirror.internal/kev.json\"\n";
        assert!(Config::from_toml(ok).is_ok());
    }

    #[test]
    fn network_options_are_validated() {
        let ok = "[network]\nproxy = \"http://proxy.corp:3128\"\nca_file = \"/etc/corp.pem\"\nuser_agent_suffix = \"team-sre\"\n";
        assert!(Config::from_toml(ok).is_ok());
        for bad in [
            "[network]\nproxy = \"socks5://p:1080\"\n",
            "[network]\nproxy = \"proxy.corp:3128\"\n",
            "[network]\nuser_agent_suffix = \"\"\n",
            "[network]\nuser_agent_suffix = \"line\\nbreak\"\n",
            "[network]\nuser_agent_suffix = \"x\u{e9}\"\n",
        ] {
            assert!(Config::from_toml(bad).is_err(), "{bad:?}");
        }
        let long = format!("[network]\nuser_agent_suffix = \"{}\"\n", "a".repeat(65));
        assert!(Config::from_toml(&long).is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("6h").unwrap(), Duration::from_hours(6));
        assert_eq!(parse_duration("3d").unwrap(), Duration::from_hours(72));
        for bad in ["", "s", "0s", "10", "1w", "-5s", "1.5h"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn search_path_order_and_xdg() {
        let v = search_path(
            Path::new("/work"),
            Some(Path::new("/xdg")),
            Some(Path::new("/home/u")),
        );
        assert_eq!(
            v,
            [
                PathBuf::from("/work/.amivuln.toml"),
                "/xdg/amivuln/config.toml".into(),
                "/etc/amivuln/config.toml".into()
            ]
        );
        let v = search_path(Path::new("/work"), None, Some(Path::new("/home/u")));
        assert_eq!(v[1], PathBuf::from("/home/u/.config/amivuln/config.toml"));
        // A relative XDG value is ignored, as the spec requires.
        let v = search_path(
            Path::new("/work"),
            Some(Path::new("rel")),
            Some(Path::new("/home/u")),
        );
        assert_eq!(v[1], PathBuf::from("/home/u/.config/amivuln/config.toml"));
    }

    #[test]
    fn cache_dir_default() {
        assert_eq!(
            default_cache_dir(Some(Path::new("/c")), Some(Path::new("/h"))),
            Some("/c/amivuln".into())
        );
        assert_eq!(
            default_cache_dir(None, Some(Path::new("/h"))),
            Some("/h/.cache/amivuln".into())
        );
        assert_eq!(default_cache_dir(None, None), None);
    }

    #[test]
    fn load_prefers_explicit_then_first_found() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.toml");
        let b = dir.path().join("b.toml");
        std::fs::write(&a, "[policy]\nfail_on = \"low\"\n").unwrap();
        std::fs::write(&b, "[policy]\nfail_on = \"high\"\n").unwrap();
        let (c, from) = load(
            None,
            &[dir.path().join("missing.toml"), a.clone(), b.clone()],
        )
        .unwrap();
        assert_eq!((c.policy.fail_on.as_str(), from), ("low", Some(a.clone())));
        let (c, _) = load(Some(&b), &[a]).unwrap();
        assert_eq!(c.policy.fail_on, "high");
        let (c, from) = load(None, &[]).unwrap();
        assert_eq!((c, from), (Config::default(), None));
        let e = load(Some(&dir.path().join("nope.toml")), &[]).unwrap_err();
        assert!(e.0.contains("nope.toml"));
    }

    #[test]
    fn oversized_and_invalid_files_name_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.toml");
        std::fs::write(&big, vec![b'#'; 300 * 1024]).unwrap();
        assert!(load(Some(&big), &[]).unwrap_err().0.contains("larger than"));
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "[output]\nformat = \"xml\"\n").unwrap();
        assert!(load(Some(&bad), &[]).unwrap_err().0.contains("bad.toml"));
    }
}
