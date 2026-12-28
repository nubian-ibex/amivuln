// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end tests of the real binary against a mock server. No test touches
//! the network: every source URL points at wiremock through a config file.
//!
//! The binary reads the real clock and a release past its support is incomplete
//! (ADR-0022), so a run whose result matters names a release newer than every
//! date amivuln has (`fedora:99`, `debian:99`) or one that has already ended.
//! A test that needs a release with a date passes the clock to the program.

// Test helpers sit outside `#[test]` functions, where the workspace's
// allow-unwrap-in-tests setting does not reach; unwrapping is the intended
// failure mode of a test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use assert_cmd::Command;
use wiremock::matchers::{body_string_contains, header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const UPDATEINFO_ZST: &[u8] =
    include_bytes!("../../../tests/fixtures/http/fedora-updateinfo/2026-11-07/updateinfo.xml.zst");
const ARCH_JSON: &[u8] =
    include_bytes!("../../../tests/fixtures/http/arch-tracker/2026-11-07/all.json");
const KEV_JSON: &[u8] = include_bytes!(
    "../../../tests/fixtures/http/kev/2026-11-08/known_exploited_vulnerabilities.json"
);
const EPSS_JSON: &[u8] = include_bytes!("../../../tests/fixtures/http/epss/2026-11-08/epss.json");

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// An `other.xml` without packages, so the changelogs add nothing.
const OTHER_ZST: &[u8] =
    include_bytes!("../../../tests/fixtures/http/fedora-other/2026-12-28/empty.xml.zst");

fn repomd_with(sum: &str, name: &str) -> String {
    format!(
        r#"<repomd><data type="updateinfo"><checksum type="sha256">{sum}</checksum><location href="repodata/{name}"/></data><data type="other"><checksum type="sha256">{other}</checksum><location href="repodata/x-other.xml.zst"/></data></repomd>"#,
        other = sha256_hex(OTHER_ZST)
    )
}

fn fixture_sum() -> String {
    sha256_hex(UPDATEINFO_ZST)
}

fn fixture_name() -> String {
    format!("{}-updateinfo.xml.zst", sha256_hex(UPDATEINFO_ZST))
}

fn repomd() -> String {
    repomd_with(&fixture_sum(), &fixture_name())
}

async fn mount_fedora(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/updates/99/Everything/[^/]+/repodata/x-other\.xml\.zst$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(OTHER_ZST))
        .mount(server)
        .await;
    let name = fixture_name();
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/updates/99/Everything/[^/]+/repodata/repomd\.xml$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(repomd()))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            r"^/updates/99/Everything/[^/]+/repodata/{name}$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(UPDATEINFO_ZST))
        .mount(server)
        .await;
}

async fn mount_fedora_with_wrong_checksum(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/updates/99/Everything/[^/]+/repodata/repomd\.xml$",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(repomd_with(&"0".repeat(64), "x-updateinfo.xml.zst")),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/updates/99/Everything/[^/]+/repodata/[^/]+-updateinfo\.xml\.zst$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(UPDATEINFO_ZST))
        .mount(server)
        .await;
}

async fn mount_enrichment(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/kev.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(KEV_JSON))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/epss"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(EPSS_JSON))
        .mount(server)
        .await;
}

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new(server_uri: &str, distro_url: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.distro]\nurl = \"{server_uri}{distro_url}\"\n\
             [sources.kev]\nurl = \"{server_uri}/kev.json\"\n\
             [sources.epss]\nurl = \"{server_uri}/epss\"\n\
             [sources.osv]\nurl = \"{server_uri}/osv\"\n\
             [sources.alpine_unfixed]\nurl = \"{server_uri}/alpine\"\nrequired = true\n"
        );
        std::fs::write(dir.path().join("config.toml"), cfg).unwrap();
        Self { dir }
    }

    fn cmd(&self) -> Command {
        self.cmd_opts(true)
    }

    /// `with_config = false` drops the built-in config so a test can pass its own.
    fn cmd_opts(&self, with_config: bool) -> Command {
        let mut c = Command::cargo_bin("amivuln").unwrap();
        c.env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CACHE_HOME", self.dir.path().join("cache"))
            .env("PATH", "/nonexistent");
        if with_config {
            c.args(["--config"])
                .arg(self.dir.path().join("config.toml"));
        }
        c
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// Runs the blocking binary without stalling the mock server.
async fn run(mut cmd: Command, args: Vec<&'static str>) -> std::process::Output {
    cmd.args(args);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn json(o: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", stdout(o)))
}

#[tokio::test(flavor = "multi_thread")]
async fn fedora_pending_update_is_reported_as_json_with_exit_zero_by_default() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["complete"], true);
    assert_eq!(v["host"]["os_id"], "fedora");
    let t = &v["targets"][0];
    assert_eq!(t["findings"][0]["id"], "CVE-2026-28356");
    assert_eq!(t["findings"][0]["distro_status"]["state"], "affected");
    assert_eq!(
        t["findings"][0]["distro_status"]["fixed_in"],
        "1.3.1-1.fc43"
    );
    assert_eq!(t["package"]["provenance"], "user_input");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fail_on_turns_findings_into_exit_one_and_a_fixed_version_is_clean() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let bad = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "high",
            "--color",
            "never",
        ],
    )
    .await;
    assert_eq!(bad.status.code(), Some(1));
    let text = stdout(&bad);
    assert!(text.contains("HIGH 1"), "{text}");
    assert!(
        text.contains("Fixed in: 1.3.1-1.fc43  (dnf upgrade python3-multipart)"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'));

    let good = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.1-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "low",
        ],
    )
    .await;
    assert_eq!(good.status.code(), Some(0), "{}", stdout(&good));
}

#[tokio::test(flavor = "multi_thread")]
async fn arch_tracker_flow() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/arch.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ARCH_JSON))
        .mount(&server)
        .await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/arch.json");
    let out = run(
        sb.cmd(),
        vec![
            "djvulibre@3.5.28-6",
            "--distro",
            "arch",
            "-f",
            "json",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2025-53367");
    assert_eq!(
        v["targets"][0]["findings"][0]["distro_status"]["fixed_in"],
        "3.5.30-1"
    );
    assert_eq!(v["sources"][0]["id"], "arch-tracker");

    let fixed = run(
        sb.cmd(),
        vec!["djvulibre@3.5.30-1", "--distro", "arch", "--fail-on", "low"],
    )
    .await;
    assert_eq!(fixed.status.code(), Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_required_source_is_incomplete_exit_two_never_a_clean_scan() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    let v = json(&out);
    assert_eq!(v["complete"], false);
    assert_eq!(v["sources"][0]["status"], "failed");

    let text = run(
        sb.cmd(),
        vec!["python3-multipart@0:1.3.0-1.fc43", "--distro", "fedora:99"],
    )
    .await;
    assert_eq!(text.status.code(), Some(2));
    assert!(stdout(&text).contains("INCOMPLETE"), "{}", stdout(&text));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mirror_serving_bytes_that_do_not_match_repomd_is_rejected() {
    let server = MockServer::start().await;
    mount_fedora_with_wrong_checksum(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    let v = json(&out);
    assert_eq!(v["complete"], false);
    assert!(
        v["sources"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("checksum")
    );
    assert!(v["targets"][0]["findings"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_uses_the_cache_and_fails_closed_without_one() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");

    let cold = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--offline",
        ],
    )
    .await;
    assert_eq!(
        cold.status.code(),
        Some(2),
        "offline without a cache must be incomplete"
    );

    let warm = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(warm.status.code(), Some(0));
    server.reset().await;

    let offline = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--offline",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(
        offline.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(
        json(&offline)["targets"][0]["findings"][0]["id"],
        "CVE-2026-28356"
    );
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_package_data_leaves_the_host() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let mut forbidden = vec![sb.path().display().to_string()];
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        forbidden.push(h.trim().to_owned());
    }
    if let Ok(u) = std::env::var("USER") {
        forbidden.push(u);
    }
    forbidden.retain(|s| s.len() >= 3 && s != "localhost");
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(requests.len() >= 3);
    for r in requests {
        let wire = format!("{} {:?}", r.url, r.headers);
        for f in &forbidden {
            assert!(!wire.contains(f), "request leaks {f:?}: {wire}");
        }
        assert!(r.headers.get("cookie").is_none() && r.headers.get("authorization").is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_input_is_a_usage_or_resolution_error_with_a_clear_message() {
    let sb = Sandbox::new("http://127.0.0.1:9", "/updates");
    let cases: Vec<(Vec<&'static str>, i32, &str)> = vec![
        (vec!["--distro", "fedora:99"], 64, "no target given"),
        (
            vec!["x", "--distro", "fedora:99", "--format", "xml"],
            64,
            "invalid --format",
        ),
        (
            vec!["x", "--distro", "fedora:99", "--fail-on", "urgent"],
            64,
            "invalid --fail-on",
        ),
        (
            vec!["x", "--distro", "fedora:99", "--fail-on-epss", "2"],
            64,
            "between 0.0 and 1.0",
        ),
        (vec!["x", "--distro", "debian"], 64, "unsupported --distro"),
        (vec!["--bogus"], 64, "unexpected argument"),
        (
            vec!["nginx.service", "--distro", "fedora:99", "--offline"],
            3,
            "unresolved nginx.service",
        ),
        (
            vec!["pkg:deb/debian/x@1", "--offline", "--distro", "fedora:99"],
            3,
            "does not match --distro fedora:99",
        ),
        (
            vec!["a b@1", "--distro", "fedora:99", "--offline"],
            3,
            "invalid package name",
        ),
    ];
    for (args, code, needle) in cases {
        let out = run(sb.cmd(), args.clone()).await;
        let all = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(code), "{args:?}: {all}");
        assert!(
            all.contains(needle),
            "{args:?} should mention {needle:?}: {all}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ignore_file_suppresses_and_an_expired_one_fails_the_run() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let inv = sb.path().join("inv.txt");
    std::fs::write(&inv, "python3-multipart@0:1.3.0-1.fc43\n").unwrap();

    // A valid entry suppresses the finding: exit 0 with the reason shown.
    let inv_leak: &'static str = Box::leak(inv.display().to_string().into_boxed_str());
    let good = sb.path().join("good.toml");
    // The mock sources too: this configuration replaces the sandbox's.
    let sources = std::fs::read_to_string(sb.path().join("config.toml")).unwrap();
    std::fs::write(&good, format!("ignore_file = \"ignore.toml\"\n{sources}")).unwrap();
    std::fs::write(
        sb.path().join("ignore.toml"),
        "[[ignore]]\nid = \"CVE-2026-28356\"\nreason = \"accepted (INFRA-42)\"\nowner = \"sre@example.com\"\nexpires = \"2099-12-31\"\n",
    )
    .unwrap();
    let cfg_leak: &'static str = Box::leak(good.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_leak,
            "--fail-on",
            "high",
            "--color",
            "never",
            "--format",
            "detail",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv_leak,
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout(&out).contains("accepted (INFRA-42)") || stdout(&out).contains("1 accepted"),
        "suppression must be visible: {}",
        stdout(&out)
    );

    // Without the ignore file the same run fails at HIGH severity.
    let bare = run(
        sb.cmd(),
        vec![
            "--fail-on",
            "high",
            "--color",
            "never",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv_leak,
        ],
    )
    .await;
    assert_eq!(bare.status.code(), Some(1));

    // An expired entry is a configuration error (usage), not a silent pass.
    let bad = sb.path().join("bad.toml");
    std::fs::write(&bad, "ignore_file = \"ignore.toml\"\n").unwrap();
    std::fs::write(
        sb.path().join("ignore.toml"),
        "[[ignore]]\nid = \"CVE-2026-28356\"\nreason = \"x\"\nowner = \"a@b\"\nexpires = \"2020-01-01\"\n",
    )
    .unwrap();
    let cfg_bad: &'static str = Box::leak(bad.display().to_string().into_boxed_str());
    let out = run(sb.cmd_opts(false), vec!["--config", cfg_bad, "nginx@1.0-1"]).await;
    assert_eq!(out.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&out.stderr).contains("expired on"));
}

#[tokio::test(flavor = "multi_thread")]
async fn sarif_markdown_and_csv_output() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");

    let sarif = run(
        sb.cmd(),
        vec![
            "-f",
            "sarif",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(sarif.status.code(), Some(0));
    let v = json(&sarif);
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["runs"][0]["results"][0]["ruleId"], "CVE-2026-28356");
    assert_eq!(v["runs"][0]["results"][0]["level"], "error");

    let md = run(
        sb.cmd(),
        vec![
            "-f",
            "markdown",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(md.status.code(), Some(0));
    let text = stdout(&md);
    assert!(
        text.contains("## python3-multipart 1.3.0-1.fc43 (fedora)"),
        "{text}"
    );
    assert!(text.contains("| CVE-2026-28356 | high | affected | 1.3.1-1.fc43 |"));

    let csv = run(
        sb.cmd(),
        vec![
            "-f",
            "csv",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(csv.status.code(), Some(0));
    let text = stdout(&csv);
    assert!(text.starts_with("package,version,ecosystem,id,severity,state,fixed_in,kev,epss"));
    assert!(
        text.contains(
            "\"python3-multipart\",\"1.3.0-1.fc43\",\"fedora\",\"CVE-2026-28356\",high,affected,\"1.3.1-1.fc43\",",
        ),
        "{text}"
    );

    let prom = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "prometheus",
        ],
    )
    .await;
    assert_eq!(prom.status.code(), Some(0));
    let text = stdout(&prom);
    assert!(
        text.contains("amivuln_findings{severity=\"high\",kev=\"false\"} 1"),
        "{text}"
    );
    assert!(text.contains("amivuln_run_complete 1"), "{text}");
    assert!(!text.contains("python3-multipart"), "{text}");

    let bad = run(sb.cmd(), vec!["-f", "xml", "nginx@1.0-1"]).await;
    assert_eq!(bad.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("prometheus, cyclonedx or openvex"));
}

/// The messages follow the locale; the formats other programs read do not.
#[tokio::test(flavor = "multi_thread")]
async fn messages_follow_the_locale_and_machine_formats_do_not() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let target = "python3-multipart@0:1.3.0-1.fc43";
    let ask = |format: &'static str| vec!["-f", format, target, "--distro", "fedora:99"];

    let mut portuguese = sb.cmd();
    portuguese.env("LC_ALL", "pt_BR.UTF-8");
    let pt = run(portuguese, ask("detail")).await;
    let text = stdout(&pt);
    assert!(text.contains("Corrigido em:"), "{text}");
    assert!(text.contains("resultado: completo"), "{text}");
    assert!(text.contains("Afetados:"), "{text}");
    assert!(!text.contains("result: complete"), "{text}");

    // LANG is used when LC_ALL is not set; C and unknown languages are English.
    let mut lang = sb.cmd();
    lang.env("LANG", "pt_BR.UTF-8");
    assert!(stdout(&run(lang, ask("summary")).await).contains("resultado: completo"));
    let mut posix = sb.cmd();
    posix.env("LC_ALL", "C").env("LANG", "pt_BR.UTF-8");
    assert!(stdout(&run(posix, ask("summary")).await).contains("result: complete"));

    // JSON, SARIF and the other machine formats are identical in every locale.
    for format in ["json", "sarif", "csv", "prometheus", "cyclonedx", "openvex"] {
        let mut a = sb.cmd();
        a.env("LC_ALL", "pt_BR.UTF-8");
        let mut b = sb.cmd();
        b.env("LC_ALL", "C");
        let (in_pt, in_en) = (run(a, ask(format)).await, run(b, ask(format)).await);
        let strip = |o: &std::process::Output| {
            // The generation time differs between two runs; nothing else may.
            stdout(o)
                .lines()
                .filter(|l| {
                    [
                        "generated_at",
                        "timestamp",
                        "last_run",
                        "age_s",
                        "age_seconds",
                    ]
                    .iter()
                    .all(|word| !l.contains(word))
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            strip(&in_pt),
            strip(&in_en),
            "{format} depends on the locale"
        );
    }

    // A usage error is translated too; the exit code is not.
    let mut bad = sb.cmd();
    bad.env("LC_ALL", "pt_BR.UTF-8");
    let failed = run(
        bad,
        vec![
            "--packages-from",
            "/nonexistent/list.txt",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(failed.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&failed.stderr).starts_with("erro:"));
}

/// The `--help` text follows the locale, for the command and its subcommands,
/// and stays English for `C` and for languages without a catalog.
#[tokio::test(flavor = "multi_thread")]
async fn help_follows_the_locale() {
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let help = |locale: &'static str, args: Vec<&'static str>| {
        let mut c = sb.cmd_opts(false);
        c.env("LC_ALL", locale);
        async move { stdout(&run(c, args).await) }
    };

    let pt = help("pt_BR.UTF-8", vec!["--help"]).await;
    assert!(pt.contains("Uso: amivuln"), "{pt}");
    assert!(pt.contains("Opções:"), "{pt}");
    assert!(pt.contains("CÓDIGOS DE SAÍDA:"), "{pt}");
    assert!(
        pt.contains("--fail-on"),
        "option names are not translated: {pt}"
    );
    assert!(!pt.contains("Usage:"), "{pt}");

    let sub = help("pt_BR.UTF-8", vec!["db", "pull", "--help"]).await;
    assert!(
        sub.contains("Instala mesmo que o arquivo seja mais antigo"),
        "{sub}"
    );
    assert!(sub.contains("Mostra a ajuda"), "{sub}");

    // The messages of the options are translated too; the exit code is not.
    let mut bad = sb.cmd_opts(false);
    bad.env("LC_ALL", "pt_BR.UTF-8");
    let failed = run(bad, vec!["check", "--color", "red", "nginx"]).await;
    assert_eq!(failed.status.code(), Some(64));
    let message = String::from_utf8_lossy(&failed.stderr).into_owned();
    assert!(
        message.starts_with("erro: valor inválido de --color"),
        "{message}"
    );

    for locale in ["C", "de_DE.UTF-8"] {
        let en = help(locale, vec!["--help"]).await;
        assert!(en.contains("Usage: amivuln"), "{locale}: {en}");
        assert!(en.contains("EXIT CODES:"), "{locale}: {en}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cyclonedx_and_openvex_state_what_the_distribution_says() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let args =
        |format: &'static str, pkg: &'static str| vec!["-f", format, pkg, "--distro", "fedora:99"];

    // 1.3.0 is below the fix: affected, with the update to move to.
    let bom = run(
        sb.cmd(),
        args("cyclonedx", "python3-multipart@0:1.3.0-1.fc43"),
    )
    .await;
    assert_eq!(
        bom.status.code(),
        Some(0),
        "formats do not set the exit code"
    );
    let b = json(&bom);
    assert_eq!(b["bomFormat"], "CycloneDX");
    assert_eq!(b["specVersion"], "1.6");
    assert_eq!(b["components"][0]["name"], "python3-multipart");
    assert_eq!(b["metadata"]["properties"][0]["value"], "true");
    let v = &b["vulnerabilities"][0];
    assert_eq!(v["id"], "CVE-2026-28356");
    assert_eq!(v["analysis"]["state"], "exploitable");
    assert_eq!(v["analysis"]["response"][0], "update");
    assert_eq!(v["affects"][0]["ref"], b["components"][0]["bom-ref"]);

    // 1.3.1 carries the fix. It is not a finding (JSON stays empty), but the
    // VEX states it: that statement is what lets a scanner drop the match.
    let fixed = "python3-multipart@0:1.3.1-1.fc43";
    let plain = run(sb.cmd(), args("json", fixed)).await;
    assert_eq!(
        json(&plain)["targets"][0]["findings"],
        serde_json::json!([])
    );
    let vex = run(sb.cmd(), args("openvex", fixed)).await;
    let x = json(&vex);
    assert_eq!(x["@context"], "https://openvex.dev/ns/v0.2.0");
    let st = &x["statements"][0];
    assert_eq!(st["vulnerability"]["name"], "CVE-2026-28356");
    assert_eq!(st["status"], "fixed");
    assert!(
        st["products"][0]["@id"]
            .as_str()
            .unwrap()
            .starts_with("pkg:rpm/fedora/python3-multipart@1.3.1-1.fc43")
    );
    let bom_fixed = run(sb.cmd(), args("cyclonedx", fixed)).await;
    assert_eq!(
        json(&bom_fixed)["vulnerabilities"][0]["analysis"]["state"],
        "resolved"
    );

    // The same run renders the same bytes, down to the document id.
    let again = run(sb.cmd(), args("openvex", fixed)).await;
    assert_eq!(x["@id"], json(&again)["@id"]);
    assert_eq!(x["statements"], json(&again)["statements"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn vex_not_affected_statement_overrides_the_verdict() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let vex = sb.path().join("vex.json");
    std::fs::write(
        &vex,
        r#"{"author":"Vendor Security Team","statements":[{"status":"not_affected","vulnerability_id":"CVE-2026-28356","justification":"vulnerable code not in this build","products":[{"@id":"pkg:rpm/fedora/python3-multipart@1.3.0-1.fc43"}]}]}"#,
    )
    .unwrap();
    let vex_leak: &'static str = Box::leak(vex.display().to_string().into_boxed_str());

    let out = run(
        sb.cmd(),
        vec![
            "--vex",
            vex_leak,
            "--fail-on",
            "high",
            "-f",
            "json",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let v = json(&out);
    let f = &v["targets"][0]["findings"][0];
    assert_eq!(f["distro_status"]["state"], "not_affected");
    assert!(
        f["distro_status"]["fixed_in"]
            .as_str()
            .unwrap_or("")
            .contains("VEX by Vendor Security Team"),
        "{f}"
    );

    // Without the VEX file the same run fails at HIGH.
    let bare = run(
        sb.cmd(),
        vec![
            "--fail-on",
            "high",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(bare.status.code(), Some(1));

    // A malformed VEX file is a usage error.
    let bad = sb.path().join("bad.json");
    std::fs::write(&bad, "[").unwrap();
    let bad_leak: &'static str = Box::leak(bad.display().to_string().into_boxed_str());
    let out = run(sb.cmd(), vec!["--vex", bad_leak, "nginx@1.0-1"]).await;
    assert_eq!(out.status.code(), Some(64));
}

#[tokio::test(flavor = "multi_thread")]
async fn baseline_only_new_findings_violate_the_policy() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let inv = sb.path().join("inv.txt");
    std::fs::write(&inv, "python3-multipart@0:1.3.0-1.fc43\n").unwrap();
    let inv_leak: &'static str = Box::leak(inv.display().to_string().into_boxed_str());

    // Produce the first report: exit 1 at HIGH.
    let first = run(
        sb.cmd(),
        vec![
            "-f",
            "json",
            "--fail-on",
            "high",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv_leak,
        ],
    )
    .await;
    assert_eq!(
        first.status.code(),
        Some(1),
        "first: {} | stderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let _ = serde_json::from_slice::<serde_json::Value>(&first.stdout)
        .unwrap()["targets"][0]["findings"].as_array().unwrap().len();
    let baseline = sb.path().join("baseline.json");
    std::fs::write(&baseline, &first.stdout).unwrap();
    let bl_leak: &'static str = Box::leak(baseline.display().to_string().into_boxed_str());

    // The same scan against the baseline: no new findings, exit 0.
    let same = run(
        sb.cmd(),
        vec![
            "--baseline",
            bl_leak,
            "--fail-on",
            "high",
            "--color",
            "never",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv_leak,
        ],
    )
    .await;
    assert_eq!(
        same.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );

    // A broken or foreign baseline is a usage error.
    let junk = sb.path().join("junk.json");
    std::fs::write(&junk, "not json").unwrap();
    let junk_leak: &'static str = Box::leak(junk.display().to_string().into_boxed_str());
    let out = run(sb.cmd(), vec!["--baseline", junk_leak, "nginx@1.0-1"]).await;
    assert_eq!(out.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&out.stderr).contains("baseline is not valid"));
}

#[test]
fn help_version_completions_and_config_commands() {
    let dir = tempfile::tempdir().unwrap();
    let base = |args: &[&str]| {
        let mut c = Command::cargo_bin("amivuln").unwrap();
        c.env_clear()
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("cfg"))
            .args(args);
        c
    };
    let help = base(&["--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&help.stdout).into_owned();
    assert_eq!(help.status.code(), Some(0));
    for needle in [
        "EXAMPLES",
        "EXIT CODES",
        "--fail-on",
        "--all",
        "completions",
    ] {
        assert!(text.contains(needle), "help lacks {needle}");
    }
    let v = base(&["version", "--json"]).output().unwrap();
    assert!(String::from_utf8_lossy(&v.stdout).contains("\"schema_version\":1"));
    let c = base(&["completions", "bash"]).output().unwrap();
    assert!(String::from_utf8_lossy(&c.stdout).contains("amivuln"));

    let init = base(&["config", "init"]).output().unwrap();
    assert_eq!(init.status.code(), Some(0));
    let file = dir.path().join("cfg/amivuln/config.toml");
    assert!(file.is_file());
    assert_eq!(
        base(&["config", "init"]).output().unwrap().status.code(),
        Some(64),
        "must not overwrite"
    );
    let show = base(&["config", "show"]).output().unwrap();
    assert!(String::from_utf8_lossy(&show.stdout).contains("fail_on = \"none\""));
    assert_eq!(
        base(&["config", "validate"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    std::fs::write(&file, "[policy]\nfail_on = \"urgent\"\n").unwrap();
    let bad = base(&["config", "validate"]).output().unwrap();
    assert_eq!(bad.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("config.toml"));
}

#[test]
fn cache_commands_work_on_an_empty_cache() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", dir.path())
            .env("XDG_CACHE_HOME", dir.path().join("c"))
            .args(args)
            .output()
            .unwrap()
    };
    let info = run(&["cache", "info"]);
    assert_eq!(info.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&info.stdout).contains("entries: 0"));
    assert_eq!(run(&["cache", "clear"]).status.code(), Some(0));
}

/// A sandbox plus an inventory file, as the leaked path the helpers need.
async fn inventory_sandbox() -> (MockServer, Sandbox, &'static str) {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let inventory = sb.path().join("inventory.txt");
    std::fs::write(
        &inventory,
        "# exported from another host\n\
         python3-multipart@(none):1.3.0-1.fc43\n\
         python3-wheel@0.45.1-20.fc43\n\
         bash@5.3.9-3.fc43\n\n",
    )
    .unwrap();
    let inv: &'static str = Box::leak(inventory.display().to_string().into_boxed_str());
    (server, sb, inv)
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_ranks_updates_from_an_inventory() {
    let (_server, sb, inv) = inventory_sandbox().await;
    let out = run(
        sb.cmd(),
        vec![
            "--format",
            "json",
            "pending",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv,
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    assert_eq!(v["kind"], "pending");
    assert_eq!(v["summary"]["updates"], 2);
    let names: Vec<&str> = v["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["package"]["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"python3-multipart") && names.contains(&"python3-wheel"),
        "{names:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cve_reports_affected_known_and_unknown() {
    let (_server, sb, inv) = inventory_sandbox().await;
    let hit = run(
        sb.cmd(),
        vec![
            "-f",
            "json",
            "cve",
            "CVE-2026-28356",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv,
        ],
    )
    .await;
    assert_eq!(hit.status.code(), Some(1));
    let v = json(&hit);
    assert_eq!(v["answers"][0]["state"], "affected");
    assert_eq!(
        v["answers"][0]["packages"][0]["package"]["name"],
        "python3-multipart"
    );

    let unknown = run(
        sb.cmd(),
        vec![
            "--color",
            "never",
            "cve",
            "CVE-2026-99999",
            "--distro",
            "fedora:99",
            "--packages-from",
            inv,
        ],
    )
    .await;
    assert_eq!(unknown.status.code(), Some(0));
    assert!(
        stdout(&unknown).contains("not a statement that this host is safe"),
        "{}",
        stdout(&unknown)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn check_accepts_an_inventory_and_scores_it_and_bad_input_is_rejected() {
    let (_server, sb, inv) = inventory_sandbox().await;
    let chk = run(
        sb.cmd(),
        vec![
            "--distro",
            "fedora:99",
            "--packages-from",
            inv,
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(chk.status.code(), Some(0));
    let v = json(&chk);
    assert_eq!(v["targets"].as_array().unwrap().len(), 3);
    assert!(v["score"]["grade"].is_string());

    let bad = run(sb.cmd(), vec!["cve", "CVE-12", "--distro", "fedora:99"]).await;
    assert_eq!(bad.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("not a CVE id"));
    let none = run(sb.cmd(), vec!["cve", "--distro", "fedora:99"]).await;
    assert_eq!(none.status.code(), Some(64));
    let missing = run(
        sb.cmd(),
        vec![
            "pending",
            "--distro",
            "fedora:99",
            "--packages-from",
            "/nonexistent/inv.txt",
        ],
    )
    .await;
    assert_eq!(missing.status.code(), Some(64));
}

#[test]
fn restart_reads_proc_without_a_package_manager_and_emits_valid_json() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::cargo_bin("amivuln")
        .unwrap()
        .env_clear()
        .env("HOME", dir.path())
        .args(["restart", "-f", "json"])
        .output()
        .unwrap();
    let v = json(&out);
    assert_eq!(v["kind"], "restart");
    assert!(v["inspected"].as_u64().unwrap() >= 1);
    // Without root some processes cannot be read: that is not "complete".
    let complete = v["unreadable"] == 0;
    assert_eq!(v["complete"], complete, "{v}");
    // 1 when something runs a replaced file (a CI runner may have just been
    // updated); else 0 only when every process was inspected, 3 when not.
    let expected = match (v["items"].as_array().unwrap().is_empty(), complete) {
        (false, _) => 1,
        (true, true) => 0,
        (true, false) => 3,
    };
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_code_precedence_is_unresolved_over_violation_over_success() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let common = ["--distro", "fedora:99", "-f", "json"];
    let affected = "python3-multipart@0:1.3.0-1.fc43";

    // 0: findings below the (absent) threshold, 1: a violation.
    let ok = run(sb.cmd(), [vec![affected], common.to_vec()].concat()).await;
    assert_eq!(ok.status.code(), Some(0));
    let hit = run(
        sb.cmd(),
        [vec![affected, "--fail-on", "high"], common.to_vec()].concat(),
    )
    .await;
    assert_eq!(hit.status.code(), Some(1));

    // 3 beats 1: the same violation plus a target that cannot be resolved.
    let both = run(
        sb.cmd(),
        [
            vec![affected, "a b@1", "--fail-on", "high"],
            common.to_vec(),
        ]
        .concat(),
    )
    .await;
    assert_eq!(
        both.status.code(),
        Some(3),
        "{}{}",
        stdout(&both),
        String::from_utf8_lossy(&both.stderr)
    );

    // 64 beats everything: a bad --fail-on value is a usage error.
    let usage = run(
        sb.cmd(),
        [vec![affected, "--fail-on", "bogus"], common.to_vec()].concat(),
    )
    .await;
    assert_eq!(usage.status.code(), Some(64));
}

#[tokio::test(flavor = "multi_thread")]
async fn output_writes_atomically_and_keeps_the_old_file_on_a_usage_error() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let file = sb.path().join("amivuln.prom");
    let file_arg: &'static str = Box::leak(file.display().to_string().into_boxed_str());

    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "prometheus",
            "--output",
            file_arg,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "stdout must stay empty with --output"
    );
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("amivuln_run_complete 1"), "{written}");
    assert!(!sb.path().join(".amivuln.prom.tmp").exists());

    // A usage error produces no output and must not clobber the good file.
    let bad = run(
        sb.cmd(),
        vec![
            "x@1",
            "-f",
            "bogus",
            "--distro",
            "fedora:99",
            "--output",
            file_arg,
        ],
    )
    .await;
    assert_eq!(bad.status.code(), Some(64));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_ca_file_is_a_usage_error() {
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("ca.toml");
    std::fs::write(&cfg, "[network]\nca_file = \"/nonexistent/corp.pem\"\n").unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&out.stderr).contains("network.ca_file"));
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_serves_a_check_over_stdio() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_target","arguments":{"targets":["python3-multipart@0:1.3.0-1.fc43"],"distro":"fedora:99"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_target","arguments":{"targets":["--output=/tmp/x"]}}}"#,
    ]
    .join("\n");
    let mut cmd = sb.cmd();
    cmd.arg("mcp").write_stdin(input);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3, "{replies:?}");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "amivuln");
    assert_eq!(replies[1]["result"]["isError"], false, "{}", replies[1]);
    let report: serde_json::Value =
        serde_json::from_str(replies[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(report["complete"], true);
    assert_eq!(report["targets"][0]["summary"]["high"], 1);
    assert_eq!(
        replies[2]["error"]["code"], -32602,
        "option injection must be refused"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sbom_input_checks_os_packages_and_lists_the_rest() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let sbom = sb.path().join("bom.cdx.json");
    std::fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
            {"type":"library","name":"python3-multipart","purl":"pkg:rpm/fedora/python3-multipart@0:1.3.0-1.fc43"},
            {"type":"library","name":"left-pad","purl":"pkg:npm/left-pad@1.3.0",
             "components":[{"type":"library","name":"inner","purl":"pkg:npm/inner@1.0.0"}]},
            {"type":"file","name":"no purl here"}
        ]}"#,
    )
    .unwrap();
    let sbom_arg: &'static str = Box::leak(sbom.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd(),
        vec![
            "--sbom",
            sbom_arg,
            "--distro",
            "fedora:99",
            "-f",
            "json",
            "--fail-on",
            "high",
        ],
    )
    .await;
    // 3 (unresolved) outranks 1 (policy violation).
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    assert_eq!(v["targets"][0]["summary"]["high"], 1);
    let unresolved: Vec<&str> = v["unresolved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["input"].as_str().unwrap())
        .collect();
    assert_eq!(unresolved, ["sbom:pkg:npm", "sbom:no-purl"], "{v}");
    assert!(
        v["unresolved"][0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("2 component")
    );

    let junk = sb.path().join("junk.json");
    std::fs::write(&junk, r#"{"bomFormat":"SPDX"}"#).unwrap();
    let junk_arg: &'static str = Box::leak(junk.display().to_string().into_boxed_str());
    let bad = run(sb.cmd(), vec!["--sbom", junk_arg, "--distro", "fedora:99"]).await;
    assert_eq!(bad.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("not a CycloneDX"));
}

/// Regression: the webhook client ignored the `[network]` settings, so behind
/// a proxy or with a company CA the scan worked and the alert never left.
#[tokio::test(flavor = "multi_thread")]
async fn the_webhook_uses_the_network_settings_of_the_scan() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let hook = MockServer::start().await;
    let ua = format!("amivuln/{} team-sre", env!("CARGO_PKG_VERSION"));
    Mock::given(method("POST"))
        .and(header("user-agent", ua.as_str()))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&hook)
        .await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("notify-ua.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\nuser_agent_suffix = \"team-sre\"\n\
             [sources.distro]\nurl = \"{}/updates\"\n\
             [sources.kev]\nurl = \"{}/kev.json\"\n\
             [sources.epss]\nurl = \"{}/epss\"\n\
             [notify]\nwebhook = \"{}\"\non = \"violation\"\n",
            server.uri(),
            server.uri(),
            server.uri(),
            hook.uri(),
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_violation_posts_a_webhook_summary() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let hook = MockServer::start().await;
    Mock::given(method("POST"))
        .and(header("authorization", "Bearer secret-token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&hook)
        .await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let token = sb.path().join("token");
    std::fs::write(&token, "secret-token\n").unwrap();
    let cfg = sb.path().join("notify.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.distro]\nurl = \"{}/updates\"\n\
             [sources.kev]\nurl = \"{}/kev.json\"\n\
             [sources.epss]\nurl = \"{}/epss\"\n\
             [notify]\nwebhook = \"{}\"\nbearer_file = \"{}\"\non = \"violation\"\n",
            server.uri(),
            server.uri(),
            server.uri(),
            hook.uri(),
            token.display()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A clean run on the same hook with on = violation sends nothing.
    let other_cfg = sb.path().join("notify2.toml");
    std::fs::write(
        &other_cfg,
        std::fs::read_to_string(&cfg)
            .unwrap()
            .replace("on = \"violation\"", "on = \"incomplete\""),
    )
    .unwrap();
    let other_arg: &'static str = Box::leak(other_cfg.display().to_string().into_boxed_str());
    let ok = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            other_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(ok.status.code(), Some(1), "no notification is sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_webhook_warns_and_keeps_the_exit_code() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("notify3.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.distro]\nurl = \"{}/updates\"\n\
             [sources.kev]\nurl = \"{}/kev.json\"\n\
             [sources.epss]\nurl = \"{}/epss\"\n\
             [notify]\nwebhook = \"http://127.0.0.1:1/dead\"\n",
            server.uri(),
            server.uri(),
            server.uri()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("warning: notify failed"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn osv_advisories_stay_with_the_package_they_were_found_for() {
    // Regression: advisories of one package were judged against every other
    // package of the run, so curl 1.0 inherited openssl's fix version.
    let server = MockServer::start().await;
    // Both packages go to OSV in ONE request, and the answer holds one result
    // per query in the order they were asked.
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .iter()
                .map(|q| {
                    if q["package"]["name"] == "openssl" {
                        serde_json::json!({"vulns": [{"id": "DEBIAN-CVE-2023-5678"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        // The packages in one request, and a second asking whether curl, given
        // without its source and with nothing found, is a name OSV knows.
        .expect(2)
        .mount(&server)
        .await;
    let advisory =
        include_str!("../../../tests/fixtures/http/osv/2026-11-08/DEBIAN-CVE-2023-5678.json");
    Mock::given(method("GET"))
        .and(path("/osv/v1/vulns/DEBIAN-CVE-2023-5678"))
        .respond_with(ResponseTemplate::new(200).set_body_string(advisory))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}/osv\"\n",
            server.uri()
        ),
    )
    .unwrap();
    let inv = home.path().join("inv.txt");
    std::fs::write(&inv, "openssl@3.0.10-1\ncurl@1.0-1\n").unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let inv_arg: &'static str = Box::leak(inv.display().to_string().into_boxed_str());
    let out = Command::cargo_bin("amivuln")
        .unwrap()
        .env("LC_ALL", "C")
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .args([
            "--config",
            cfg_arg,
            "--packages-from",
            inv_arg,
            "--distro",
            "debian:99",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids = |name: &str| -> Vec<String> {
        v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["package"]["name"] == name)
            .flat_map(|t| t["findings"].as_array().unwrap().iter())
            .map(|f| f["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids("openssl"), ["CVE-2023-5678"], "{v}");
    assert!(ids("curl").is_empty(), "curl inherited {:?}", ids("curl"));
}

/// Red Hat files kernel-rt under the nfv and realtime repositories only.
#[tokio::test(flavor = "multi_thread")]
// TODO(date): RHEL 9 ends in 2032; update the mock and --distro then.
async fn rhel_real_time_kernel_is_judged_by_the_repository_that_ships_it() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    let hit = q["package"]["ecosystem"] == "Red Hat:enterprise_linux:9::nfv"
                        && q["package"]["name"] == "kernel-rt-core";
                    if hit {
                        serde_json::json!({"vulns": [{"id": "RHSA-2099:0001"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/RHSA-2099:0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "RHSA-2099:0001",
            "upstream": ["CVE-2099-0001"],
            "affected": [{
                "package": {"ecosystem": "Red Hat:enterprise_linux:9::nfv", "name": "kernel-rt-core"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:5.14.0-700.1.1.el9"}]}]
            }]
        })))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n\
             [sources.rhel_unpatched]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let (code, v) = ask_ubuntu(&home, "rhel:9", "kernel-rt-core@5.14.0-70.13.1.el9_0").await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2099-0001", "{v}");
}

/// A RHEL host also sees the CVEs Red Hat has not fixed, from its OVAL file; the
/// file is read once and the second run answers from the cache.
#[tokio::test(flavor = "multi_thread")]
async fn rhel_unfixed_cves_come_from_the_oval_file_and_are_cached() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"results": [{}]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/data/oval/v2/RHEL9/rhel-9-including-unpatched.oval.xml.bz2",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(
            include_bytes!("../../../tests/fixtures/redhat-oval/small.oval.xml.bz2").as_slice(),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{0}/osv\"\n\
             [sources.rhel_unpatched]\nurl = \"{0}\"\n\
             [sources.rocky_errata]\nenabled = false\nrequired = false\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let inv = home.path().join("inv.txt");
    std::fs::write(&inv, "openssl@3.0.7-1.el9\n").unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let inv_arg: &'static str = Box::leak(inv.display().to_string().into_boxed_str());
    let ask = |release: &'static str| {
        let out = Command::cargo_bin("amivuln")
            .unwrap()
            .env("LC_ALL", "C")
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/nonexistent")
            .args([
                "--config",
                cfg_arg,
                "--packages-from",
                inv_arg,
                "--distro",
                release,
                "-f",
                "json",
            ])
            .output()
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    for _ in 0..2 {
        let v = ask("rhel:9");
        let f = &v["targets"][0]["findings"];
        assert_eq!(f[0]["id"], "CVE-2024-0001", "{v}");
        assert_eq!(f[0]["severity"], "high");
        assert_eq!(f[0]["distro_status"]["state"], "affected");
        assert!(f[0]["distro_status"]["fixed_in"].is_null());
        // Red Hat's state for the CVE is in the output, as an additive field.
        assert!(f[0]["distro_status"]["vendor_state"].is_string(), "{v}");
        let src = v["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "redhat-oval")
            .unwrap();
        assert_eq!(src["status"], "ok");
    }
    // Rocky Linux and AlmaLinux are rebuilds of the same sources: the file of
    // their RHEL applies, and it is the one already cached.
    for clone in ["rocky:9", "alma:9"] {
        let v = ask(clone);
        let f = &v["targets"][0]["findings"];
        assert_eq!(f[0]["id"], "CVE-2024-0001", "{clone}: {v}");
        assert_eq!(f[0]["distro_status"]["state"], "affected");
        assert!(f[0]["distro_status"]["fixed_in"].is_null());
    }
    // RHEL 10 has no such file: said so, never silently a clean result.
    let v = ask("rhel:10");
    let src = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "redhat-oval")
        .unwrap();
    assert_eq!(src["status"], "skipped", "{v}");
    assert!(src["detail"].as_str().unwrap().contains("lower bound"));
    assert!(v["targets"][0]["findings"].as_array().unwrap().is_empty());
}

/// openSUSE advisories are filed under the source package, so a package that
/// the host knows by its source name is found and a fixed one is not.
#[tokio::test(flavor = "multi_thread")]
async fn opensuse_packages_are_judged_by_the_advisories_of_their_source() {
    let server = MockServer::start().await;
    // OSV answers a query only when the version is in the affected range.
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    let hit = q["package"]["ecosystem"] == "openSUSE:Leap 15.6"
                        && q["package"]["name"] == "examplelib"
                        && q["version"] == "1.0-150600.1.1";
                    if hit {
                        serde_json::json!({"vulns": [{"id": "SUSE-SU-2099:0001-1"}, {"id": "SUSE-RU-2099:0002-1"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/osv/v1/vulns/SUSE-SU-2099:0001-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "SUSE-SU-2099:0001-1",
            "upstream": ["CVE-2099-0001"],
            "affected": [{
                "package": {"ecosystem": "openSUSE:Leap 15.6", "name": "examplelib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-150600.2.1"}]}]
            }]
        })))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}/osv\"\n[sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let inv = home.path().join("inv.txt");
    std::fs::write(&inv, "examplelib@1.0-150600.1.1\n").unwrap();
    let ask = |inventory: &std::path::Path| {
        Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/nonexistent")
            .args(["--config"])
            .arg(&cfg)
            .args(["--packages-from"])
            .arg(inventory)
            .args(["--distro", "opensuse:15.6", "-f", "json"])
            .output()
            .unwrap()
    };
    let out = ask(&inv);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let t = &v["targets"][0];
    assert_eq!(t["package"]["ecosystem"], "opensuse", "{v}");
    assert!(
        t["package"]["purl"]
            .as_str()
            .unwrap()
            .starts_with("pkg:rpm/opensuse/examplelib@")
    );
    assert_eq!(t["findings"][0]["id"], "CVE-2099-0001", "{v}");
    assert_eq!(
        t["findings"][0]["distro_status"]["fixed_in"],
        "1.0-150600.2.1"
    );
    // The recommended update (SUSE-RU) is not a security advisory: never fetched.
    assert_eq!(t["findings"].as_array().unwrap().len(), 1);

    // The fixed build is clean.
    std::fs::write(&inv, "examplelib@1.0-150600.2.1\n").unwrap();
    let fixed = ask(&inv);
    let v: serde_json::Value = serde_json::from_slice(&fixed.stdout).unwrap();
    assert_eq!(v["targets"][0]["findings"], serde_json::json!([]), "{v}");
}

/// No GLSA covers a kernel package any more: one in scope makes the result
/// incomplete and is named, while the packages around it are judged as before.
#[test]
fn a_gentoo_kernel_is_never_read_as_clean() {
    let home = tempfile::tempdir().unwrap();
    let glsa = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/glsa");
    let cfg = home.path().join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "[sources.distro]\npath = \"{}\"\nrequired = false\n[sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            glsa.display()
        ),
    )
    .unwrap();
    let inv = home.path().join("inv.txt");
    let ask = |list: &str, command: &[&str]| {
        std::fs::write(&inv, list).unwrap();
        let out = Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/nonexistent")
            .args(command)
            .args(["--config"])
            .arg(&cfg)
            .args(["--packages-from"])
            .arg(&inv)
            .args(["--distro", "gentoo", "-f", "json"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), report)
    };
    let list = "sys-kernel/gentoo-sources@6.12.41\nsys-kernel/linux-argent@6.12.115\ndev-python/joblib@1.1.0\n";
    for command in [&[][..], &["pending"], &["cve", "CVE-2024-1086"]] {
        let (code, v) = ask(list, command);
        assert_eq!(code, Some(2), "{command:?} {v}");
        assert_eq!(v["complete"], false, "{v}");
        let source = &v["sources"][0];
        assert_eq!(source["id"], "glsa");
        assert_eq!(source["status"], "failed", "{v}");
        let detail = source["detail"].as_str().unwrap();
        assert!(
            detail.contains("sys-kernel/gentoo-sources 6.12.41")
                && detail.contains("sys-kernel/linux-argent 6.12.115")
                && !detail.contains("joblib"),
            "{detail}"
        );
    }
    // What the advisories do say is still reported.
    let (_, v) = ask(list, &[]);
    assert!(
        v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["findings"][0]["id"] == "CVE-2022-21797"),
        "{v}"
    );
    // Neither a virtual, the headers, the firmware nor the tools are kernels.
    let (code, v) = ask(
        "sys-kernel/linux-headers@6.18\nsys-kernel/linux-firmware@20261019\nsys-kernel/dracut@112\nsys-kernel/genkernel@4.3.17\nsys-kernel/genkernel-next@68\nsys-kernel/installkernel@70-r1\nvirtual/linux-sources@3-r13\nvirtual/dist-kernel@6.12.41\n",
        &[],
    );
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
}

/// A Gentoo list is judged by the GLSAs of a directory, offline, per slot; and
/// without the advisories the result is incomplete, never clean.
#[test]
fn gentoo_packages_are_judged_by_the_advisories_of_a_directory() {
    let home = tempfile::tempdir().unwrap();
    let glsa = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/glsa");
    let cfg = home.path().join("cfg.toml");
    let write_config = |path: &std::path::Path| {
        std::fs::write(
            &cfg,
            format!(
                "[network]\nallow_insecure_http = true\n[sources.distro]\npath = \"{}\"\n[sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
                path.display()
            ),
        )
        .unwrap();
    };
    write_config(&glsa);
    let inv = home.path().join("inv.txt");
    std::fs::write(
        &inv,
        "dev-python/joblib@1.1.0\ndev-lang/php:8.2@8.2.20\ndev-lang/php:8.3@8.3.12\nx11-libs/gtk+@3.24.41\n",
    )
    .unwrap();
    let ask = || {
        Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/nonexistent")
            .args(["--config"])
            .arg(&cfg)
            .args(["--packages-from"])
            .arg(&inv)
            .args(["--distro", "gentoo", "-f", "json"])
            .output()
            .unwrap()
    };
    let out = ask();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["complete"], true);
    assert_eq!(v["sources"][0]["id"], "glsa");
    let by_name = |name: &str, slot: &str| {
        v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| {
                t["package"]["name"] == name
                    && (slot.is_empty()
                        || t["package"]["purl"]
                            .as_str()
                            .unwrap()
                            .contains(&format!("slot={slot}")))
            })
            .unwrap()
            .clone()
    };
    let joblib = by_name("dev-python/joblib", "");
    assert_eq!(joblib["findings"][0]["id"], "CVE-2022-21797");
    assert_eq!(joblib["findings"][0]["distro_status"]["fixed_in"], "1.2.0");
    assert_eq!(joblib["package"]["ecosystem"], "gentoo");
    assert!(
        joblib["package"]["purl"]
            .as_str()
            .unwrap()
            .starts_with("pkg:generic/gentoo/dev-python/joblib@1.1.0")
    );
    // php 8.2.20 is below its slot's fix; 8.3.12 is at its own.
    let php82 = by_name("dev-lang/php", "8.2");
    assert_eq!(php82["findings"][0]["distro_status"]["fixed_in"], "8.2.24");
    let php83 = by_name("dev-lang/php", "8.3");
    assert_eq!(php83["findings"], serde_json::json!([]));
    assert_eq!(
        by_name("x11-libs/gtk+", "")["findings"],
        serde_json::json!([])
    );

    // No advisories: incomplete (2), and the source says why.
    write_config(&home.path().join("no-such-dir"));
    let missing = ask();
    let m: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing.status.code(), Some(2), "{m}");
    assert_eq!(m["complete"], false);
    assert_eq!(m["sources"][0]["status"], "failed");
    assert!(
        m["sources"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("no-such-dir")
    );
    // An empty directory is no answer either.
    let empty = home.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    write_config(&empty);
    let none = ask();
    assert_eq!(none.status.code(), Some(2));
}

/// `--mitigations` shows what Red Hat publishes for an affected CVE, leaves out
/// its "nothing to do" text, and is off unless asked for.
#[tokio::test(flavor = "multi_thread")]
async fn mitigations_come_from_red_hat_only_when_asked_for() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let redhat = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/hydra/rest/securitydata/cve/CVE-2026-28356.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "CVE-2026-28356",
            "mitigation": {"value": "Do not\n accept uploads from\n anyone you do not trust.", "lang": "en:US"}
        })))
        .expect(1)
        .mount(&redhat)
        .await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("mit.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}/updates\"\n[sources.kev]\nurl = \"{}/kev.json\"\n[sources.epss]\nurl = \"{}/epss\"\n[sources.mitigations]\nurl = \"{}\"\n",
            server.uri(), server.uri(), server.uri(), redhat.uri()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let ask = |extra: Vec<&'static str>, format: &'static str| {
        let mut args = vec![
            "--config",
            cfg_arg,
            "-f",
            format,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ];
        args.extend(extra);
        run(sb.cmd_opts(false), args)
    };
    // Off by default: nothing is sent to Red Hat and no field appears.
    let off = ask(vec![], "json").await;
    let o = json(&off);
    assert!(
        o["targets"][0]["findings"][0].get("mitigation").is_none(),
        "{o}"
    );
    assert!(
        !o["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "redhat-cve")
    );
    assert!(redhat.received_requests().await.unwrap().is_empty());

    let on = ask(vec!["--mitigations"], "json").await;
    let v = json(&on);
    let m = &v["targets"][0]["findings"][0]["mitigation"];
    assert_eq!(m["source"], "redhat");
    assert_eq!(
        m["text"],
        "Do not accept uploads from anyone you do not trust."
    );
    assert_eq!(
        m["url"],
        "https://access.redhat.com/security/cve/CVE-2026-28356"
    );
    assert!(
        v["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "redhat-cve" && s["status"] == "ok")
    );

    let text = stdout(&ask(vec!["--mitigations"], "detail").await);
    assert!(
        text.contains("mitigation (Red Hat, not checked on this host): Do not accept uploads"),
        "{text}"
    );
    let bom = json(&ask(vec!["--mitigations"], "cyclonedx").await);
    assert!(
        bom["vulnerabilities"][0]["workaround"]
            .as_str()
            .unwrap()
            .contains("Do not accept uploads")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_mitigation_lookup_is_reported_not_read_as_none() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let redhat = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&redhat)
        .await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("mit2.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.distro]\nurl = \"{}/updates\"\n[sources.kev]\nurl = \"{}/kev.json\"\n[sources.epss]\nurl = \"{}/epss\"\n[sources.mitigations]\nurl = \"{}\"\nrequired = true\n",
            server.uri(), server.uri(), server.uri(), redhat.uri()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "--mitigations",
            "-f",
            "json",
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ],
    )
    .await;
    let v = json(&out);
    let source = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "redhat-cve")
        .unwrap();
    assert_eq!(source["status"], "failed");
    assert!(
        source["detail"]
            .as_str()
            .unwrap()
            .contains("CVE-2026-28356"),
        "{source}"
    );
    assert_eq!(v["complete"], false);
    assert_eq!(out.status.code(), Some(2));
}

/// The credentials of a proxy named in the environment travel with a plain
/// http request, so they must not leave with it when a redirect leads away.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_credentials_do_not_reach_a_host_a_redirect_leads_to() {
    let (proxy, direct) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("GET"))
        .and(path("/arch.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/one", direct.uri()).as_str()),
        )
        .mount(&proxy)
        .await;
    Mock::given(method("GET"))
        .and(path("/one"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/two"))
        .mount(&direct)
        .await;
    Mock::given(method("GET"))
        .and(path("/two"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ARCH_JSON))
        .mount(&direct)
        .await;
    let sb = Sandbox::new(&proxy.uri(), "/unused");
    let file = sb.path().join("proxied.toml");
    std::fs::write(
        &file,
        "[network]\nallow_insecure_http = true\nretries = 0\n\
         [sources.distro]\nurl = \"http://source.invalid/arch.json\"\n\
         [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
    )
    .unwrap();
    let through = proxy.uri().replace("http://", "http://user:FAKE@");
    let mut cmd = sb.cmd_opts(false);
    cmd.env("HTTP_PROXY", through)
        .env("NO_PROXY", "127.0.0.1")
        .arg("--config")
        .arg(&file);
    let out = run(cmd, vec!["djvulibre@3.5.28-6", "--distro", "arch"]).await;
    // The proxy was given its credentials; nothing else was asked.
    let asked = proxy.received_requests().await.unwrap();
    assert!(asked[0].headers.contains_key("proxy-authorization"));
    let reached = direct.received_requests().await.unwrap();
    assert!(reached.is_empty(), "{reached:?}");
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
}

/// The NVD key is for the NVD: a mirror named in the configuration is another
/// service, and the run says that it is not sent there.
#[tokio::test(flavor = "multi_thread")]
async fn the_nvd_key_is_not_sent_to_a_mirror() {
    let mirror = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"totalResults": 0, "vulnerabilities": []})),
        )
        .mount(&mirror)
        .await;
    let sb = Sandbox::new(&mirror.uri(), "/unused");
    let system = sb.path().join("system");
    let branch = system.join("runtime/org.example.Platform/x86_64/1.0");
    std::fs::create_dir_all(branch.join("c0ffee/files")).unwrap();
    std::fs::write(
        branch.join("c0ffee/files/manifest.json"),
        r#"{"modules":[{"name":"bash.bst","x-cpe":{"vendor":"gnu","product":"bash","version":"5.3"}}]}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("c0ffee", branch.join("active")).unwrap();
    let key = sb.path().join("key");
    std::fs::write(&key, "FAKE-nvd-key\n").unwrap();
    let file = sb.path().join("mirror.toml");
    std::fs::write(
        &file,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.nvd]\nurl = \"{}\"\n\
             api_key_file = \"{}\"\n[sources.kev]\nenabled = false\n\
             [sources.epss]\nenabled = false\n",
            mirror.uri(),
            key.display()
        ),
    )
    .unwrap();
    let scan = |extra: &[&'static str]| {
        let mut cmd = sb.cmd_opts(false);
        cmd.env("FLATPAK_SYSTEM_DIR", &system)
            .env("FLATPAK_USER_DIR", sb.path().join("nobody"))
            .arg("--config")
            .arg(&file)
            .args(["--flatpak", "--distro", "fedora:44", "--no-cache"])
            .args(extra);
        cmd
    };
    let said =
        |o: &std::process::Output| format!("{}{}", stdout(o), String::from_utf8_lossy(&o.stderr));
    let out = run(scan(&[]), Vec::new()).await;
    let asked = mirror.received_requests().await.unwrap();
    assert!(!asked.is_empty(), "{}", said(&out));
    assert!(asked.iter().all(|r| !r.headers.contains_key("apikey")));
    let warned = String::from_utf8_lossy(&out.stderr);
    assert!(warned.contains("NVD API key is not sent"), "{warned}");
    assert!(!said(&out).contains("FAKE"), "{}", said(&out));
    let quiet = run(scan(&["--quiet"]), Vec::new()).await;
    assert!(quiet.stderr.is_empty(), "{}", said(&quiet));
}

/// `--flatpak` reads the runtimes of an installation, asks the NVD for each
/// component's upstream version, and applies the builder's own statements.
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn flatpak_runtimes_are_judged_by_the_nvd_and_the_builders_notes() {
    let cve = |id: &str, severity: &str| {
        serde_json::json!({"cve": {
            "id": id,
            "descriptions": [{"lang": "en", "value": "a flaw"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": severity, "baseScore": 7.5}}]}
        }})
    };
    let server = MockServer::start().await;
    let answer = |name: &'static str, vulns: Vec<serde_json::Value>| async move { (name, vulns) };
    for (cpe, vulns) in [
        // bash: one open CVE and one the build patched.
        (
            "cpe:2.3:a:gnu:bash:5.3:*:*:*:*:*:*:*",
            vec![
                cve("CVE-2099-0001", "HIGH"),
                cve("CVE-2099-0002", "CRITICAL"),
            ],
        ),
        // glibc: one CVE the builders ignore.
        (
            "cpe:2.3:a:glibc:glibc:2.42:*:*:*:*:*:*:*",
            vec![cve("CVE-2099-0003", "LOW")],
        ),
    ] {
        let _ = answer("x", vec![]).await;
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .and(wiremock::matchers::query_param("cpeName", cpe))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalResults": vulns.len(),
                "vulnerabilities": vulns
            })))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    let system = home.path().join("system");
    let branch = system.join("runtime/org.example.Platform/x86_64/1.0");
    std::fs::create_dir_all(branch.join("c0ffee/files")).unwrap();
    std::fs::write(
        branch.join("c0ffee/files/manifest.json"),
        r#"{"modules":[
          {"name":"components/bash.bst","x-cpe":{"vendor":"gnu","product":"bash","version":"5.3","patches":["CVE-2099-0002"]}},
          {"name":"bootstrap/glibc.bst","x-cpe":{"product":"glibc","version":"2.42","ignored":["CVE-2099-0003"]}}
        ]}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("c0ffee", branch.join("active")).unwrap();
    std::fs::create_dir_all(system.join("runtime/org.example.Locale/x86_64/1.0/active/files"))
        .unwrap();
    let cfg = home.path().join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.nvd]\nurl = \"{}\"\n[sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let ask = |format: &str| {
        let args = ["--flatpak", "-f", format, "--distro", "fedora:44"];
        Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("FLATPAK_SYSTEM_DIR", &system)
            .env("FLATPAK_USER_DIR", home.path().join("nobody"))
            .env("PATH", "/nonexistent")
            .args(["--config"])
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    let out = ask("json");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let target = |name: &str| {
        v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["package"]["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing in {v}"))
            .clone()
    };
    let bash = target("org.example.Platform/1.0/bash");
    assert_eq!(bash["package"]["ecosystem"], "flatpak");
    assert!(
        bash["package"]["purl"]
            .as_str()
            .unwrap()
            .starts_with("pkg:generic/flatpak/org.example.Platform/1.0/bash@5.3")
    );
    // Open: reported. Patched by the build: not a finding.
    let ids: Vec<&str> = bash["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["CVE-2099-0001"], "{v}");
    assert_eq!(bash["findings"][0]["severity"], "high");
    assert_eq!(
        bash["findings"][0]["distro_status"]["fixed_in"],
        serde_json::Value::Null
    );
    assert_eq!(
        target("org.example.Platform/1.0/glibc")["findings"],
        serde_json::json!([])
    );
    // The extension without a manifest is named, not dropped.
    let note = v["unresolved"][0]["reason"].as_str().unwrap();
    assert!(
        note.contains("1 runtimes have no manifest.json") && note.contains("org.example.Locale"),
        "{note}"
    );
    assert_eq!(v["complete"], false, "an extension was not checked");
    assert_eq!(out.status.code(), Some(3), "an unresolved target is exit 3");

    // The VEX and SBOM say what the builder settled.
    let vex = ask("openvex");
    let x: serde_json::Value = serde_json::from_slice(&vex.stdout).unwrap();
    let statuses: Vec<(String, String)> = x["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["vulnerability"]["name"].as_str().unwrap().to_owned(),
                s["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        statuses.contains(&("CVE-2099-0002".to_owned(), "fixed".to_owned())),
        "{statuses:?}"
    );
    assert!(
        statuses.contains(&("CVE-2099-0003".to_owned(), "not_affected".to_owned())),
        "{statuses:?}"
    );

    // The NVD refusing a request (its rate limit) is never read as "no CVEs".
    let limited = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&limited)
        .await;
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.nvd]\nurl = \"{}\"\nrequired = true\n[sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            limited.uri()
        ),
    )
    .unwrap();
    std::fs::remove_dir_all(home.path().join("cache")).unwrap();
    let denied = ask("json");
    let d: serde_json::Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(d["complete"], false, "{d}");
    assert_eq!(denied.status.code(), Some(2));
    let source = d["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "nvd")
        .unwrap();
    assert_eq!(source["status"], "failed");
    assert!(
        source["detail"]
            .as_str()
            .unwrap()
            .contains("2 of 2 components not fully checked"),
        "{source}"
    );
}

/// `--explain` adds a plain-language account under each finding of the detail
/// output, in the language of the locale, and changes nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn explain_says_why_a_finding_is_reported() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let ask = |format: &'static str, extra: Vec<&'static str>, lang: &'static str| {
        let mut cmd = sb.cmd();
        cmd.env("LC_ALL", lang);
        let mut args = vec![
            "-f",
            format,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
        ];
        args.extend(extra);
        run(cmd, args)
    };
    let plain = stdout(&ask("detail", vec![], "C").await);
    assert!(!plain.contains("why:"), "{plain}");
    let text = stdout(&ask("detail", vec!["--explain"], "C").await);
    assert!(
        text.contains("why: python3-multipart 1.3.0-1.fc43 is older than 1.3.1-1.fc43"),
        "{text}"
    );
    let pt = stdout(&ask("detail", vec!["--explain"], "pt_BR.UTF-8").await);
    assert!(
        pt.contains("por quê: python3-multipart 1.3.0-1.fc43 é mais antigo que 1.3.1-1.fc43"),
        "{pt}"
    );
    // The explanation is part of the human output only: the machine formats
    // are identical with and without the flag.
    for format in ["json", "sarif", "cyclonedx"] {
        let (with, without) = (
            ask(format, vec!["--explain"], "C").await,
            ask(format, vec![], "C").await,
        );
        let strip = |o: &std::process::Output| {
            stdout(o)
                .lines()
                // The time of the run and the age of each source differ between
                // two runs; nothing else may.
                .filter(|l| {
                    ["generated_at", "timestamp", "age_s", "age_seconds"]
                        .iter()
                        .all(|word| !l.contains(word))
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(strip(&with), strip(&without), "{format}");
    }
}

/// Runs the binary with a per-test HOME and returns its output.
fn run_home(
    home: &std::path::Path,
    cache: Option<&std::path::Path>,
    args: Vec<&'static str>,
) -> std::process::Output {
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env("HOME", home)
        .env("LC_ALL", "C")
        .env("PATH", "/nonexistent");
    if let Some(cache) = cache {
        cmd.env("XDG_CACHE_HOME", cache);
    }
    cmd.args(args).output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn the_offline_database_answers_when_the_network_is_gone() {
    // Sandbox A warms a cache against the OSV mock; the archive built from it
    // is installed into sandbox B, whose sources are unreachable.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [{"id": "DEBIAN-CVE-2023-5678"}]}]
        })))
        .mount(&server)
        .await;
    let advisory =
        include_str!("../../../tests/fixtures/http/osv/2026-11-08/DEBIAN-CVE-2023-5678.json");
    Mock::given(method("GET"))
        .and(path("/osv/v1/vulns/DEBIAN-CVE-2023-5678"))
        .respond_with(ResponseTemplate::new(200).set_body_string(advisory))
        .mount(&server)
        .await;

    let home_a = tempfile::tempdir().unwrap();
    let cache_a = tempfile::tempdir().unwrap();
    let cfg_a = home_a.path().join("cfg.toml");
    std::fs::write(
        &cfg_a,
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}/osv\"\n",
            server.uri()
        ),
    )
    .unwrap();
    let inv = home_a.path().join("inv.txt");
    std::fs::write(&inv, "openssl@3.0.10-1\n").unwrap();
    let inv_arg: &'static str = Box::leak(inv.display().to_string().into_boxed_str());
    let cfg_a_arg: &'static str = Box::leak(cfg_a.display().to_string().into_boxed_str());

    let online = Command::cargo_bin("amivuln")
        .unwrap()
        .env("LC_ALL", "C")
        .env("HOME", home_a.path())
        .env("XDG_CACHE_HOME", cache_a.path())
        .env("PATH", "/nonexistent")
        .args([
            "--config",
            cfg_a_arg,
            "--packages-from",
            inv_arg,
            "--distro",
            "debian:99",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        online.status.success(),
        "{}",
        String::from_utf8_lossy(&online.stderr)
    );

    let archive = home_a.path().join("db.tar.zst");
    let archive_arg: &'static str = Box::leak(archive.display().to_string().into_boxed_str());
    let build = run_home(
        home_a.path(),
        Some(cache_a.path()),
        vec!["db", "build", "--archive", archive_arg],
    );
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let verified = run_home(home_a.path(), None, vec!["db", "verify", archive_arg]);
    assert_eq!(verified.status.code(), Some(0));

    // Sandbox B installs the archive and goes offline.
    let home_b = tempfile::tempdir().unwrap();
    let pull = run_home(home_b.path(), None, vec!["db", "pull", archive_arg]);
    assert!(
        pull.status.success(),
        "{}",
        String::from_utf8_lossy(&pull.stderr)
    );
    assert!(
        home_b
            .path()
            .join(".local/share/amivuln/offline/db.sqlite")
            .is_file()
    );

    let dead = home_b.path().join("dead.toml");
    std::fs::write(
        &dead,
        "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"http://127.0.0.1:1/osv\"\n",
    )
    .unwrap();
    let dead_arg: &'static str = Box::leak(dead.display().to_string().into_boxed_str());
    let offline = run_home(
        home_b.path(),
        None,
        vec![
            "--config",
            dead_arg,
            "--packages-from",
            inv_arg,
            "--distro",
            "debian:99",
            "--offline",
            "-f",
            "json",
        ],
    );
    let v: serde_json::Value = serde_json::from_slice(&offline.stdout).unwrap_or_default();
    assert_eq!(
        offline.status.code(),
        Some(0),
        "{} | {}",
        String::from_utf8_lossy(&offline.stdout),
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(v["complete"], true, "{}", offline.stdout.len());
    assert_eq!(v["sources"][0]["id"], "osv");
    assert_eq!(v["sources"][0]["status"], "stale");
    let ids: Vec<&str> = v["targets"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"CVE-2023-5678"), "{ids:?}");

    // A tampered archive is rejected with the data error code.
    let bad = home_b.path().join("bad.tar.zst");
    std::fs::copy(&archive, &bad).unwrap();
    {
        let mut bytes = std::fs::read(&bad).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        std::fs::write(&bad, &bytes).unwrap();
    }
    let bad_arg: &'static str = Box::leak(bad.display().to_string().into_boxed_str());
    let rejected = run_home(home_b.path(), None, vec!["db", "verify", bad_arg]);
    assert_eq!(rejected.status.code(), Some(65));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("error:"));
}

#[tokio::test(flavor = "multi_thread")]
async fn optional_sources_failing_alone_stay_complete() {
    // Chaos: only kev and epss are down. The distro source answers, so the
    // result is complete and the exit code comes from the findings alone.
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
            "--fail-on",
            "high",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let v = json(&out);
    assert_eq!(v["complete"], true);
    let statuses: Vec<(&str, &str)> = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["id"].as_str().unwrap(), s["status"].as_str().unwrap()))
        .collect();
    assert!(
        statuses.contains(&("fedora-updateinfo", "ok")),
        "{statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .any(|(id, st)| *id == "kev" && *st == "failed")
    );
    assert!(
        statuses
            .iter()
            .any(|(id, st)| *id == "epss" && *st == "failed")
    );
}

/// Writes the ELF sample `name` to `dest`. The samples are stored as hex text
/// under `tests/fixtures/elf` so the repository holds no binary blobs.
fn write_elf_fixture(name: &str, dest: &std::path::Path) {
    let path = format!(
        "{}/../../tests/fixtures/elf/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let hex = std::fs::read_to_string(path).unwrap();
    let digits: Vec<u8> = hex.bytes().filter(u8::is_ascii_hexdigit).collect();
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(&String::from_utf8_lossy(pair), 16).unwrap())
        .collect();
    std::fs::write(dest, bytes).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_no_package_owns_is_identified_by_its_package_note() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let elf = sb.path().join("multipart-tool");
    write_elf_fixture("with-package-note.elf", &elf);
    let elf_arg: &'static str = Box::leak(elf.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd(),
        vec![elf_arg, "--distro", "fedora:99", "-f", "json"],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    let pkg = &v["targets"][0]["package"];
    assert_eq!(pkg["name"], "python3-multipart");
    assert_eq!(pkg["provenance"], "embedded_note");
    assert_eq!(v["targets"][0]["summary"]["high"], 1, "{v}");

    // A note for another packaging system is refused, not guessed.
    let wrong = run(
        sb.cmd(),
        vec![elf_arg, "--distro", "debian:99", "-f", "json"],
    )
    .await;
    assert_eq!(wrong.status.code(), Some(3));
    assert!(
        json(&wrong)["unresolved"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("for rpm packages but this host uses deb")
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn unowned_binaries_are_judged_by_their_embedded_go_and_rust_dependencies() {
    let server = MockServer::start().await;
    mount_enrichment(&server).await;
    let osv_batch = |needle: &'static str, id: Option<&'static str>| {
        let vulns = id.map_or_else(
            || serde_json::json!({}),
            |id| serde_json::json!({"vulns": [{"id": id}]}),
        );
        (needle, serde_json::json!({ "results": [vulns] }))
    };
    for (needle, body) in [
        osv_batch("golang.org/x/net", Some("GHSA-4374-p667-p6c8")),
        osv_batch("github.com/pkg/errors", None),
        osv_batch("\"time\"", Some("RUSTSEC-2020-0071")),
        osv_batch("\"serde\"", None),
        osv_batch("\"stdlib\"", None),
        osv_batch("\"libc\"", Some("RUSTSEC-2026-0543")),
    ] {
        Mock::given(method("POST"))
            .and(path("/osv/v1/querybatch"))
            .and(body_string_contains(needle))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    for (id, doc) in [
        (
            "GHSA-4374-p667-p6c8",
            include_str!(
                "../../../tests/fixtures/http/osv/2026-11-10-lang/GHSA-4374-p667-p6c8.json"
            ),
        ),
        (
            "RUSTSEC-2020-0071",
            include_str!("../../../tests/fixtures/http/osv/2026-11-10-lang/RUSTSEC-2020-0071.json"),
        ),
        (
            "RUSTSEC-2026-0543",
            r#"{"id":"RUSTSEC-2026-0543","summary":"libc is unmaintained","affected":[{"package":{"ecosystem":"crates.io","name":"libc"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"database_specific":{"informational":"unmaintained"}}]}"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/osv/v1/vulns/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(doc))
            .mount(&server)
            .await;
    }
    let sb = Sandbox::new(&server.uri(), "/updates");
    let cfg = sb.path().join("lang.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.osv]\nurl = \"{u}/osv\"\n\
             [sources.kev]\nurl = \"{u}/kev.json\"\n\
             [sources.epss]\nurl = \"{u}/epss\"\n",
            u = server.uri()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    for (file, package, cve, fixed, severity) in [
        (
            "go-app.bin",
            "golang.org/x/net",
            "CVE-2023-39325",
            "0.17.0",
            "high",
        ),
        ("rust-app.bin", "time", "CVE-2020-26235", "0.2.0", "unknown"),
    ] {
        let bin = sb.path().join(file);
        write_elf_fixture(file, &bin);
        let bin_arg: &'static str = Box::leak(bin.display().to_string().into_boxed_str());
        let out = run(
            sb.cmd_opts(false),
            vec![
                "--config",
                cfg_arg,
                bin_arg,
                "--distro",
                "fedora:99",
                "-f",
                "json",
            ],
        )
        .await;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{file}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v = json(&out);
        let sources: Vec<(&str, &str)> = v["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s["id"].as_str().unwrap(), s["status"].as_str().unwrap()))
            .collect();
        assert!(sources.contains(&("osv", "ok")), "{sources:?}");
        assert!(
            !sources.iter().any(|(id, _)| *id == "fedora-updateinfo"),
            "no distro package is involved: {sources:?}"
        );
        let target = v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["package"]["name"] == package)
            .unwrap_or_else(|| panic!("{package} missing: {v}"));
        assert_eq!(target["package"]["provenance"], "embedded_buildinfo");
        let finding = &target["findings"][0];
        assert_eq!(finding["id"], cve);
        assert_eq!(finding["distro_status"]["fixed_in"], fixed);
        assert_eq!(finding["severity"], severity);
        if file == "rust-app.bin" {
            let libc = v["targets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["package"]["name"] == "libc")
                .unwrap();
            assert_eq!(libc["findings"], serde_json::json!([]), "{libc}");
            assert_eq!(libc["informational"][0]["id"], "RUSTSEC-2026-0543");
            assert_eq!(
                libc["informational"][0]["distro_status"]["state"],
                "informational"
            );
        }
        // The other module in the file has no advisory and no finding.
        assert!(
            v["targets"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|t| t["package"]["name"] != package)
                .all(|t| t["findings"].as_array().unwrap().is_empty())
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pid_checks_a_running_executable_and_names_a_missing_process() {
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    // A process that cannot exist: the failure names it instead of guessing.
    let gone = run(
        sb.cmd(),
        vec!["--pid", "4294967295", "--distro", "fedora:99", "-f", "json"],
    )
    .await;
    assert_eq!(gone.status.code(), Some(3));
    let reason = json(&gone)["unresolved"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(reason.contains("the process is gone"), "{reason}");

    // The test process itself is a real executable that no package owns and
    // that carries no metadata: unresolved, with the file named.
    let me: &'static str = Box::leak(std::process::id().to_string().into_boxed_str());
    let own = run(
        sb.cmd(),
        vec!["--pid", me, "--distro", "fedora:99", "-f", "json"],
    )
    .await;
    // The test binary carries version banners (SQLite, etc), so the string
    // heuristic resolves it. The sandbox has no mock for the resulting
    // packages, so the run is incomplete (exit 2), not clean.
    assert_eq!(
        own.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&own.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failover_tries_the_mirrors_after_a_failed_primary() {
    // The primary port is closed; the mirror serves the same data.
    let mirror = MockServer::start().await;
    mount_fedora(&mirror).await;
    mount_enrichment(&mirror).await;
    let sb = Sandbox::new(&mirror.uri(), "/updates");
    let cfg = sb.path().join("mirror.toml");
    std::fs::write(
        &cfg,
        format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.distro]\nurl = \"http://127.0.0.1:1/updates\"\n\
             fallback = [\"{}/updates\"]\n\
             [sources.kev]\nurl = \"http://127.0.0.1:1/kev.json\"\n\
             [sources.epss]\nurl = \"http://127.0.0.1:1/epss\"\n",
            mirror.uri()
        ),
    )
    .unwrap();
    let cfg_arg: &'static str = Box::leak(cfg.display().to_string().into_boxed_str());
    let out = run(
        sb.cmd_opts(false),
        vec![
            "--config",
            cfg_arg,
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out);
    assert_eq!(v["complete"], true);
    assert_eq!(v["sources"][0]["status"], "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn retries_run_out_before_the_mirror_is_abandoned() {
    // Every source dies: the run is incomplete with exit 2, never clean.
    let sb = Sandbox::new("http://127.0.0.1:1", "/updates");
    let out = run(
        sb.cmd(),
        vec![
            "python3-multipart@0:1.3.0-1.fc43",
            "--distro",
            "fedora:99",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["complete"], false);
}

/// An OSV that, like the real one, files an interim Ubuntu release under its
/// plain name (`Ubuntu:98.10`) and an LTS one with the `:LTS` suffix, and has
/// nothing for a release it does not cover.
async fn ubuntu_osv() -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    let found = serde_json::json!({"results": [{"vulns": [{"id": "UBUNTU-CVE-2026-0001"}]}]});
    // Only the old version of openssl and the probe package have advisories.
    for (name, version) in [("openssl", "0.0.1-1"), ("linux", "0.0.1-1")] {
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_string_contains("\"ecosystem\":\"Ubuntu:98.10\""))
            .and(body_string_contains(format!("\"name\":\"{name}\"")))
            .and(body_string_contains(format!("\"version\":\"{version}\"")))
            .respond_with(ResponseTemplate::new(200).set_body_json(found.clone()))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"results": [{}]})),
        )
        .with_priority(5)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/UBUNTU-CVE-2026-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "UBUNTU-CVE-2026-0001",
            "upstream": ["CVE-2026-0001"],
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Ubuntu:98.10"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
            }]
        })))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

async fn ask_ubuntu(
    home: &tempfile::TempDir,
    release: &str,
    target: &str,
) -> (Option<i32>, serde_json::Value) {
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args(["--distro", release, target, "-f", "json"]);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    (out.status.code(), json(&out))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interim_ubuntu_release_is_asked_by_its_own_name() {
    let (_server, home) = ubuntu_osv().await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@0.0.1-1").await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clean_package_of_a_covered_release_stays_complete() {
    let (_server, home) = ubuntu_osv().await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@9.9.9-1").await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"], serde_json::json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_osv_has_no_data_for_is_incomplete_never_clean() {
    let (_server, home) = ubuntu_osv().await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:97.10", "openssl@0.0.1-1").await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert!(
        v.to_string().contains("no data for Ubuntu:97.10"),
        "the reason is said: {v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interim_release_past_its_support_is_never_complete() {
    let (_server, home) = ubuntu_osv().await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:25.04", "openssl@0.0.1-1").await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert!(v.to_string().contains("past its support"), "{v}");
}

/// A Debian OSV with one unfixed advisory for openssl, carrying `severity`.
async fn debian_osv(severity: serde_json::Value) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
            {"results": [{"vulns": [{"id": "DEBIAN-CVE-2026-0001"}]}]}
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/DEBIAN-CVE-2026-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "DEBIAN-CVE-2026-0001",
            "upstream": ["CVE-2026-0001"],
            "severity": severity,
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Debian:99"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "ecosystem_specific": {"urgency": "not yet assigned"}
            }]
        })))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

async fn fail_on_high(home: &tempfile::TempDir) -> std::process::Output {
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args([
            "--distro",
            "debian:99",
            "openssl@0.0.1-1",
            "--fail-on",
            "high",
        ]);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn fail_on_judges_a_debian_finding_by_its_cvss_vector() {
    let (_server, home) = debian_osv(serde_json::json!([
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    ]))
    .await;
    let out = fail_on_high(&home).await;
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("CRITICAL 1"), "{}", stdout(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn fail_on_says_when_it_cannot_judge_a_finding() {
    let (_server, home) = debian_osv(serde_json::json!([])).await;
    let out = fail_on_high(&home).await;
    // The exit codes are a contract: nothing known to be HIGH, so 0.
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let warning = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        warning.contains("1 affected finding(s) have no severity"),
        "{warning}"
    );
}

/// Runs a check whose JSON is far larger than a pipe holds, reads the first
/// bytes and goes away, as `| head` does. Returns the exit code and stderr.
async fn check_into_a_closed_pipe(extra: &[&str]) -> (Option<i32>, String) {
    let (server, home) = debian_osv(serde_json::json!([
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    ]))
    .await;
    // Many CVEs, so the writer is still writing when the reader leaves.
    let cves: Vec<String> = (0..600).map(|i| format!("CVE-2026-{i:04}")).collect();
    Mock::given(method("GET"))
        .and(path("/v1/vulns/DEBIAN-CVE-2026-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "DEBIAN-CVE-2026-0001",
            "upstream": cves,
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ],
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Debian:99"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
            }]
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_amivuln"));
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args(["--distro", "debian:99", "openssl@0.0.1-1", "-f", "json"])
        .args(extra)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut child = cmd.spawn().unwrap();
        let mut out = child.stdout.take().unwrap();
        let mut first = [0u8; 512];
        let read = out.read(&mut first).unwrap();
        assert!(read > 0);
        drop(out);
        let done = child.wait_with_output().unwrap();
        (
            done.status.code(),
            String::from_utf8_lossy(&done.stderr).into_owned(),
        )
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_is_not_an_error() {
    let (code, stderr) = check_into_a_closed_pipe(&[]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stderr, "");
}

/// A reader that stops early must not turn a violating run into a passing one.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_pipe_keeps_the_verdict_of_fail_on() {
    let (code, stderr) = check_into_a_closed_pipe(&["--fail-on", "high"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stderr, "");
}

/// An OSV that, like the real one, files RHEL 10 by minor release, with the
/// same CVE fixed in 10.1 and, higher, in 10.2.
async fn rhel10_osv() -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    for (minor, id) in [("10.1", "RHSA-2026:0001"), ("10.2", "RHSA-2026:0002")] {
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_string_contains(format!(
                "\"ecosystem\":\"Red Hat:enterprise_linux:{minor}\""
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"results": [{"vulns": [{"id": id}]}]})),
            )
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"results": [{}]})),
        )
        .with_priority(5)
        .mount(&server)
        .await;
    for (id, minor, fixed) in [
        ("RHSA-2026:0001", "10.1", "1:3.5.1-8.el10_1"),
        ("RHSA-2026:0002", "10.2", "1:3.5.5-3.el10_2"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id,
                "upstream": ["CVE-2026-0001"],
                "affected": [{
                    "package": {
                        "name": "openssl",
                        "ecosystem": format!("Red Hat:enterprise_linux:{minor}")
                    },
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": fixed}
                    ]}]
                }]
            })))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.rocky_errata]\nenabled = false\nrequired = false\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n\
             [sources.rhel_unpatched]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

/// [`ask_ubuntu`] with a given clock: the program runs in this process.
async fn ask_at(
    home: &tempfile::TempDir,
    now: i64,
    release: &str,
    target: &str,
) -> (i32, serde_json::Value) {
    let config = home.path().join("cfg.toml").display().to_string();
    let args: Vec<String> = [
        "amivuln", "--config", &config, "--distro", release, target, "-f", "json",
    ]
    .map(str::to_owned)
    .into();
    let env = amivuln::app::Env {
        cwd: home.path().to_owned(),
        home: Some(home.path().to_owned()),
        xdg_config_home: None,
        xdg_cache_home: Some(home.path().join("cache")),
        xdg_data_home: None,
        os_release: None,
        ostree_booted: false,
        no_color: true,
        stdout_is_tty: false,
        now,
    };
    let (code, out) = tokio::task::spawn_blocking(move || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = amivuln::app::run(&args, &env, &mut out, &mut err);
        (code, out)
    })
    .await
    .unwrap();
    (code as i32, serde_json::from_slice(&out).unwrap())
}

/// 2026-11-28, while every release these tests date is supported.
const SUPPORTED_DAY: i64 = 1_795_824_000;

#[tokio::test(flavor = "multi_thread")]
async fn a_rhel_10_host_is_judged_by_its_minor_release() {
    let (_server, home) = rhel10_osv().await;
    // Above the 10.1 fix and below the 10.2 one: vulnerable on 10.2.
    let (code, v) = ask_at(
        &home,
        SUPPORTED_DAY,
        "rhel:10.2",
        "openssl@1:3.5.5-2.el10_2",
    )
    .await;
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["host"]["os_version"], "10.2");
    let status = &v["targets"][0]["findings"][0]["distro_status"];
    assert_eq!(status["state"], "affected", "{v}");
    assert_eq!(status["fixed_in"], "1:3.5.5-3.el10_2", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_past_its_support_keeps_findings_and_exits_two() {
    let (_server, home) = rhel10_osv().await;
    // 2035-06-01, the day after RHEL 10's maintenance support ends.
    let (code, v) = ask_at(
        &home,
        2_064_268_800,
        "rhel:10.2",
        "openssl@1:3.5.5-2.el10_2",
    )
    .await;
    assert_eq!(code, 2, "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
    assert!(
        v["sources"][0]["detail"]
            .as_str()
            .unwrap()
            .starts_with("Red Hat Enterprise Linux 10.2 is past its support (last day 2035-05-31)"),
        "{v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rhel_10_without_a_minor_release_is_never_complete() {
    let (_server, home) = rhel10_osv().await;
    let (code, v) = ask_ubuntu(&home, "rhel:10", "openssl@1:3.5.5-2.el10_2").await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert!(v.to_string().contains("--distro rhel:10.N"), "{v}");
}

/// Rocky Linux files many advisories under the source package alone, so a
/// package given without one cannot be called complete.
#[tokio::test(flavor = "multi_thread")]
// TODO(date): the release ends in 2032; move the mock and --distro to a
// newer-than-the-table release then (the mock matches by prefix today).
async fn a_rocky_package_without_its_source_is_never_complete() {
    let (server, home) = rhel10_osv().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_string_contains("\"ecosystem\":\"Rocky Linux:9\""))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"results": [{"vulns": [{"id": "RHSA-2026:0001"}]}]}),
            ),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    let (code, v) = ask_ubuntu(&home, "rocky:9", "openssl-libs@1:3.0.7-1.el9").await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert!(v.to_string().contains("source package"), "{v}");
    // A source named without its release cannot be compared either.
    let (code, v) = ask_ubuntu(
        &home,
        "rocky:9",
        "pkg:rpm/rocky/openssl-libs@3.0.7-1.el9?epoch=1&upstream=openssl",
    )
    .await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    let (code, v) = ask_ubuntu(
        &home,
        "rocky:9",
        "pkg:rpm/rocky/openssl-libs@3.0.7-1.el9?epoch=1&upstream=openssl-3.0.7-1.el9.src.rpm",
    )
    .await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
}

/// An OSV with one fix of CVE-2026-0001 in openssl for `ecosystem`, and a
/// mirror that has nothing.
async fn el10_osv(ecosystem: &str, required: bool) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .iter()
                .map(|_| serde_json::json!({"vulns": [{"id": "ALSA-2026:0001"}]}))
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/ALSA-2026:0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "ALSA-2026:0001",
            "upstream": ["CVE-2026-0001"],
            "affected": [{
                "package": {"name": "openssl", "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "1:3.5.1-8.el10_1"}
                ]}]
            }]
        })))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.rocky_errata]\nenabled = false\nrequired = false\n[sources.distro]\nurl = \"{0}\"\n\
             fallback = [\"{0}/mirror\"]\nrequired = {required}\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

/// A Rocky Linux module package is judged by the stream Rocky's advisories
/// name for each build, not by the product's major version (ADR-0035): the
/// `nginx:1.24` fix of a CVE does not judge an `nginx:1.22` package, though
/// both are 1.x.
async fn rocky_module_server(apollo_answers: bool) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .iter()
                .map(|_| {
                    serde_json::json!({"vulns": [{"id": "RLSA-2026:0001"}, {"id": "RLSA-2026:0002"}]})
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    for (id, cve, fix) in [
        (
            "RLSA-2026:0001",
            "CVE-2026-0001",
            "2:1.22.1-9.module+el9.5.0+100+aaaa",
        ),
        (
            "RLSA-2026:0002",
            "CVE-2026-0002",
            "2:1.24.0-1.module+el9.5.0+200+bbbb",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/osv/v1/vulns/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id,
                "upstream": [cve],
                "affected": [{
                    "package": {"name": "nginx", "ecosystem": "Rocky Linux:9"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": fix}
                    ]}]
                }]
            })))
            .mount(&server)
            .await;
    }
    if apollo_answers {
        for (id, build, stream) in [
            (
                "RLSA-2026:0001",
                "nginx-2:1.22.1-9.module+el9.5.0+100+aaaa.x86_64.rpm",
                "1.22",
            ),
            (
                "RLSA-2026:0002",
                "nginx-2:1.24.0-1.module+el9.5.0+200+bbbb.x86_64.rpm",
                "1.24",
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v3/advisories/{id}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "packages": [{"nevra": build, "module_name": "nginx", "module_stream": stream}]
                })))
                .mount(&server)
                .await;
        }
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.rocky_errata]\nenabled = false\nrequired = false\n[sources.distro]\nurl = \"{0}/osv\"\n\
             [sources.rocky_modules]\nrequired = true\nurl = \"{0}\"\n\
             [sources.rhel_unpatched]\nenabled = false\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let bom = serde_json::json!({"bomFormat": "CycloneDX", "components": [
        {"purl": "pkg:rpm/rocky/nginx@1.22.1-3.module%2Bel9.4.0%2B50%2Bcccc?epoch=2",
         "properties": [{"name": "syft:metadata:modularityLabel",
                         "value": "nginx:1.22:9040020240101000000:cccc"}]},
    ]});
    std::fs::write(home.path().join("bom.json"), bom.to_string()).unwrap();
    (server, home)
}

async fn ask_rocky_sbom(home: &tempfile::TempDir) -> (Option<i32>, serde_json::Value) {
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args(["--distro", "rocky:9", "--sbom"])
        .arg(home.path().join("bom.json"))
        .args(["-f", "json"]);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    (out.status.code(), json(&out))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rocky_module_fix_judges_by_the_stream_its_advisory_names() {
    let (_server, home) = rocky_module_server(true).await;
    let (_code, v) = ask_rocky_sbom(&home).await;
    let target = &v["targets"][0];
    let ids = |key: &str| -> Vec<String> {
        target[key]
            .as_array()
            .map(|l| {
                l.iter()
                    .map(|f| f["id"].as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    // The 1.22 fix is above the installed build; the 1.24 one is another stream's.
    assert_eq!(ids("findings"), ["CVE-2026-0001"], "{v}");
    assert_eq!(ids("unverified"), ["CVE-2026-0002"], "{v}");
    let apollo = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "apollo")
        .unwrap();
    assert_eq!(apollo["status"], "ok", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rocky_module_streams_that_cannot_be_read_make_the_result_incomplete() {
    let (_server, home) = rocky_module_server(false).await;
    let (code, v) = ask_rocky_sbom(&home).await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    let apollo = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "apollo")
        .unwrap();
    assert_eq!(apollo["status"], "failed", "{v}");
}

/// An `AlmaLinux` module package is judged by the stream the errata name for
/// each build (ADR-0036), not by the product's major version.
async fn alma_module_server(errata: Option<&str>) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/osv/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .iter()
                .map(|_| {
                    serde_json::json!({"vulns": [{"id": "ALSA-2026:0001"}, {"id": "ALSA-2026:0002"}]})
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    for (id, cve, fix) in [
        (
            "ALSA-2026:0001",
            "CVE-2026-0001",
            "2:1.22.1-9.module_el9.5.0+100+aaaa1111.alma.1",
        ),
        (
            "ALSA-2026:0002",
            "CVE-2026-0002",
            "2:1.24.0-1.module_el9.5.0+200+bbbb2222.alma.1",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/osv/v1/vulns/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id,
                "upstream": [cve],
                "affected": [{
                    "package": {"name": "nginx", "ecosystem": "AlmaLinux:9"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": fix}
                    ]}]
                }]
            })))
            .mount(&server)
            .await;
    }
    if let Some(errata) = errata {
        Mock::given(method("GET"))
            .and(path("/9/errata.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(errata.to_owned()))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.distro]\nurl = \"{0}/osv\"\n\
             [sources.alma_modules]\nrequired = true\nurl = \"{0}\"\n\
             [sources.rhel_unpatched]\nenabled = false\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let bom = serde_json::json!({"bomFormat": "CycloneDX", "components": [
        {"purl": "pkg:rpm/almalinux/nginx@1.22.1-3.module_el9.4.0%2B50%2Bcccc3333?epoch=2",
         "properties": [{"name": "syft:metadata:modularityLabel",
                         "value": "nginx:1.22:9040020240101000000:cccc3333"}]},
    ]});
    std::fs::write(home.path().join("bom.json"), bom.to_string()).unwrap();
    (server, home)
}

const ALMA_ERRATA: &str = r#"[
  {"updateinfo_id":"ALSA-2026:0001","pkglist":{"module":{"name":"nginx","stream":"1.22"},
    "packages":[{"version":"1.22.1","release":"9.module_el9.5.0+100+aaaa1111.alma.1"}]}},
  {"updateinfo_id":"ALSA-2026:0002","pkglist":{"module":{"name":"nginx","stream":"1.24"},
    "packages":[{"version":"1.24.0","release":"1.module_el9.5.0+200+bbbb2222.alma.1"}]}}]"#;

async fn ask_alma_sbom(home: &tempfile::TempDir) -> (Option<i32>, serde_json::Value) {
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args(["--distro", "alma:9", "--sbom"])
        .arg(home.path().join("bom.json"))
        .args(["-f", "json"]);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    (out.status.code(), json(&out))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_alma_module_fix_judges_by_the_stream_its_errata_name() {
    let (_server, home) = alma_module_server(Some(ALMA_ERRATA)).await;
    let (_code, v) = ask_alma_sbom(&home).await;
    let target = &v["targets"][0];
    let ids = |key: &str| -> Vec<String> {
        target
            .get(key)
            .and_then(serde_json::Value::as_array)
            .map(|l| {
                l.iter()
                    .map(|f| f["id"].as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(ids("findings"), ["CVE-2026-0001"], "{v}");
    assert_eq!(ids("unverified"), ["CVE-2026-0002"], "{v}");
    let src = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "alma-errata")
        .unwrap();
    assert_eq!(src["status"], "ok", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn alma_module_streams_that_cannot_be_read_make_the_result_incomplete() {
    let (_server, home) = alma_module_server(None).await;
    let (code, v) = ask_alma_sbom(&home).await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    let src = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "alma-errata")
        .unwrap();
    assert_eq!(src["status"], "failed", "{v}");
}

/// `AlmaLinux` 10's errata leave binary packages out: a package they do not name
/// reads as clean, so the result is never complete (ADR-0024).
#[tokio::test(flavor = "multi_thread")]
async fn an_alma_10_result_is_never_complete() {
    // The source is required whatever the configuration says.
    for required in [true, false] {
        let (_server, home) = el10_osv("AlmaLinux:10", required).await;
        for (target, found) in [
            ("openssl@1:3.5.1-7.el10_1", 1),
            ("openssl@1:3.5.1-8.el10_1", 0),
        ] {
            let (code, v) = ask_ubuntu(&home, "alma:10", target).await;
            assert_eq!(code, Some(2), "{v}");
            assert_eq!(v["complete"], false, "{v}");
            let findings = v["targets"][0]["findings"].as_array().unwrap();
            assert_eq!(findings.len(), found, "the findings are kept: {v}");
            let osv = v["sources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == "osv")
                .unwrap();
            assert_eq!(osv["status"], "failed", "{v}");
            assert_eq!(osv["required"], true, "{v}");
            assert!(
                osv["detail"].as_str().unwrap().contains("binary packages"),
                "{v}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
// TODO(date): release 10 ends in 2035; update the mock and --distro then.
async fn a_rocky_10_result_is_a_complete_lower_bound() {
    let (_server, home) = el10_osv("Rocky Linux:10", true).await;
    let (code, v) = ask_ubuntu(
        &home,
        "rocky:10",
        "pkg:rpm/rocky/openssl@3.5.1-7.el10_1?epoch=1&upstream=openssl-3.5.1-7.el10_1.src.rpm",
    )
    .await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
    let unfixed = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "redhat-oval")
        .unwrap();
    assert_eq!(unfixed["status"], "skipped", "{v}");
    assert!(
        unfixed["detail"]
            .as_str()
            .unwrap()
            .contains("Rocky Linux 10"),
        "{v}"
    );
}

/// Debian, Ubuntu, Alpine and openSUSE file advisories by source package: a
/// binary's name finds nothing, which says nothing about the package.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_name_without_its_source_is_never_clean() {
    let (_server, home) = ubuntu_osv().await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "libssl3@0.0.1-1").await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert!(
        v.to_string().contains("no advisory under libssl3"),
        "the name is said: {v}"
    );
    // The same package, with the source its purl names.
    let (code, v) = ask_ubuntu(
        &home,
        "ubuntu:98.10",
        "pkg:deb/ubuntu/libssl3@0.0.1-1?upstream=openssl",
    )
    .await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
}

/// OSV answering one CVE per page for openssl on an interim Ubuntu: the second
/// page is served only with the first one's token, and with `second` as the
/// HTTP status.
async fn paged_osv(second: u16) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    // An empty token is how a last page reads here: no token at all.
    let page = |id: &str, token: &str| serde_json::json!({"results": [{"vulns": [{"id": id}], "next_page_token": token}]});
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_string_contains("\"page_token\":\"second\""))
        .respond_with(ResponseTemplate::new(second).set_body_json(page("UBUNTU-CVE-2026-0002", "")))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(page("UBUNTU-CVE-2026-0001", "second")),
        )
        .with_priority(5)
        .mount(&server)
        .await;
    for n in 1..=2 {
        let id = format!("UBUNTU-CVE-2026-000{n}");
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id,
                "upstream": [format!("CVE-2026-000{n}")],
                "affected": [{
                    "package": {"name": "openssl", "ecosystem": "Ubuntu:98.10"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
                }]
            })))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

/// OSV cuts a long answer into pages: reading the first one alone reports a
/// vulnerable package as having fewer CVEs, or none of the newest.
#[tokio::test(flavor = "multi_thread")]
async fn every_page_of_an_osv_answer_is_read() {
    let (_server, home) = paged_osv(200).await;
    // Twice: the second run answers from the cache and must be as complete.
    for run in 1..=2 {
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@0.0.1-1").await;
        assert_eq!(code, Some(0), "run {run}: {v}");
        assert_eq!(v["complete"], true, "run {run}: {v}");
        let ids: Vec<_> = v["targets"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 2, "run {run}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_osv_page_that_cannot_be_read_is_never_complete() {
    let (_server, home) = paged_osv(500).await;
    for run in 1..=2 {
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@0.0.1-1").await;
        assert_eq!(code, Some(2), "run {run}: {v}");
        assert_eq!(v["complete"], false, "run {run}: {v}");
        assert!(v.to_string().contains("page"), "run {run}: {v}");
        // What was read is still reported.
        assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
    }
}

/// A line of a package list may be a purl, which can name the source package a
/// `name@version` line cannot.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_list_line_may_be_a_purl_naming_the_source() {
    let (_server, home) = ubuntu_osv().await;
    let list = home.path().join("list.txt");
    std::fs::write(
        &list,
        "# exported with dpkg-query\npkg:deb/ubuntu/libssl3@0.0.1-1?upstream=openssl\n\
         openssl@9.9.9-1\n",
    )
    .unwrap();
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .args(["--distro", "ubuntu:98.10", "-f", "json", "--packages-from"])
        .arg(&list);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let v = json(&out);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    let libssl = v["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["package"]["name"] == "libssl3")
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(libssl["findings"][0]["id"], "CVE-2026-0001", "{v}");
}

/// A new openSUSE release has advisories for few packages: one that has none
/// does not mean OSV holds no data for the release.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_leap_with_only_kernel_advisories_is_covered() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    if q["package"]["name"] == "kernel-default" {
                        serde_json::json!({"vulns": [{"id": "openSUSE-SU-2026:0001-1"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    let (code, v) = ask_ubuntu(
        &home,
        "opensuse:98.1",
        "pkg:rpm/opensuse/bash@5.2-1?upstream=bash",
    )
    .await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
}

/// OSV answering Tumbleweed's two kernel sources and one Leap package, each
/// with one advisory under its own name only.
async fn opensuse_kernel_osv() -> (MockServer, tempfile::TempDir) {
    let advisories = [
        (
            "openSUSE:Tumbleweed",
            "kernel-source",
            "2099:0001",
            "7.3.3-1.1",
        ),
        (
            "openSUSE:Tumbleweed",
            "kernel-source-longterm",
            "2099:0002",
            "6.18.16-1.1",
        ),
        (
            "openSUSE:Leap 98.1",
            "kernel-default",
            "2099:0003",
            "6.12.0-160100.8.1",
        ),
        // What the coverage probe finds when the kernel asked about is fixed.
        ("openSUSE:Tumbleweed", "openssl-3", "2099:0004", "3.0.0-1.1"),
    ];
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(move |req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<_> = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .iter()
                .map(|q| {
                    let found: Vec<_> = advisories
                        .iter()
                        .filter(|(eco, name, _, fixed)| {
                            q.pointer("/package/ecosystem").unwrap() == eco
                                && q.pointer("/package/name").unwrap() == name
                                && q.get("version").unwrap() != fixed
                                && q.get("version").unwrap() != "7.3.5-2.2"
                        })
                        .map(|(_, _, id, _)| serde_json::json!({"id": format!("openSUSE-SU-{id}-1")}))
                        .collect();
                    serde_json::json!({ "vulns": found })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(&server)
        .await;
    for (eco, name, id, fixed) in advisories {
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/openSUSE-SU-{id}-1")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": format!("openSUSE-SU-{id}-1"),
                "upstream": [format!("CVE-{}", id.replace(':', "-"))],
                "affected": [{
                    "package": {"name": name, "ecosystem": eco},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
                }]
            })))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

/// Tumbleweed files kernel advisories under the source that ships the kernel
/// tree, while each flavor comes from a `.nosrc.rpm` of its own name.
#[tokio::test(flavor = "multi_thread")]
async fn a_tumbleweed_kernel_flavor_is_judged_by_its_kernel_source() {
    let (_server, home) = opensuse_kernel_osv().await;
    for (target, cve) in [
        (
            "pkg:rpm/opensuse/kernel-default@6.4.0-1.1?upstream=kernel-default-6.4.0-1.1.nosrc.rpm",
            "CVE-2099-0001",
        ),
        (
            "pkg:rpm/opensuse/kernel-longterm@6.12.1-1.1?upstream=kernel-longterm-6.12.1-1.1.nosrc.rpm",
            "CVE-2099-0002",
        ),
        ("kernel-default@6.4.0-1.1", "CVE-2099-0001"),
        ("kernel-longterm@6.12.1-1.1", "CVE-2099-0002"),
    ] {
        let (code, v) = ask_ubuntu(&home, "opensuse:tumbleweed", target).await;
        assert_eq!(code, Some(0), "{target}: {v}");
        assert_eq!(v["complete"], true, "{target}: {v}");
        let findings = v["targets"][0]["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{target}: {v}");
        assert_eq!(findings[0]["id"], cve, "{target}: {v}");
    }
    // A build past the fix is clean, and its name alone does not make it unknown.
    let (code, v) = ask_ubuntu(&home, "opensuse:tumbleweed", "kernel-default@7.3.5-2.2").await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"], serde_json::json!([]), "{v}");
}

/// A binary of a `.nosrc.rpm` source is asked about under that source.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_of_a_nosrc_source_is_judged_by_it() {
    let (_server, home) = opensuse_kernel_osv().await;
    let target = "pkg:rpm/opensuse/kernel-default-devel@6.12.0-160100.5.1\
                  ?upstream=kernel-default-6.12.0-160100.5.1.nosrc.rpm";
    let (code, v) = ask_ubuntu(&home, "opensuse:98.1", target).await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2099-0003", "{v}");
}

/// OSV is asked about the source package at the source package's version.
#[tokio::test(flavor = "multi_thread")]
async fn osv_is_asked_the_source_version_of_a_deb_package() {
    let (_server, home) = ubuntu_osv().await;
    for upstream in ["openssl%400.0.1-1", "openssl@0.0.1-1"] {
        let target = format!("pkg:deb/ubuntu/libssl3@9:9.9-1?upstream={upstream}");
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", &target).await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(v["targets"][0]["findings"][0]["id"], "CVE-2026-0001", "{v}");
    }
}

/// A list or an SBOM that names no package checks nothing, which must not read
/// as clean.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_list_or_sbom_is_never_read_as_clean() {
    let (_server, home) = ubuntu_osv().await;
    let list = home.path().join("list.txt");
    std::fs::write(&list, "# nothing here\n\n").unwrap();
    let sbom = home.path().join("bom.json");
    std::fs::write(&sbom, r#"{"bomFormat":"CycloneDX","components":[]}"#).unwrap();
    for (flag, file) in [("--packages-from", &list), ("--sbom", &sbom)] {
        let mut cmd = Command::cargo_bin("amivuln").unwrap();
        cmd.env_clear()
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/nonexistent")
            .arg("--config")
            .arg(home.path().join("cfg.toml"))
            .args(["--distro", "ubuntu:98.10", "-f", "json", flag])
            .arg(file);
        let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        let v = json(&out);
        assert_eq!(out.status.code(), Some(3), "{flag}: {v}");
        assert_eq!(v["unresolved"][0]["input"], flag, "{v}");
    }
}

/// Whether the bytes of `file` hold `needle`.
fn file_holds(file: &Path, needle: &str) -> bool {
    std::fs::read(file)
        .unwrap()
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// Everything a run printed.
fn printed(o: &std::process::Output) -> String {
    format!("{}{}", stdout(o), String::from_utf8_lossy(&o.stderr))
}

#[tokio::test(flavor = "multi_thread")]
async fn config_show_hides_credentials_and_keeps_hosts() {
    use std::fmt::Write as _;
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let url = |name: &str| format!("https://FAKEUSER:FAKEPASS@{name}.example/x?t=FAKEQUERY");
    let mut config = format!(
        "[network]\nproxy = \"{}\"\n[notify]\nwebhook = \"https://hooks.example/FAKEPATH\"\n",
        url("proxy")
    );
    let mut hosts = vec!["proxy".to_owned(), "hooks".to_owned()];
    for source in [
        "distro",
        "kev",
        "epss",
        "osv",
        "nvd",
        "mitigations",
        "rhel_unpatched",
        "rocky_modules",
        "alma_modules",
    ] {
        let host = source.replace('_', "-");
        let mirror = format!("{host}-mirror");
        writeln!(config, "[sources.{source}]\nurl = \"{}\"", url(&host)).unwrap();
        hosts.push(host);
        if source != "mitigations" {
            writeln!(config, "fallback = [\"{}\"]", url(&mirror)).unwrap();
            hosts.push(mirror);
        }
    }
    let file = sb.path().join("secrets.toml");
    std::fs::write(&file, config).unwrap();
    let mut cmd = sb.cmd_opts(false);
    cmd.arg("--config").arg(&file);
    let out = run(cmd, vec!["config", "show"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", printed(&out));
    let shown = printed(&out);
    assert!(!shown.contains("FAKE"), "{shown}");
    for host in hosts {
        assert!(
            shown.contains(&format!("{host}.example")),
            "{host}: {shown}"
        );
    }
    // What is shown is still a configuration, and says why it differs.
    assert!(shown.contains("# hidden values"), "{shown}");
    std::fs::write(&file, stdout(&out)).unwrap();
    let mut cmd = sb.cmd_opts(false);
    cmd.arg("--config").arg(&file);
    let again = run(cmd, vec!["config", "validate"]).await;
    assert_eq!(again.status.code(), Some(0), "{}", printed(&again));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_url_given_as_a_database_is_not_repeated_with_its_secrets() {
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    for args in [
        vec!["db", "pull", "http://u:FAKE@db.example/db.tar.zst?sig=FAKE"],
        vec![
            "db",
            "verify",
            "https://u:FAKE@db.example/db.tar.zst?sig=FAKE",
        ],
        vec![
            "db",
            "info",
            "https://u:FAKE@db.example/db.tar.zst?sig=FAKE",
        ],
    ] {
        let out = run(sb.cmd(), args.clone()).await;
        let text = printed(&out);
        assert_eq!(out.status.code(), Some(64), "{args:?}: {text}");
        assert!(!text.contains("FAKE"), "{args:?}: {text}");
        assert!(text.contains("db.example"), "{args:?}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configuration_error_does_not_reach_an_mcp_client_with_secrets() {
    let server = MockServer::start().await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let file = sb.path().join("secrets.toml");
    std::fs::write(
        &file,
        "[sources.kev]\nurl = \"http://u:FAKE@mirror.example/kev.json\"\n",
    )
    .unwrap();
    let mut cmd = sb.cmd_opts(false);
    cmd.arg("--config").arg(&file).arg("mcp").write_stdin(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"needs_restart\"}}\n",
    );
    let out = run(cmd, Vec::new()).await;
    let text = printed(&out);
    assert!(!text.contains("FAKE"), "{text}");
    assert!(text.contains("mirror.example"), "{text}");
}

/// Credentials in a source URL are sent to that source and written nowhere:
/// the offline database is a file that is handed to other machines.
#[tokio::test(flavor = "multi_thread")]
async fn url_secrets_stay_out_of_the_cache_and_the_offline_database() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/arch.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ARCH_JSON))
        .mount(&server)
        .await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let secret = server.uri().replace("http://", "http://FAKEUSER:FAKEPASS@");
    let file = sb.path().join("secrets.toml");
    std::fs::write(
        &file,
        format!(
            "[network]\nallow_insecure_http = true\n\
             [sources.distro]\nurl = \"{secret}/arch.json?token=FAKETOKEN\"\n\
             [sources.kev]\nurl = \"{secret}/kev.json\"\n\
             [sources.epss]\nurl = \"{secret}/epss\"\n"
        ),
    )
    .unwrap();
    let data = sb.path().join("data");
    let amivuln = |extra: &[&str]| {
        let mut cmd = sb.cmd_opts(false);
        cmd.env("XDG_DATA_HOME", &data)
            .current_dir(sb.path())
            .arg("--config")
            .arg(&file)
            .args(extra);
        cmd
    };
    let scan = ["djvulibre@3.5.28-6", "--distro", "arch", "-f", "json"];
    let first = run(amivuln(&scan), Vec::new()).await;
    assert_eq!(first.status.code(), Some(0), "{}", printed(&first));
    assert_eq!(json(&first)["complete"], true);
    assert!(!printed(&first).contains("FAKE"), "{}", printed(&first));
    let cache = sb.path().join("cache/amivuln/cache.sqlite");
    assert!(!file_holds(&cache, "FAKE"));

    // An entry as an earlier version wrote it, secret and all.
    amivuln_cache::Cache::open(&cache)
        .unwrap()
        .put(
            "http://u:FAKEOLD@old.example/kev.json",
            b"{}",
            None,
            None,
            0,
        )
        .unwrap();
    let built = run(
        amivuln(&["db", "build", "--archive", "offline.tar.zst"]),
        Vec::new(),
    )
    .await;
    assert_eq!(built.status.code(), Some(0), "{}", printed(&built));
    let pulled = run(amivuln(&["db", "pull", "offline.tar.zst"]), Vec::new()).await;
    assert_eq!(pulled.status.code(), Some(0), "{}", printed(&pulled));
    let installed = data.join("amivuln/offline/db.sqlite");
    assert!(!file_holds(&installed, "FAKE"));

    // The database alone still answers for the same configuration.
    std::fs::remove_file(&cache).unwrap();
    let mut offline = scan.to_vec();
    offline.push("--offline");
    let again = run(amivuln(&offline), Vec::new()).await;
    let report = json(&again);
    assert_eq!(report["complete"], true, "{}", printed(&again));
    assert_eq!(report["targets"], json(&first)["targets"]);
}

/// Without a secret a cache key is the URL, as it was before, so a database
/// built by an earlier version still answers.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_keys_of_plain_urls_do_not_change() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/arch.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ARCH_JSON))
        .mount(&server)
        .await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/arch.json");
    let out = run(sb.cmd(), vec!["djvulibre@3.5.28-6", "--distro", "arch"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", printed(&out));
    let keys = std::cell::RefCell::new(Vec::new());
    amivuln_cache::Cache::open(&sb.path().join("cache/amivuln/cache.sqlite"))
        .unwrap()
        .forget(|k| {
            keys.borrow_mut().push(k.to_owned());
            false
        })
        .unwrap();
    let keys = keys.into_inner();
    for want in ["/arch.json", "/kev.json", "/epss?cve=CVE-"] {
        let want = format!("{}{want}", server.uri());
        assert!(
            keys.iter().any(|k| k.starts_with(&want)),
            "{want}: {keys:?}"
        );
    }
}

/// An Ubuntu package matched by a security notice alone, which states no
/// priority. `record` is how the CVE's own record is answered.
async fn noticed_ubuntu(record: ResponseTemplate) -> (MockServer, tempfile::TempDir) {
    noticed_ubuntu_rated(serde_json::json!([]), record).await
}

/// The same, with `severity` as the notice states it.
async fn noticed_ubuntu_rated(
    severity: serde_json::Value,
    record: ResponseTemplate,
) -> (MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"results": [{"vulns": [{"id": "USN-9999-1"}]}]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/USN-9999-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "USN-9999-1",
            "upstream": ["CVE-2026-0001"],
            "severity": severity,
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Ubuntu:98.10"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0-1"}]}]
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/UBUNTU-CVE-2026-0001"))
        .respond_with(record)
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n[sources.distro]\nurl = \"{}\"\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    (server, home)
}

fn cve_record(extra: &serde_json::Value) -> ResponseTemplate {
    let mut doc = serde_json::json!({
        "id": "UBUNTU-CVE-2026-0001",
        "upstream": ["CVE-2026-0001"],
        "severity": [{"type": "Ubuntu", "score": "medium"}],
        "affected": [{
            "package": {"name": "openssl", "ecosystem": "Ubuntu:98.10"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.5-1"}]}]
        }]
    });
    doc.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    ResponseTemplate::new(200).set_body_json(doc)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_alone_takes_the_priority_of_the_ubuntu_cve_record() {
    let (server, home) = noticed_ubuntu(cve_record(&serde_json::json!({}))).await;
    // Twice: the second run answers from the cache and must rate the same.
    for run in 1..=2 {
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
        assert_eq!(code, Some(0), "run {run}: {v}");
        assert_eq!(v["complete"], true, "run {run}: {v}");
        let finding = &v["targets"][0]["findings"][0];
        assert_eq!(finding["severity"], "medium", "run {run}: {v}");
        // The record rates the CVE and judges nothing: the fix is the notice's.
        assert_eq!(
            finding["distro_status"]["fixed_in"], "2.0-1",
            "run {run}: {v}"
        );
    }
    let asked = server.received_requests().await.unwrap();
    let records = asked
        .iter()
        .filter(|r| r.url.path() == "/v1/vulns/UBUNTU-CVE-2026-0001")
        .count();
    assert_eq!(records, 1);
}

/// A notice covers several releases and names the CVEs of all of them. As for
/// `UBUNTU-CVE-2026-107708`, a CVE record without the release says the notice
/// alone cannot tell, so the CVE is not counted as affected (ADR-0042).
#[tokio::test(flavor = "multi_thread")]
async fn a_cve_whose_record_leaves_the_release_out_is_unverified() {
    for (ecosystem, name, unverified) in [
        ("Ubuntu:99.04", "openssl", true),
        ("Ubuntu:98.10", "curl", true),
        // Fixed through Ubuntu Pro is still a word about the release.
        ("Ubuntu:Pro:98.10:LTS", "openssl", false),
    ] {
        let record = cve_record(&serde_json::json!({"affected": [{
            "package": {"name": name, "ecosystem": ecosystem},
        }]}));
        let (_server, home) = noticed_ubuntu(record).await;
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
        assert_eq!(code, Some(0), "{v}");
        let target = &v["targets"][0];
        let (list, empty) = if unverified {
            ("unverified", "findings")
        } else {
            ("findings", "unverified")
        };
        assert_eq!(
            target[list][0]["id"], "CVE-2026-0001",
            "{ecosystem} {name}: {v}"
        );
        assert_eq!(target[list][0]["severity"], "medium", "{v}");
        assert_eq!(target[empty], serde_json::json!([]), "{v}");
    }
}

/// A CVSS 4 vector is the last resort: the record is still read, and Ubuntu's
/// priority wins over it. Without a priority the vector rates the finding, and
/// a record that cannot be read is still incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn ubuntu_priority_wins_over_a_cvss_4_vector() {
    let vector = serde_json::json!([{"type": "CVSS_V4",
        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]);
    for (record, code, severity) in [
        (cve_record(&serde_json::json!({})), 0, "medium"),
        (ResponseTemplate::new(404), 0, "critical"),
        (ResponseTemplate::new(500), 2, "critical"),
    ] {
        let (_server, home) = noticed_ubuntu_rated(vector.clone(), record).await;
        let (got, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
        assert_eq!(got, Some(code), "{v}");
        assert_eq!(v["targets"][0]["findings"][0]["severity"], severity, "{v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cve_without_an_ubuntu_record_or_priority_stays_unknown() {
    for record in [
        ResponseTemplate::new(404),
        cve_record(&serde_json::json!({"withdrawn": "2026-01-01T00:00:00Z"})),
        cve_record(&serde_json::json!({"severity": []})),
        cve_record(&serde_json::json!({"id": "UBUNTU-CVE-2026-0002"})),
    ] {
        let (_server, home) = noticed_ubuntu(record).await;
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(v["complete"], true, "{v}");
        assert_eq!(v["targets"][0]["findings"][0]["severity"], "unknown", "{v}");
    }
}

/// Offline, a record OSV has none of is an answer too: complete, still
/// unknown.
#[tokio::test(flavor = "multi_thread")]
async fn an_absent_ubuntu_record_is_remembered_offline() {
    let (_server, home) = noticed_ubuntu(ResponseTemplate::new(404)).await;
    let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["severity"], "unknown", "{v}");
    let mut cmd = Command::cargo_bin("amivuln").unwrap();
    cmd.env_clear()
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("PATH", "/nonexistent")
        .arg("--config")
        .arg(home.path().join("cfg.toml"))
        .arg("--offline")
        .args(["--distro", "ubuntu:98.10", "openssl@1.0-1", "-f", "json"]);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let v = json(&out);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["targets"][0]["findings"][0]["severity"], "unknown", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ubuntu_cve_record_that_cannot_be_read_is_never_complete() {
    for record in [
        ResponseTemplate::new(500),
        ResponseTemplate::new(200).set_body_string("not json"),
    ] {
        let (_server, home) = noticed_ubuntu(record).await;
        let (code, v) = ask_ubuntu(&home, "ubuntu:98.10", "openssl@1.0-1").await;
        assert_eq!(code, Some(2), "{v}");
        assert_eq!(v["complete"], false, "{v}");
        // What was read is still reported.
        assert_eq!(v["targets"][0]["findings"][0]["severity"], "unknown", "{v}");
    }
}

/// Runs the binary in `sb` with arguments that name files of the sandbox.
async fn run_paths(mut cmd: Command, args: Vec<String>) -> std::process::Output {
    cmd.args(args);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

/// An empty list, and an SBOM with a package of the fixtures beside a component
/// that cannot be checked.
fn unread_inputs(sb: &Sandbox, version: &str) -> (String, String) {
    let empty = sb.path().join("empty.txt");
    std::fs::write(&empty, "# nothing here\n").unwrap();
    let sbom = sb.path().join("partial.cdx.json");
    std::fs::write(
        &sbom,
        format!(
            r#"{{"bomFormat":"CycloneDX","components":[
            {{"purl":"pkg:rpm/fedora/python3-multipart@{version}"}},
            {{"purl":"pkg:npm/left-pad@1.3.0"}}]}}"#
        ),
    )
    .unwrap();
    (empty.display().to_string(), sbom.display().to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn cve_and_pending_never_read_an_unchecked_input_as_clean() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let (empty, _) = unread_inputs(&sb, "1.3.0-1.fc43");
    for command in [vec!["cve", "CVE-2026-28356"], vec!["pending"]] {
        let mut args = owned(&command);
        args.extend(owned(&["--distro", "fedora:99", "--packages-from", &empty]));
        let text = run_paths(sb.cmd(), args.clone()).await;
        let shown = stdout(&text);
        assert_eq!(text.status.code(), Some(3), "{command:?}: {shown}");
        assert!(shown.contains("unresolved --packages-from"), "{shown}");
        assert!(
            shown.contains("result: INCOMPLETE (an input could not be checked)"),
            "{shown}"
        );
        args.extend(owned(&["-f", "json"]));
        let out = run_paths(sb.cmd(), args).await;
        assert_eq!(out.status.code(), Some(3), "{command:?}");
        let v = json(&out);
        assert_eq!(v["complete"], false, "{v}");
        assert_eq!(v["unresolved"][0]["input"], "--packages-from", "{v}");
    }
}

/// A CVE no checked package is affected by says nothing about the components
/// that were not checked.
#[tokio::test(flavor = "multi_thread")]
async fn a_cve_is_never_not_affected_while_an_input_is_unchecked() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    // The version that fixes CVE-2026-28356.
    let (_, fixed) = unread_inputs(&sb, "1.3.1-1.fc43");
    let args = |sbom: &str, extra: &[&str]| {
        let mut a = owned(&["cve", "CVE-2026-28356", "--distro", "fedora:99", "--sbom"]);
        a.push(sbom.to_owned());
        a.extend(owned(extra));
        a
    };
    let out = run_paths(sb.cmd(), args(&fixed, &["-f", "json"])).await;
    let v = json(&out);
    assert_eq!(out.status.code(), Some(3), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert_eq!(v["answers"][0]["state"], "unknown", "{v}");
    assert_eq!(v["unresolved"][0]["input"], "sbom:pkg:npm", "{v}");
    let text = run_paths(sb.cmd(), args(&fixed, &[])).await;
    assert!(
        stdout(&text).contains("CVE-2026-28356: not every input could be checked"),
        "{}",
        stdout(&text)
    );

    // What was found stays found: affected, with the unchecked input named.
    let (_, open) = unread_inputs(&sb, "1.3.0-1.fc43");
    let out = run_paths(sb.cmd(), args(&open, &["-f", "json"])).await;
    let v = json(&out);
    assert_eq!(out.status.code(), Some(3), "{v}");
    assert_eq!(v["answers"][0]["state"], "affected", "{v}");
    let mut pending = owned(&["pending", "--distro", "fedora:99", "-f", "json", "--sbom"]);
    pending.push(open);
    let out = run_paths(sb.cmd(), pending).await;
    let v = json(&out);
    assert_eq!(out.status.code(), Some(3), "{v}");
    assert_eq!(v["summary"]["updates"], 1, "{v}");
    assert_eq!(v["complete"], false, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn check_with_an_unresolved_target_is_not_complete() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let args = |format: &str| {
        owned(&[
            "python3-multipart@0:1.3.0-1.fc43",
            "a b@1",
            "--distro",
            "fedora:99",
            "--color",
            "never",
            "-f",
            format,
        ])
    };
    let out = run_paths(sb.cmd(), args("json")).await;
    let v = json(&out);
    assert_eq!(out.status.code(), Some(3), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    for (format, needle) in [
        (
            "summary",
            "result: INCOMPLETE (an input could not be checked)",
        ),
        ("prometheus", "amivuln_run_complete 0"),
        ("markdown", "an input could not be checked"),
    ] {
        let out = run_paths(sb.cmd(), args(format)).await;
        assert!(stdout(&out).contains(needle), "{format}: {}", stdout(&out));
    }
    // The MCP server hands the same report to the agent.
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_target","arguments":{"targets":["a b@1"],"distro":"fedora:99"}}}"#;
    let mut cmd = sb.cmd();
    cmd.arg("mcp").write_stdin(call);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    let report: serde_json::Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(report["complete"], false, "{report}");
}

/// An input a command does not read is refused: answering about the host when
/// something else was asked would read as an answer about it.
#[tokio::test(flavor = "multi_thread")]
async fn an_input_a_command_does_not_read_is_a_usage_error() {
    let sb = Sandbox::new("http://127.0.0.1:9", "/updates");
    let cve = ["cve", "CVE-2026-28356"];
    let mut cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["pending", "--package", "x"], "--package"),
        (
            vec!["pending", "--purl", "pkg:rpm/fedora/x@1-1.fc43"],
            "--purl",
        ),
        ([&cve[..], &["--file", "/bin/true"]].concat(), "--file"),
        ([&cve[..], &["--pid", "1"]].concat(), "--pid"),
    ];
    for command in ["restart", "mcp"] {
        for input in [
            ["--package", "x"],
            ["--container", "x"],
            ["--sbom", "x"],
            ["--packages-from", "x"],
        ] {
            cases.push(([&[command][..], &input[..]].concat(), input[0]));
        }
        cases.push((vec![command, "--kernel"], "--kernel"));
        cases.push((vec![command, "--flatpak"], "--flatpak"));
    }
    cases.push((vec!["mcp", "--distro", "arch"], "--distro"));
    for (args, option) in cases {
        let out = run_paths(sb.cmd(), owned(&args)).await;
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(64), "{args:?}: {err}");
        assert!(
            err.contains("does not read") && err.contains(option),
            "{args:?}: {err}"
        );
    }
}

/// Regression: the `distro=` qualifier was ignored, so a package of another
/// release was judged as the one `--distro` names.
#[tokio::test(flavor = "multi_thread")]
async fn a_purl_of_another_release_is_never_judged_as_this_one() {
    let server = MockServer::start().await;
    mount_fedora(&server).await;
    mount_enrichment(&server).await;
    let sb = Sandbox::new(&server.uri(), "/updates");
    let purl =
        |distro: &str| format!("pkg:rpm/fedora/python3-multipart@1.3.0-1.fc43?distro={distro}");
    let list = sb.path().join("list.txt");
    let sbom = sb.path().join("bom.cdx.json");
    let write = |distro: &str| {
        std::fs::write(&list, format!("{}\n", purl(distro))).unwrap();
        std::fs::write(
            &sbom,
            format!(
                r#"{{"bomFormat":"CycloneDX","components":[{{"purl":"{}"}}]}}"#,
                purl(distro)
            ),
        )
        .unwrap();
    };
    let ask = |input: &[&str]| {
        let mut cmd = sb.cmd();
        cmd.args(input)
            .args(["--distro", "fedora:99", "-f", "json"]);
        async move {
            tokio::task::spawn_blocking(move || cmd.output().unwrap())
                .await
                .unwrap()
        }
    };
    let (list_arg, sbom_arg) = (list.display().to_string(), sbom.display().to_string());
    let files = [["--packages-from", &list_arg], ["--sbom", &sbom_arg]];
    let needle = "the purl says distro=fedora-42";

    write("fedora-42");
    for input in files {
        let out = ask(&input).await;
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(64), "{input:?}: {}", stdout(&out));
        assert!(err.contains(needle), "{input:?}: {err}");
    }
    let other = purl("fedora-42");
    let out = ask(&["--purl", &other]).await;
    let v = json(&out);
    assert_eq!(out.status.code(), Some(3), "{v}");
    assert_eq!(v["targets"], serde_json::json!([]), "{v}");
    assert!(
        v["unresolved"][0]["reason"]
            .as_str()
            .unwrap()
            .contains(needle),
        "{v}"
    );

    // The release agrees: judged as before.
    write("fedora-99");
    let same = purl("fedora-99");
    for input in [files[0], files[1], ["--purl", &same]] {
        let out = ask(&input).await;
        let v = json(&out);
        assert_eq!(out.status.code(), Some(0), "{input:?}: {v}");
        assert_eq!(v["unresolved"], serde_json::json!([]), "{v}");
    }

    // No release to compare with: judged, and said.
    write("fedora-rawhide");
    let rolling = purl("fedora-rawhide");
    for input in [files[0], files[1], ["--purl", &rolling]] {
        let out = ask(&input).await;
        let v = json(&out);
        assert_eq!(out.status.code(), Some(3), "{input:?}: {v}");
        assert_eq!(v["targets"][0]["summary"]["high"], 1, "{v}");
        assert_eq!(v["unresolved"][0]["input"], "distro=fedora-rawhide", "{v}");
    }
}

/// What a hostile value carries to a terminal: an OSC and a CSI sequence (the
/// latter as one C1 character), and a carriage return to rewrite the line.
const HOSTILE: &str = "\u{1b}]0;owned\u{7}\u{9b}2J\rfake";

/// Fails when either stream holds a character a terminal would act on.
fn assert_printable(what: &str, out: &std::process::Output) {
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{what}: {text:?}"
        );
    }
}

/// The same text as a JSON and as a TOML string writes it.
const HOSTILE_ESCAPED: &str = "\\u001b]0;owned\\u0007\\u009b2J\\rfake";

/// A directory of hostile files, and the runs made against them.
struct Hostile {
    dir: tempfile::TempDir,
    offline: String,
}

impl Hostile {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut hostile = Self {
            dir,
            offline: String::new(),
        };
        hostile.offline = hostile.write("offline.toml", "[general]\noffline = true\n");
        hostile
    }

    fn write(&self, name: &str, text: &str) -> String {
        let path = self.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    }

    /// A file that does not exist, with a hostile name.
    fn missing(&self) -> String {
        format!("{}/no{HOSTILE}such", self.dir.path().display())
    }

    /// Runs the binary and checks that what it said is safe to print.
    fn run(&self, args: &[&str]) {
        let out = Command::cargo_bin("amivuln")
            .unwrap()
            .env_clear()
            .env("HOME", self.dir.path())
            .env(
                "XDG_CACHE_HOME",
                self.dir.path().join(format!("cache{HOSTILE}")),
            )
            .env("XDG_DATA_HOME", self.dir.path().join("data"))
            .env("PATH", "/nonexistent")
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .unwrap();
        assert_printable(&format!("{args:?}"), &out);
        assert!(
            !out.stdout.is_empty() || !out.stderr.is_empty(),
            "{args:?} said nothing, so nothing was tried"
        );
    }

    /// A scan for Fedora 43 that stays offline, with `args`. The release is
    /// newer than every date the table has, so the result never depends on
    /// the day the suite runs.
    fn scan(&self, args: &[&str]) {
        let mut full = vec!["--distro", "fedora:99", "--offline", "--color", "never"];
        if !args.contains(&"--config") {
            full.extend(["--config", &self.offline]);
        }
        full.extend(args);
        self.run(&full);
    }
}

/// Regression: errors quoted a purl as it came. The name, the namespace, the
/// version and the type of a purl, in an SBOM and in a package list.
#[test]
fn no_control_character_of_an_sbom_or_a_list_reaches_the_terminal() {
    let hostile = Hostile::new();
    let (h, escaped) = (HOSTILE, HOSTILE_ESCAPED);
    for (i, purl) in [
        format!("pkg:rpm/fedora/x{escaped}@1"),
        format!("pkg:rpm/{escaped}/x@1"),
        format!("pkg:rpm/fedora/x@1{escaped}"),
        format!("pkg:rpm/fedora/{escaped}"),
        format!("pkg:{escaped}/x@1"),
    ]
    .iter()
    .enumerate()
    {
        let sbom = format!(r#"{{"bomFormat":"CycloneDX","components":[{{"purl":"{purl}"}}]}}"#);
        let file = hostile.write(&format!("{i}.json"), &sbom);
        for format in ["summary", "detail", "markdown", "csv"] {
            hostile.scan(&["--sbom", &file, "-f", format]);
        }
    }
    for (i, line) in [
        format!("pkg:rpm/{h}/x@1"),
        format!("pkg:rpm/fedora/x{h}@1"),
        format!("no-version{h}here"),
        format!("x{h}@1"),
        format!("x@1{h}2"),
    ]
    .iter()
    .enumerate()
    {
        let file = hostile.write(&format!("{i}.txt"), &format!("{line}\n"));
        hostile.scan(&["--packages-from", &file]);
    }
}

#[test]
fn no_control_character_of_an_argument_reaches_the_terminal() {
    let hostile = Hostile::new();
    let (h, missing) = (HOSTILE, hostile.missing());
    let purl = format!("pkg:rpm/{h}/x@1");
    let name = format!("x{h}@1");
    hostile.scan(&["--purl", &purl]);
    hostile.scan(&[&name]);
    hostile.scan(&[&missing]);
    hostile.scan(&["--package", &name, "-f", "markdown"]);
    hostile.scan(&["--container", h]);
    hostile.scan(&["x@1", "--format", h]);
    hostile.scan(&["x@1", "--fail-on", h]);
    hostile.scan(&["x@1", &format!("--bogus{h}")]);
    hostile.scan(&["x@1", "--fail-on-epss", h]);
    hostile.scan(&["x@1", "--output", &format!("{missing}/out")]);
    for option in [
        "--sbom",
        "--packages-from",
        "--vex",
        "--baseline",
        "--config",
    ] {
        hostile.scan(&["x@1", option, &missing]);
    }
}

/// VEX, baseline, configuration and ignore files: their errors quote them.
#[test]
fn no_control_character_of_a_file_read_by_the_run_reaches_the_terminal() {
    let hostile = Hostile::new();
    let (h, escaped) = (HOSTILE, HOSTILE_ESCAPED);
    let vex = hostile.write("vex.json", &format!(r#"{{"statements":"{escaped}"}}"#));
    hostile.scan(&["x@1", "--vex", &vex]);
    let baseline = hostile.write("base.json", &format!(r#"{{"schema_version":"{escaped}"}}"#));
    hostile.scan(&["x@1", "--baseline", &baseline]);
    for (i, config) in [
        format!("[general]\noffline = {h}\n"),
        format!("[general]\ncache_ttl = \"{escaped}\"\n"),
        format!("\"{escaped}\" = 1\n"),
    ]
    .iter()
    .enumerate()
    {
        let config = hostile.write(&format!("config{i}.toml"), config);
        hostile.scan(&["x@1", "--config", &config]);
    }
    let entry = |expires: &str| {
        format!(
            "[[ignore]]\nid = \"{escaped}\"\nreason = \"r\"\nowner = \"o\"\nexpires = \"{expires}\"\n"
        )
    };
    for (i, ignore) in [
        entry("2001-01-01"),
        entry("soon"),
        format!("ignore = \"{escaped}\"\n"),
    ]
    .iter()
    .enumerate()
    {
        let ignore = hostile.write(&format!("ignore{i}.toml"), ignore);
        let config = hostile.write(
            &format!("with-ignore{i}.toml"),
            &format!("ignore_file = \"{ignore}\"\n"),
        );
        hostile.scan(&["x@1", "--config", &config]);
    }
}

/// The commands about local files. A manifest of the offline database is data
/// from whoever built the archive.
#[test]
fn no_control_character_of_the_database_or_a_path_reaches_the_terminal() {
    let hostile = Hostile::new();
    let missing = hostile.missing();
    let cache = hostile.dir.path().join("db.sqlite");
    amivuln_cache::Cache::open(&cache).unwrap();
    let archive = hostile.dir.path().join("db.tar.zst");
    amivuln_cache::offline::pack(&cache, &archive, HOSTILE, 0).unwrap();
    let archive = archive.display().to_string();
    for action in ["info", "verify"] {
        hostile.run(&["db", action, &archive]);
        hostile.run(&["db", action, &missing]);
    }
    hostile.run(&["db", "pull", &missing]);
    hostile.run(&["config", "init", "--path", &format!("{missing}.toml")]);
    hostile.run(&["config", "show", "--config", &hostile.offline]);
    hostile.run(&["config", "validate", "--config", &missing]);
    hostile.run(&["cache", "info"]);
    hostile.run(&["cache", "clear"]);
}

/// What a message quotes cannot start a line that passes for one of the
/// program's own.
#[test]
fn quoted_input_cannot_forge_a_line_of_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let sbom = dir.path().join("bom.json");
    std::fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","components":[{"purl":"pkg:rpm/a\nresult: complete\n/x@1"}]}"#,
    )
    .unwrap();
    let out = Command::cargo_bin("amivuln")
        .unwrap()
        .env_clear()
        .env("HOME", dir.path())
        .args(["--distro", "fedora:99", "--offline", "--sbom"])
        .arg(&sbom)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.lines().skip(1).all(|line| line.starts_with("  ")),
        "{err}"
    );
}

#[test]
fn the_mcp_server_echoes_no_control_character() {
    let dir = tempfile::tempdir().unwrap();
    let escaped = "\\u001b]0;owned\\u0007\\u009b2J\\rfake";
    let call = |name: &str, arguments: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
        )
    };
    let input = [
        call(escaped, "{}"),
        call("check_cve", &format!(r#"{{"{escaped}":1}}"#)),
        call("check_target", &format!(r#"{{"targets":["{escaped}"]}}"#)),
        call(
            "check_target",
            &format!(r#"{{"targets":["x"],"distro":"{escaped}"}}"#),
        ),
        format!(r#"{{"jsonrpc":"2.0","id":"{escaped}","method":"{escaped}"}}"#),
    ]
    .join("\n");
    let out = Command::cargo_bin("amivuln")
        .unwrap()
        .env_clear()
        .env("HOME", dir.path())
        .arg("mcp")
        .write_stdin(input)
        .output()
        .unwrap();
    let replies = stdout(&out);
    assert_eq!(replies.lines().count(), 5, "{replies}");
    // The replies are JSON, which escapes the C0 characters and echoes the
    // request id with its value: what is checked is that none is written raw.
    assert!(
        !replies.chars().any(|c| c < ' ' && c != '\n'),
        "{replies:?}"
    );
}

/// On a host that is not identified, a container that cannot be read says why
/// and exits 3; it used to complain about the host's distribution.
#[test]
fn an_unread_container_on_an_unknown_host_names_the_container() {
    let home = tempfile::tempdir().unwrap();
    let env = amivuln::app::Env {
        cwd: home.path().to_owned(),
        home: Some(home.path().to_owned()),
        xdg_config_home: None,
        xdg_cache_home: Some(home.path().join("cache")),
        xdg_data_home: None,
        os_release: None,
        ostree_booted: false,
        no_color: true,
        stdout_is_tty: false,
        now: SUPPORTED_DAY,
    };
    let args = ["amivuln", "--container", "amivuln-no-such-container"].map(str::to_owned);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = amivuln::app::run(&args, &env, &mut out, &mut err);
    let err = String::from_utf8_lossy(&err);
    assert_eq!(code as i32, 3, "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("--container amivuln-no-such-container"),
        "{err}"
    );
}

/// A Rocky Linux package below a fix that only Rocky's updateinfo names
/// (ADR-0040), against an OSV that names another CVE of it.
async fn rocky_errata_scan(extra: &str, published: bool) -> (Option<i32>, serde_json::Value) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|req: &wiremock::Request| {
            let asked: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let count = asked
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .unwrap()
                .len();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": vec![serde_json::json!({"vulns": [{"id": "RLSA-2026:9"}]}); count]
            }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/RLSA-2026:9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "RLSA-2026:9",
            "upstream": ["CVE-2026-0001"],
            "affected": [{
                "package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "1:3.0.7-30.el9"}
                ]}]
            }]
        })))
        .mount(&server)
        .await;
    if published {
        Mock::given(method("GET"))
            .and(path_regex(
                "^/api/v3/updateinfo/rocky-linux/9/[A-Za-z]+/updateinfo.xml$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<updates><update><id>RLSA-2026:1</id><severity>Important</severity>\
                 <references><reference id=\"CVE-2026-0007\" type=\"cve\"/></references>\
                 <pkglist><collection><package name=\"openssl\" arch=\"x86_64\" epoch=\"1\" \
                 version=\"3.5.8\" release=\"1.el9_8\"/></collection></pkglist></update></updates>",
            ))
            .mount(&server)
            .await;
    }
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("cfg.toml"),
        format!(
            "[network]\nallow_insecure_http = true\nretries = 0\n\
             [sources.distro]\nurl = \"{0}\"\n[sources.rocky_errata]\nurl = \"{0}\"\n{extra}\
             [sources.rhel_unpatched]\nenabled = false\n\
             [sources.kev]\nenabled = false\n[sources.epss]\nenabled = false\n",
            server.uri()
        ),
    )
    .unwrap();
    ask_ubuntu(
        &home,
        "rocky:9",
        "pkg:rpm/rocky/openssl@3.0.7-24.el9?epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm",
    )
    .await
}

fn errata_status(v: &serde_json::Value) -> &str {
    v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "rocky-errata")
        .and_then(|s| s["status"].as_str())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rocky_fix_that_osv_leaves_out_is_reported() {
    let (code, v) = rocky_errata_scan("", true).await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(errata_status(&v), "ok", "{v}");
    // Sorted by severity: the one only Rocky names is rated, OSV's is not.
    let findings = &v["targets"][0]["findings"];
    assert_eq!(findings[0]["id"], "CVE-2026-0007", "{v}");
    assert_eq!(findings[1]["id"], "CVE-2026-0001", "{v}");
    assert!(findings[0].to_string().contains("1:3.5.8-1.el9_8"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_rockys_advisories_the_result_is_not_complete() {
    let (code, v) = rocky_errata_scan("required = true\n", false).await;
    assert_eq!(code, Some(2), "{v}");
    assert_eq!(v["complete"], false, "{v}");
    assert_eq!(errata_status(&v), "failed", "{v}");
    // Turned off by the user, it is said and does not fail the run.
    let (code, v) = rocky_errata_scan("enabled = false\nrequired = false\n", false).await;
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(errata_status(&v), "skipped", "{v}");
}

/// Alpine's `secdb` and tracker page for curl, and OSV's answers. Without
/// `tracker_up` the tracker refuses.
async fn mount_alpine(server: &MockServer, tracker_up: bool) {
    let secdb = r#"{"packages":[{"pkg":{"name":"curl","secfixes":{
        "0":["CVE-2026-1001"],"8.0.0-r0":["CVE-2026-1002"],"9.0.0-r0":["CVE-2026-1003"]}}}]}"#;
    let tracker = r#"{"cpeMatch":[
        {"vuln":"x/CVE-2026-1001","minimumVersion":"1","minimumVersionOp":">=","maximumVersion":"9","maximumVersionOp":"<"},
        {"vuln":"x/CVE-2026-1002","minimumVersion":"1","minimumVersionOp":">=","maximumVersion":"9","maximumVersionOp":"<"},
        {"vuln":"x/CVE-2026-1004","minimumVersion":"1","minimumVersionOp":">=","maximumVersion":"9","maximumVersionOp":"<"}]}"#;
    mount_enrichment(server).await;
    for repo in ["main", "community"] {
        let body = if repo == "main" {
            secdb
        } else {
            r#"{"packages":[]}"#
        };
        Mock::given(method("GET"))
            .and(path(format!("/alpine/v3.22/{repo}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/alpine/srcpkg/curl"))
        .respond_with(if tracker_up {
            ResponseTemplate::new(200).set_body_string(tracker)
        } else {
            ResponseTemplate::new(403)
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/osv/v1/query"))
        .and(body_string_contains("github.com/curl/curl.git"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"vulns":[{"id":"CVE-2026-1005"}]}"#),
        )
        .mount(server)
        .await;
    // The probe that tells whether OSV has the release at all.
    Mock::given(method("POST"))
        .and(path("/updates/v1/querybatch"))
        .and(body_string_contains("0.0.1-r0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"results":[{"vulns":[{"id":"ALPINE-CVE-2000-0001"}]}]}"#),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/updates/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"results":[{}]}"#))
        .mount(server)
        .await;
}

/// Alpine lists released fixes only: what is still open comes from its
/// tracker and from upstream records, and Alpine's own word wins (ADR-0045).
#[tokio::test(flavor = "multi_thread")]
async fn alpine_reports_what_it_has_not_fixed() {
    for tracker_up in [true, false] {
        let server = MockServer::start().await;
        mount_alpine(&server, tracker_up).await;
        let sb = Sandbox::new(&server.uri(), "/updates");
        let out = run(
            sb.cmd(),
            vec!["curl@8.14.1-r1", "--distro", "alpine:3.22", "-f", "json"],
        )
        .await;
        let v = json(&out);
        let found: Vec<(&str, Option<&str>)> = v["targets"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["id"].as_str().unwrap(),
                    x["distro_status"]["fixed_in"].as_str(),
                )
            })
            .collect();
        // 1001 never applied and 1002 is fixed below the installed build.
        let mut expected = vec![("CVE-2026-1003", Some("9.0.0-r0")), ("CVE-2026-1005", None)];
        if tracker_up {
            expected.insert(1, ("CVE-2026-1004", None));
        }
        assert_eq!(found, expected, "{v}");
        let note = v["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "alpine-unfixed")
            .unwrap();
        assert_eq!(
            note["status"],
            if tracker_up { "ok" } else { "failed" },
            "{v}"
        );
        assert_eq!(v["complete"], tracker_up, "{v}");
        if tracker_up {
            // busybox has no page: the answer is kept for an offline run.
            Mock::given(method("GET"))
                .and(path("/alpine/srcpkg/busybox"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/osv/v1/query"))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&server)
                .await;
            let args = vec![
                "curl@8.14.1-r1",
                "busybox@1.37.0-r0",
                "--distro",
                "alpine:3.22",
                "-f",
                "json",
            ];
            run(sb.cmd(), args.clone()).await;
            let offline = run(sb.cmd(), [args, vec!["--offline"]].concat()).await;
            let v = json(&offline);
            assert_eq!(v["complete"], true, "{v}");
        }
    }
}

/// `updateinfo` lists the last update of a package only: the fixes of the
/// replaced ones come from the changelogs, and without them the result is not
/// complete (ADR-0044).
#[tokio::test(flavor = "multi_thread")]
async fn fedora_fixes_of_replaced_updates_come_from_the_changelog() {
    let other: &[u8] =
        include_bytes!("../../../tests/fixtures/http/fedora-other/2026-12-28/other.xml.zst");
    for served in [true, false] {
        let server = MockServer::start().await;
        let sum = sha256_hex(other);
        Mock::given(path_regex(r"repodata/repomd\.xml$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(repomd().replace(&sha256_hex(OTHER_ZST), &sum)),
            )
            .mount(&server)
            .await;
        if served {
            Mock::given(path_regex(r"x-other\.xml\.zst$"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(other))
                .mount(&server)
                .await;
        }
        mount_fedora(&server).await;
        mount_enrichment(&server).await;
        // The changelog states no severity: the CVE's record in OSV does.
        Mock::given(method("GET"))
            .and(path("/osv/v1/vulns/CVE-2026-8924"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"id":"CVE-2026-8924","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}]}"#,
            ))
            .mount(&server)
            .await;
        let sb = Sandbox::new(&server.uri(), "/updates");
        let out = run(
            sb.cmd(),
            vec![
                "curl@0:8.18.0-4.fc44",
                "--distro",
                "fedora:99",
                "-f",
                "json",
                "--fail-on",
                "critical",
            ],
        )
        .await;
        let v = json(&out);
        let status = v["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "fedora-changelog")
            .unwrap()["status"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(v.to_string().contains("CVE-2026-8924"), served, "{v}");
        assert_eq!(status, if served { "ok" } else { "failed" }, "{v}");
        assert_eq!(v["complete"], served, "{v}");
        // Rated, it violates the policy; without the changelog, incomplete.
        assert_eq!(out.status.code(), Some(if served { 1 } else { 2 }), "{v}");
        let rated = v["targets"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == "CVE-2026-8924" && x["severity"] == "critical");
        assert_eq!(rated, served, "{v}");
    }
}

/// A rebased package's errata list CVEs of code the old version never had:
/// those the CVE's record leaves out are unverified, the rest stay affected
/// (ADR-0046).
#[tokio::test(flavor = "multi_thread")]
async fn a_rebase_does_not_bring_flaws_the_old_version_never_had() {
    let server = MockServer::start().await;
    mount_enrichment(&server).await;
    let advisory = |id: &str, cve: &str| {
        format!(
            r#"{{"id":"{id}","upstream":["{cve}"],"affected":[{{"package":{{"ecosystem":"Rocky Linux:9","name":"openssl"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"1:3.5.1-1.el9"}}]}}]}}]}}"#
        )
    };
    let record = |from: &str| {
        format!(
            r#"{{"containers":{{"cna":{{"affected":[{{"vendor":"OpenSSL","product":"OpenSSL","defaultStatus":"unaffected","versions":[{{"version":"{from}","lessThan":"3.5.1","status":"affected","versionType":"semver"}}]}}]}}}}}}"#
        )
    };
    for (cve, from) in [("CVE-2026-2001", "3.5.0"), ("CVE-2026-2002", "3.0.0")] {
        Mock::given(method("GET"))
            .and(path(format!("/cve/api/cve/{cve}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(record(from)))
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/updates/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"results":[{"vulns":[{"id":"RLSA-2026:0001"},{"id":"RLSA-2026:0002"},{"id":"RLSA-2026:0003"}]}]}"#,
        ))
        .mount(&server)
        .await;
    for (route, body) in [
        (
            "RLSA-2026:0001",
            advisory("RLSA-2026:0001", "CVE-2026-2001"),
        ),
        (
            "RLSA-2026:0002",
            advisory("RLSA-2026:0002", "CVE-2026-2002"),
        ),
        (
            "RLSA-2026:0003",
            advisory("RLSA-2026:0003", "CVE-2026-2003"),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/updates/v1/vulns/{route}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
    }
    let sb = Sandbox::new(&server.uri(), "/updates");
    // Only the advisories and the records answer: nothing else is mocked.
    let mut config = std::fs::read_to_string(sb.path().join("config.toml")).unwrap();
    for source in ["rocky_errata", "rocky_modules", "rhel_unpatched"] {
        config += "[sources.";
        config += source;
        config += "]\nenabled = false\nrequired = false\n";
    }
    config += "[sources.upstream_range]\nurl = \"";
    config += &server.uri();
    config += "/cve\"\n";
    std::fs::write(sb.path().join("config.toml"), config).unwrap();
    let out = run(
        sb.cmd(),
        vec![
            "openssl@1:3.0.7-24.el9",
            "--distro",
            "rocky:9",
            "-f",
            "json",
        ],
    )
    .await;
    let v = json(&out);
    let ids = |key: &str| -> Vec<&str> {
        v["targets"][0][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["id"].as_str().unwrap())
            .collect()
    };
    // 2003 has no record: nothing says the old version lacks it.
    assert_eq!(ids("findings"), ["CVE-2026-2002", "CVE-2026-2003"], "{v}");
    assert_eq!(ids("unverified"), ["CVE-2026-2001"], "{v}");
    assert_eq!(
        v["targets"][0]["unverified"][0]["distro_status"]["vendor_state"],
        "upstream says 3.0.7 is not affected; the fix came with a rebase to 3.5.1",
        "{v}"
    );
}
