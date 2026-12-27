// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `contrib/fleet/amivuln-fleet` against an `ssh` and an `scp` that act on
//! this machine: what reaches the report and what stays behind.

// Helpers sit outside `#[test]` functions, where allow-unwrap-in-tests does
// not reach; unwrapping is the intended failure mode of a test.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Runs the script with `HOME` as every remote home; `down` cannot be reached.
fn fleet(root: &Path, amivuln: &str, args: &[&str]) -> Output {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(root.join("home")).unwrap();
    script(
        &bin.join("ssh"),
        r#"while [ "$1" = -o ]; do shift 2; done
[ "$1" != down ] || exit 255
HOST=$1; export HOST; exec sh -c "$2""#,
    );
    script(
        &bin.join("scp"),
        r#"while [ "$1" != "${1#-}" ]; do if [ "$1" = -o ]; then shift 2; else shift; fi; done
exec cp "$1" "${2#*:}""#,
    );
    script(&root.join("amivuln"), amivuln);
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("../contrib/fleet/amivuln-fleet");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    Command::new(tool)
        .arg("-b")
        .arg(root.join("amivuln"))
        .args(args)
        .env("PATH", path)
        .env("HOME", root.join("home"))
        .output()
        .unwrap()
}

fn left_behind(root: &Path) -> usize {
    std::fs::read_dir(root.join("home")).unwrap().count()
}

#[test]
fn every_host_is_reported_and_the_worst_code_wins() {
    let root = tempfile::tempdir().unwrap();
    // The arguments arrive as they were given, whatever they hold.
    let amivuln = r#"printf '{"args":"%s|%s|%s|%s"}\n' "$1" "$2" "$3" "$4"
printf 'a warning\033[31m\n' >&2
[ "$HOST" = bad ] && exit 1
exit 0"#;
    let out = fleet(
        root.path(),
        amivuln,
        &["ok", "bad", "down", "--", "--package", "a'b $(id)"],
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hosts = report["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[0]["report"]["args"], "-f|json|--package|a'b $(id)");
    assert_eq!(
        (&hosts[0]["exit"], &hosts[1]["exit"]),
        (&0.into(), &1.into())
    );
    assert_eq!(hosts[2]["host"], "down");
    assert_eq!(hosts[2]["exit"], 2);
    assert!(hosts[2]["report"].is_null());
    // The unreachable host makes the run incomplete, over the findings.
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ok: a warning"), "{err}");
    assert!(!err.contains('\u{1b}'), "{err}");
    assert_eq!(left_behind(root.path()), 0);
}

#[test]
fn a_host_without_a_report_was_not_checked() {
    let root = tempfile::tempdir().unwrap();
    let out = fleet(root.path(), "echo '{} {\"hosts\": 1}'", &["one"]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["hosts"][0]["report"].is_null());
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(left_behind(root.path()), 0);
}

#[test]
fn a_host_that_reads_as_an_option_is_refused() {
    let root = tempfile::tempdir().unwrap();
    for host in ["-oProxyCommand=true", "a:b", "a b", ""] {
        let out = fleet(root.path(), "echo '{}'", &["--", "-x"]);
        assert_eq!(out.status.code(), Some(64));
        let out = fleet(root.path(), "echo '{}'", &["ok", host]);
        assert_eq!(out.status.code(), Some(64), "{host:?}");
        assert!(out.stdout.is_empty());
    }
}
