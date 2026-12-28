// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CVEs Alpine has not fixed (ADR-0045).
//!
//! Alpine's security database (`secdb`) lists released fixes, and what a
//! package is not affected by. What is still open comes from two places:
//! Alpine's security tracker, which gives the version ranges of the CVEs of a
//! source package, and OSV's records of the upstream repository, for the
//! packages whose repository is known.

use std::collections::{BTreeMap, BTreeSet};

use amivuln_version::ApkVersion;
use serde::Deserialize;

use crate::is_cve_id;

/// Largest document read; the tracker's curl page is under 1 MiB.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

/// Why a document could not be read.
#[derive(Debug, thiserror::Error)]
pub enum AlpineError {
    /// The response is larger than [`MAX_BYTES`].
    #[error("the Alpine document is larger than {MAX_BYTES} bytes")]
    TooLarge,
    /// The response is not the JSON expected.
    #[error("the Alpine document is not valid JSON: {0}")]
    Invalid(String),
}

fn parse<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, AlpineError> {
    if bytes.len() > MAX_BYTES {
        return Err(AlpineError::TooLarge);
    }
    serde_json::from_slice(bytes).map_err(|e| AlpineError::Invalid(e.to_string()))
}

#[derive(Deserialize)]
struct RawSecdb {
    packages: Vec<RawEntry>,
}

#[derive(Deserialize)]
struct RawEntry {
    pkg: RawPkg,
}

#[derive(Deserialize)]
struct RawPkg {
    name: String,
    #[serde(default)]
    secfixes: BTreeMap<String, Option<Vec<String>>>,
}

/// What `secdb` says of each source package.
#[derive(Debug, Default)]
pub struct Secdb {
    /// `(version that fixes, CVE)`; version `0` means not affected.
    fixes: BTreeMap<String, Vec<(String, String)>>,
}

impl Secdb {
    /// Adds the packages of one `secdb` file (`main` or `community`).
    ///
    /// # Errors
    ///
    /// Fails on oversized or malformed input.
    pub fn add(&mut self, bytes: &[u8]) -> Result<(), AlpineError> {
        let raw: RawSecdb = parse(bytes)?;
        for entry in raw.packages {
            let list = self.fixes.entry(entry.pkg.name).or_default();
            for (version, ids) in entry.pkg.secfixes {
                for id in ids.into_iter().flatten() {
                    // An entry can carry notes after the id.
                    if let Some(cve) = id.split_whitespace().find(|t| is_cve_id(t)) {
                        list.push((version.clone(), cve.to_owned()));
                    }
                }
            }
        }
        Ok(())
    }

    /// The `(version, CVE)` records of a source package.
    #[must_use]
    pub fn of(&self, origin: &str) -> &[(String, String)] {
        self.fixes.get(origin).map_or(&[], Vec::as_slice)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTracker {
    #[serde(default)]
    cpe_match: Vec<RawMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMatch {
    vuln: String,
    minimum_version: Option<String>,
    minimum_version_op: Option<String>,
    maximum_version: Option<String>,
    maximum_version_op: Option<String>,
}

fn within(installed: &ApkVersion, op: Option<&str>, bound: Option<&str>) -> bool {
    let Some(bound) = bound.filter(|b| !b.is_empty()) else {
        return true;
    };
    let bound: ApkVersion = bound.parse().unwrap_or_else(|never| match never {});
    let order = installed.cmp(&bound);
    match op {
        Some(">=") => order.is_ge(),
        Some(">") => order.is_gt(),
        Some("<=") => order.is_le(),
        Some("<") => order.is_lt(),
        Some("==") => order.is_eq(),
        _ => false,
    }
}

/// The CVEs the tracker's page of a source package gives for a version,
/// without the package revision.
///
/// # Errors
///
/// Fails on oversized or malformed input.
pub fn tracker_cves(bytes: &[u8], version: &str) -> Result<BTreeSet<String>, AlpineError> {
    let raw: RawTracker = parse(bytes)?;
    let installed: ApkVersion = version.parse().unwrap_or_else(|never| match never {});
    Ok(raw
        .cpe_match
        .iter()
        // A range with no bound at all says nothing about a version.
        .filter(|m| {
            [&m.minimum_version, &m.maximum_version]
                .iter()
                .any(|b| b.as_deref().is_some_and(|v| !v.is_empty() && v != "0"))
        })
        .filter(|m| {
            within(
                &installed,
                m.minimum_version_op.as_deref(),
                m.minimum_version.as_deref(),
            ) && within(
                &installed,
                m.maximum_version_op.as_deref(),
                m.maximum_version.as_deref(),
            )
        })
        .filter_map(|m| m.vuln.rsplit('/').next())
        .filter(|id| is_cve_id(id))
        .map(str::to_owned)
        .collect())
}

/// Source packages whose upstream repository OSV follows, checked to answer a
/// query by plain version number.
const UPSTREAM: &[(&str, &str)] = &[
    ("brotli", "https://github.com/google/brotli.git"),
    ("busybox", "https://github.com/mirror/busybox.git"),
    ("c-ares", "https://github.com/c-ares/c-ares.git"),
    ("curl", "https://github.com/curl/curl.git"),
    ("cyrus-sasl", "https://github.com/cyrusimap/cyrus-sasl.git"),
    ("dbus", "https://gitlab.freedesktop.org/dbus/dbus.git"),
    ("expat", "https://github.com/libexpat/libexpat.git"),
    ("file", "https://github.com/file/file.git"),
    ("freetype", "https://github.com/freetype/freetype.git"),
    ("gd", "https://github.com/libgd/libgd.git"),
    ("git", "https://github.com/git/git.git"),
    ("gnupg", "https://github.com/gpg/gnupg.git"),
    ("gnutls", "https://github.com/gnutls/gnutls.git"),
    ("haproxy", "https://github.com/haproxy/haproxy.git"),
    ("icu", "https://github.com/unicode-org/icu.git"),
    ("krb5", "https://github.com/krb5/krb5.git"),
    ("libarchive", "https://github.com/libarchive/libarchive.git"),
    ("libevent", "https://github.com/libevent/libevent.git"),
    ("libgcrypt", "https://github.com/gpg/libgcrypt.git"),
    (
        "libjpeg-turbo",
        "https://github.com/libjpeg-turbo/libjpeg-turbo.git",
    ),
    ("libpng", "https://github.com/pnggroup/libpng.git"),
    ("libssh2", "https://github.com/libssh2/libssh2.git"),
    ("libtasn1", "https://gitlab.com/gnutls/libtasn1.git"),
    ("libuv", "https://github.com/libuv/libuv.git"),
    ("libxml2", "https://gitlab.gnome.org/GNOME/libxml2.git"),
    ("lighttpd", "https://github.com/lighttpd/lighttpd1.4.git"),
    ("musl", "https://git.musl-libc.org/git/musl"),
    ("ncurses", "https://github.com/mirror/ncurses.git"),
    ("nghttp2", "https://github.com/nghttp2/nghttp2.git"),
    ("nginx", "https://github.com/nginx/nginx.git"),
    ("nodejs", "https://github.com/nodejs/node.git"),
    ("openldap", "https://github.com/openldap/openldap.git"),
    ("openssh", "https://github.com/openssh/openssh-portable.git"),
    ("openssl", "https://github.com/openssl/openssl.git"),
    ("openvpn", "https://github.com/OpenVPN/openvpn.git"),
    ("php83", "https://github.com/php/php-src.git"),
    ("python3", "https://github.com/python/cpython.git"),
    ("redis", "https://github.com/redis/redis.git"),
    ("ruby", "https://github.com/ruby/ruby.git"),
    ("samba", "https://github.com/samba-team/samba.git"),
    ("sqlite", "https://github.com/sqlite/sqlite.git"),
    ("sudo", "https://github.com/sudo-project/sudo.git"),
    ("tiff", "https://gitlab.com/libtiff/libtiff.git"),
    ("util-linux", "https://github.com/util-linux/util-linux.git"),
    ("vim", "https://github.com/vim/vim.git"),
    ("xz", "https://github.com/tukaani-project/xz.git"),
    ("zlib", "https://github.com/madler/zlib.git"),
    ("zstd", "https://github.com/facebook/zstd.git"),
];

/// The repository OSV knows the upstream of a source package by.
#[must_use]
pub fn upstream_repository(origin: &str) -> Option<&'static str> {
    UPSTREAM
        .iter()
        .find(|(name, _)| *name == origin)
        .map(|(_, url)| *url)
}

/// The upstream version of an apk version: without the revision and Alpine's
/// suffix. `OpenSSH` writes its patch level `9.9p2` where apk writes `9.9_p2`.
#[must_use]
pub fn upstream_version(version: &str) -> String {
    let version = version.rsplit_once("-r").map_or(version, |(v, _)| v);
    match version.split_once("_p") {
        Some((v, level)) => format!("{v}p{level}"),
        None => version.split('_').next().unwrap_or(version).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECDB: &[u8] = br#"{"packages":[{"pkg":{"name":"openssl","secfixes":{
        "0":["CVE-2022-1292"],"3.5.4-r0":["CVE-2025-9230 (note)","XSA-1"],"3.5.0-r0":null}}}]}"#;

    #[test]
    fn secdb_gives_fixes_and_what_does_not_apply() {
        let mut db = Secdb::default();
        db.add(SECDB).unwrap();
        assert_eq!(
            db.of("openssl"),
            [
                ("0".to_owned(), "CVE-2022-1292".to_owned()),
                ("3.5.4-r0".to_owned(), "CVE-2025-9230".to_owned()),
            ]
        );
        assert!(db.of("curl").is_empty());
        assert!(db.add(b"<html>").is_err());
    }

    #[test]
    fn the_tracker_ranges_are_read_as_written() {
        let page = br#"{"cpeMatch":[
            {"vuln":"https://x/vuln/CVE-2025-0001","minimumVersion":"3.5.0","minimumVersionOp":">=","maximumVersion":"3.5.4","maximumVersionOp":"<"},
            {"vuln":"https://x/vuln/CVE-2025-0002","minimumVersion":"3.4.0","minimumVersionOp":">=","maximumVersion":"3.4.3","maximumVersionOp":"<"},
            {"vuln":"https://x/vuln/CVE-2025-0003","minimumVersion":"0","minimumVersionOp":">=","maximumVersion":"3.5.1","maximumVersionOp":"<="},
            {"vuln":"https://x/vuln/CVE-2025-0004","minimumVersion":null,"minimumVersionOp":"==","maximumVersion":"3.5.1","maximumVersionOp":"=="},
            {"vuln":"https://x/vuln/CVE-2025-0005","minimumVersion":"0","minimumVersionOp":">=","maximumVersion":null,"maximumVersionOp":null}
        ]}"#;
        let found = tracker_cves(page, "3.5.1").unwrap();
        assert_eq!(
            found.iter().map(String::as_str).collect::<Vec<_>>(),
            ["CVE-2025-0001", "CVE-2025-0003", "CVE-2025-0004"]
        );
    }

    #[test]
    fn upstream_names_and_versions() {
        assert_eq!(upstream_version("8.14.1-r1"), "8.14.1");
        assert_eq!(upstream_version("9.9_p2-r0"), "9.9p2");
        assert_eq!(upstream_version("1.2.3_git20250101-r2"), "1.2.3");
        assert_eq!(
            upstream_repository("curl"),
            Some("https://github.com/curl/curl.git")
        );
        assert_eq!(upstream_repository("bash"), None);
    }
}
