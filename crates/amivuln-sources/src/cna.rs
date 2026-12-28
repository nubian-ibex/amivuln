// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a CVE's own record says of an upstream version (ADR-0046).
//!
//! The statement of the project that numbered the flaw, in the CVE 5 record.
//! It is read strictly: anything this module is not sure to understand gives
//! no answer.

use serde::Deserialize;

/// Largest record read.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct Record {
    containers: Containers,
}

#[derive(Deserialize)]
struct Containers {
    cna: Cna,
}

#[derive(Deserialize)]
struct Cna {
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    product: String,
    default_status: Option<String>,
    #[serde(default)]
    versions: Vec<Span>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Span {
    version: String,
    status: String,
    version_type: Option<String>,
    less_than: Option<String>,
    less_than_or_equal: Option<String>,
    changes: Option<serde_json::Value>,
}

/// `1.1.1zj` as `[(1, ""), (1, ""), (1, "zj")]`; letters order by length
/// first, so `z` comes before `za`.
fn key(version: &str) -> Option<Vec<(u32, usize, &str)>> {
    version
        .split('.')
        .map(|part| {
            let digits = part.bytes().take_while(u8::is_ascii_digit).count();
            let (number, letters) = part.split_at_checked(digits)?;
            letters.bytes().all(|b| b.is_ascii_lowercase()).then_some((
                number.parse().ok()?,
                letters.len(),
                letters,
            ))
        })
        .collect()
}

/// Whether the span covers the version, `None` when it cannot be told.
fn covers(span: &Span, installed: &[(u32, usize, &str)]) -> Option<bool> {
    if span.changes.is_some() {
        return None;
    }
    let from = key(&span.version)?;
    let at_least = installed >= from.as_slice();
    // Every bound is read before any is used: one that cannot be compared
    // makes the whole span unreadable.
    Some(match (&span.less_than, &span.less_than_or_equal) {
        (Some(end), None) => {
            let end = key(end)?;
            at_least && installed < end.as_slice()
        }
        (None, Some(end)) => {
            let end = key(end)?;
            at_least && installed <= end.as_slice()
        }
        (None, None) => installed == from.as_slice(),
        (Some(_), Some(_)) => return None,
    })
}

/// Whether the record says a version of a project has the flaw. `name` is both
/// the vendor and the product the record must speak of, as `curl` and
/// `openssl` write theirs. `None` when the record does not answer: another
/// product, no default of "unaffected", a bound that cannot be compared or an
/// unreadable record.
#[must_use]
pub fn states_affected(bytes: &[u8], name: &str, version: &str) -> Option<bool> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let record: Record = serde_json::from_slice(bytes).ok()?;
    let installed = key(version)?;
    let mut answered = false;
    for affected in record.containers.cna.affected {
        if !affected.vendor.eq_ignore_ascii_case(name)
            || !affected.product.eq_ignore_ascii_case(name)
        {
            return None;
        }
        // curl states the same ranges again as commits.
        let spans: Vec<&Span> = affected
            .versions
            .iter()
            .filter(|s| s.version_type.as_deref() != Some("git"))
            .collect();
        if spans.is_empty() {
            continue;
        }
        if affected.default_status.as_deref() != Some("unaffected") {
            return None;
        }
        for span in spans {
            if covers(span, &installed)? && span.status != "unaffected" {
                return Some(true);
            }
        }
        answered = true;
    }
    answered.then_some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(affected: &str) -> Vec<u8> {
        format!(r#"{{"containers":{{"cna":{{"affected":[{affected}]}}}}}}"#).into_bytes()
    }

    const OPENSSL: &str = r#"{"vendor":"OpenSSL","product":"OpenSSL","defaultStatus":"unaffected","versions":[
        {"version":"3.5.0","lessThan":"3.5.10","status":"affected","versionType":"semver"},
        {"version":"1.1.1","lessThan":"1.1.1zk","status":"affected","versionType":"custom"}]}"#;

    #[test]
    fn a_range_is_read_as_the_project_wrote_it() {
        let r = record(OPENSSL);
        for (version, expected) in [
            ("3.5.1", true),
            ("3.5.10", false),
            ("3.0.7", false),
            ("1.1.1", true),
            ("1.1.1z", true),
            ("1.1.1za", true),
            ("1.1.1zk", false),
        ] {
            assert_eq!(
                states_affected(&r, "openssl", version),
                Some(expected),
                "{version}"
            );
        }
    }

    #[test]
    fn a_list_of_versions_and_commit_ranges() {
        let r = record(
            r#"{"vendor":"curl","product":"curl","defaultStatus":"unaffected","versions":[
                {"version":"7.76.1","status":"affected","versionType":"semver"},
                {"version":"8.0.0","lessThanOrEqual":"8.1.0","status":"affected"}]},
              {"vendor":"curl","product":"curl","versions":[
                {"version":"aaaa","lessThan":"bbbb","status":"affected","versionType":"git"}]}"#,
        );
        assert_eq!(states_affected(&r, "curl", "7.76.1"), Some(true));
        assert_eq!(states_affected(&r, "curl", "8.1.0"), Some(true));
        assert_eq!(states_affected(&r, "curl", "7.76.0"), Some(false));
    }

    #[test]
    fn what_is_not_understood_gives_no_answer() {
        let ask = |a: &str| states_affected(&record(a), "openssl", "3.0.7");
        // Another product of the same name, as a binding of a language.
        assert_eq!(ask(&OPENSSL.replacen("\"OpenSSL\"", "\"ruby\"", 1)), None);
        assert_eq!(
            ask(&OPENSSL.replace("\"unaffected\"", "\"affected\"")),
            None
        );
        assert_eq!(ask(&OPENSSL.replace("\"3.5.10\"", "\"*\"")), None);
        assert_eq!(ask(""), None);
        assert_eq!(states_affected(b"<html>", "openssl", "3.0.7"), None);
        assert_eq!(states_affected(&record(OPENSSL), "openssl", "3.0.x"), None);
    }
}
