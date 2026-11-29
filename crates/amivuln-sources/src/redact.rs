// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Secrets out of configured URLs, before they are shown or stored.
//!
//! The values are read as text, not by a URL parser: one that a parser refuses
//! is the one most likely to be shown in an error.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// What stands where something was left out.
pub const HIDDEN: &str = "<redacted>";

/// Starts the query of a cache key whose URL had one.
const HASHED: &str = "?sha256-";

/// Ends the host and port of a URL (`\` counts as `/` for HTTP).
const AUTHORITY_END: [char; 4] = ['/', '\\', '?', '#'];

/// Splits off the scheme with its slashes, empty when there is none.
fn split_scheme(value: &str) -> (&str, &str) {
    let named = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    match value.split_once("://") {
        Some((scheme, rest)) if named(scheme) => {
            let rest = rest.trim_start_matches(['/', '\\']);
            value.split_at(value.len() - rest.len())
        }
        _ => ("", value),
    }
}

/// Splits `rest` where its authority ends.
fn split_authority(rest: &str) -> (&str, &str) {
    rest.split_at(rest.find(AUTHORITY_END).unwrap_or(rest.len()))
}

/// Splits what follows the authority into the path, and the query and fragment.
fn split_tail(after: &str) -> (&str, &str) {
    after.split_at(after.find(['?', '#']).unwrap_or(after.len()))
}

/// Whether `authority` reads as a host and port, with no credentials.
fn is_host(authority: &str) -> bool {
    let (named, port) = if let Some(address) = authority.strip_prefix('[') {
        let Some((_, port)) = address.split_once(']') else {
            return false;
        };
        (true, port.strip_prefix(':').unwrap_or(port))
    } else {
        let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
        (host.contains('.') || host == "localhost", port)
    };
    named && !authority.contains('@') && port.bytes().all(|b| b.is_ascii_digit())
}

/// A URL cut for showing it.
struct Shown<'a> {
    /// The scheme, a mark where credentials were, host and port.
    start: String,
    path: &'a str,
    /// The query and the fragment, with their mark.
    tail: &'a str,
}

fn cut(value: &str) -> Shown<'_> {
    let (scheme, rest) = split_scheme(value);
    let (authority, after) = split_authority(rest);
    // An `@` further on, after something that is no host, ends a password
    // written with a `/`, `?` or `#` of its own.
    let at = match after.rfind('@') {
        Some(at) if !is_host(authority) => Some(authority.len() + at),
        _ => authority.rfind('@'),
    };
    let (mark, rest) = match at {
        Some(at) => (format!("{HIDDEN}@"), &rest[at + 1..]),
        None => (String::new(), rest),
    };
    let (host, after) = split_authority(rest);
    let (path, tail) = split_tail(after);
    Shown {
        start: format!("{scheme}{mark}{host}"),
        path,
        tail,
    }
}

/// `value`, a configured URL, as it may be shown: its credentials, query and
/// fragment are hidden and the host stays. A value with none of them is
/// returned as it is.
#[must_use]
pub fn url(value: &str) -> String {
    let Shown {
        mut start,
        path,
        tail,
    } = cut(value);
    // What precedes an `@` in a path may be the end of a password.
    if path.contains('@') {
        let _ = write!(start, "/{HIDDEN}");
        return start;
    }
    start.push_str(path);
    if let Some(mark) = tail.chars().next() {
        let _ = write!(start, "{mark}{HIDDEN}");
    }
    start
}

/// Like [`url`] for a URL whose path is a secret too, as in a webhook: the
/// scheme, host and port are all that stays.
#[must_use]
pub fn webhook(value: &str) -> String {
    let Shown {
        mut start,
        path,
        tail,
    } = cut(value);
    if matches!(path, "" | "/") && tail.is_empty() {
        start.push_str(path);
    } else {
        let _ = write!(start, "/{HIDDEN}");
    }
    start
}

/// The cache key of what `url` answers: the URL without its credentials, and
/// with a digest in place of its query and fragment. A URL with none of them is
/// its own key. Unlike [`url`] it keeps every part that names the resource, so
/// two resources never share a key.
#[must_use]
pub fn key(url: &str) -> String {
    let (scheme, rest) = split_scheme(url);
    let (authority, after) = split_authority(rest);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (path, tail) = split_tail(after);
    let digested = tail
        .strip_prefix(HASHED)
        .is_some_and(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut key = format!("{scheme}{host}{path}");
    if tail.is_empty() || digested {
        key.push_str(tail);
    } else {
        key.push_str(HASHED);
        for byte in Sha256::digest(tail.as_bytes()) {
            let _ = write!(key, "{byte:02x}");
        }
    }
    key
}

/// Whether `stored`, a cache key, holds the credentials or the query of a URL:
/// versions up to 1.3.1 used the URL as it was. The `?cve=` of an EPSS request
/// is amivuln's own and no secret.
#[must_use]
pub fn key_holds_secret(stored: &str) -> bool {
    if !(stored.starts_with("http://") || stored.starts_with("https://")) {
        return false;
    }
    let configured = stored.rsplit_once("?cve=").map_or(stored, |(base, _)| base);
    key(configured) != configured
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_query_and_fragment_are_hidden_and_the_host_stays() {
        for (value, shown) in [
            (
                "https://mirror.example/fedora/linux/updates",
                "https://mirror.example/fedora/linux/updates",
            ),
            (
                "https://FAKEUSER:FAKEPASS@mirror.example:8443/kev.json",
                "https://<redacted>@mirror.example:8443/kev.json",
            ),
            (
                "https://FAKETOKEN@mirror.example",
                "https://<redacted>@mirror.example",
            ),
            (
                "https://mirror.example/x?sig=FAKESIG#FAKEFRAG",
                "https://mirror.example/x?<redacted>",
            ),
            (
                "http://[::1]:8080/x#FAKEFRAG",
                "http://[::1]:8080/x#<redacted>",
            ),
            // Values a parser refuses are shown in errors too.
            (
                "FAKEUSER:FAKEPASS@mirror.example/x?t=FAKE",
                "<redacted>@mirror.example/x?<redacted>",
            ),
            (
                "https:/FAKEUSER:FAKEPASS@mirror.example/x",
                "<redacted>@mirror.example/x",
            ),
            (
                "https:////FAKEUSER:FAKEPASS@mirror.example/x",
                "https:////<redacted>@mirror.example/x",
            ),
            (
                "https://FAKEUSER:FA@KE@mirror.example",
                "https://<redacted>@mirror.example",
            ),
            // A password left unencoded runs past the first slash or mark.
            (
                "https://FAKEUSER:FA/KE@mirror.example/x",
                "https://<redacted>@mirror.example/x",
            ),
            (
                "https://FAKEUSER:12?KE@mirror.example",
                "https://<redacted>@mirror.example",
            ),
            (
                "https://FAKE/TOKEN@mirror.example",
                "https://<redacted>@mirror.example",
            ),
            // An `@` after a plain host leaves the host in sight.
            (
                "https://mirror.example/pool/a@FAKE",
                "https://mirror.example/<redacted>",
            ),
            (
                "https://mirror.example/x?mail=a@FAKE",
                "https://mirror.example/x?<redacted>",
            ),
            ("mirror.example/x", "mirror.example/x"),
        ] {
            let got = url(value);
            assert_eq!(got, shown, "{value}");
            assert!(!got.contains("FAKE"), "{value}: {got}");
        }
    }

    #[test]
    fn a_webhook_shows_its_host_alone() {
        for (value, shown) in [
            (
                "https://hooks.example/services/T0/B0/FAKEPATH",
                "https://hooks.example/<redacted>",
            ),
            (
                "https://FAKEUSER:FAKEPASS@hooks.example:8443?t=FAKE",
                "https://<redacted>@hooks.example:8443/<redacted>",
            ),
            ("https://ntfy.example", "https://ntfy.example"),
            ("https://ntfy.example/", "https://ntfy.example/"),
        ] {
            assert_eq!(webhook(value), shown, "{value}");
        }
    }

    #[test]
    fn a_cache_key_holds_no_secret_and_stays_one_per_resource() {
        // Without a secret the key is the URL, as it always was: an offline
        // database built before still answers.
        for plain in [
            "https://mirror.example/kev.json",
            "https://mirror.example:8443/pool/a@b",
            "http://intranet/pool/a@b",
        ] {
            assert_eq!(key(plain), plain);
        }
        let with = key("https://FAKEUSER:FAKEPASS@mirror.example/x?t=FAKE");
        assert!(!with.contains("FAKE"), "{with}");
        assert!(with.starts_with("https://mirror.example/x?"), "{with}");
        assert_eq!(key(&with), with);
        // New credentials find the same answer, another query does not.
        assert_eq!(with, key("https://other:pw@mirror.example/x?t=FAKE"));
        assert_ne!(with, key("https://mirror.example/x?t=FAKE2"));
        assert_ne!(with, key("https://mirror.example/x"));
        // Slashes beyond two still lead to the credentials.
        assert!(!key("https:////u:FAKE@mirror.example/x").contains("FAKE"));
    }

    #[test]
    fn the_keys_of_earlier_versions_with_a_secret_are_known() {
        for stored in [
            "https://u:p@mirror.example/kev.json",
            "https://mirror.example/kev.json?token=x",
            "https://u@mirror.example/epss?cve=CVE-2024-0001",
            "https://mirror.example/epss?token=x?cve=CVE-2024-0001",
        ] {
            assert!(key_holds_secret(stored), "{stored}");
        }
        for stored in [
            "https://api.first.org/data/v1/epss?cve=CVE-2024-0001,CVE-2024-0002",
            "https://mirror.example/kev.json",
            "osv:{\"queries\":[]}",
            "nvd:cpe:2.3:a:x:y:1",
            &key("https://u:p@mirror.example/x?t=1"),
            &format!("{}?cve=CVE-2024-0001", key("https://m.example/e?t=1")),
        ] {
            assert!(!key_holds_secret(stored), "{stored}");
        }
    }
}
