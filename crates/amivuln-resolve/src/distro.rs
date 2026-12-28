// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `distro=` qualifier of a purl, compared with the release the package
//! would be judged as.
//!
//! The forms read here are the ones Syft (`debian-12.0`, `rhel-9.6`,
//! `debian` on testing) and Trivy (`redhat-9.6`, `3.20.10` on Alpine,
//! `debian-forky/sid`) write, and the codenames of the purl specification.

use amivuln_core::Ecosystem;

/// What a `distro` value says about a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// The same distribution and release.
    Same,
    /// Another distribution or another release.
    Other,
    /// No release that can be compared.
    Unverified,
}

const DEBIAN_CODENAMES: [(&str, u16); 9] = [
    ("wheezy", 7),
    ("jessie", 8),
    ("stretch", 9),
    ("buster", 10),
    ("bullseye", 11),
    ("bookworm", 12),
    ("trixie", 13),
    ("forky", 14),
    ("duke", 15),
];

const UBUNTU_CODENAMES: [(&str, u16); 26] = [
    ("trusty", 1404),
    ("utopic", 1410),
    ("vivid", 1504),
    ("wily", 1510),
    ("xenial", 1604),
    ("yakkety", 1610),
    ("zesty", 1704),
    ("artful", 1710),
    ("bionic", 1804),
    ("cosmic", 1810),
    ("disco", 1904),
    ("eoan", 1910),
    ("focal", 2004),
    ("groovy", 2010),
    ("hirsute", 2104),
    ("impish", 2110),
    ("jammy", 2204),
    ("kinetic", 2210),
    ("lunar", 2304),
    ("mantic", 2310),
    ("noble", 2404),
    ("oracular", 2410),
    ("plucky", 2504),
    ("questing", 2510),
    ("resolute", 2604),
    ("stonking", 2610),
];

/// The distribution names a value may start with. A name that begins another
/// comes after it.
const DISTRIBUTIONS: [&str; 23] = [
    "debian",
    "ubuntu",
    "alpine",
    "fedora",
    "rocky-linux",
    "rockylinux",
    "rocky",
    "almalinux",
    "alma",
    "redhat",
    "rhel",
    "centos-stream",
    "centos",
    "opensuse-tumbleweed",
    "opensuse-microos",
    "opensuse-leap",
    "opensuse",
    "archlinux",
    "arch",
    "gentoo",
    "sles",
    "raspbian",
    "linuxmint",
];

/// The names a value of `ecosystem` may start with.
fn names(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Debian(_) => &["debian"],
        Ecosystem::Ubuntu(_) => &["ubuntu"],
        Ecosystem::Alpine(_) => &["alpine"],
        Ecosystem::Fedora(_) => &["fedora"],
        Ecosystem::Rocky(_) => &["rocky", "rocky-linux", "rockylinux"],
        Ecosystem::Alma(_) => &["alma", "almalinux"],
        Ecosystem::Rhel(_) => &["rhel", "redhat"],
        Ecosystem::Opensuse(0) => &["opensuse", "opensuse-tumbleweed", "opensuse-microos"],
        Ecosystem::Opensuse(_) => &["opensuse", "opensuse-leap"],
        Ecosystem::Arch => &["arch", "archlinux"],
        Ecosystem::Gentoo => &["gentoo"],
        Ecosystem::Go | Ecosystem::Crates | Ecosystem::Flatpak => &[],
    }
}

/// The distribution a value starts with, and what follows it.
fn split_name(value: &str) -> (Option<&'static str>, &str) {
    DISTRIBUTIONS
        .iter()
        .find_map(|name| {
            let rest = value.strip_prefix(name)?;
            if rest.is_empty() {
                Some((Some(*name), rest))
            } else {
                rest.strip_prefix('-').map(|rest| (Some(*name), rest))
            }
        })
        .unwrap_or((None, value))
}

/// The first two numbers of a release (`3.25.0_alpha1` gives 3 and 25).
fn numbers(release: &str) -> Option<(u16, Option<u16>)> {
    let release = release.strip_prefix('v').unwrap_or(release);
    let mut parts = release.split(['_', '~']).next()?.split('.');
    let major = parts.next()?.parse().ok()?;
    Some((major, parts.next().and_then(|m| m.parse().ok())))
}

fn same(equal: bool) -> Claim {
    if equal { Claim::Same } else { Claim::Other }
}

/// A release named by its codename, or `None` when the word is not one.
fn codename(release: &str, ecosystem: Ecosystem) -> Option<Claim> {
    // `forky/sid` is testing or unstable: not a release, though another
    // codename than the expected one is still another release.
    let (word, rolling) = release
        .strip_suffix("/sid")
        .map_or((release, false), |word| (word, true));
    let find = |table: &[(&str, u16)]| table.iter().find(|(n, _)| *n == word).map(|(_, v)| *v);
    let (debian, ubuntu) = (find(&DEBIAN_CODENAMES), find(&UBUNTU_CODENAMES));
    if debian.is_none() && ubuntu.is_none() {
        return None;
    }
    let equal = match ecosystem {
        Ecosystem::Debian(v) => debian == Some(v),
        Ecosystem::Ubuntu(v) => ubuntu == Some(v),
        _ => false,
    };
    Some(match same(equal) {
        Claim::Same if rolling => Claim::Unverified,
        claim => claim,
    })
}

/// Compares the value of a `distro` qualifier with the ecosystem a package is
/// judged as.
pub(crate) fn claim(value: &str, ecosystem: Ecosystem) -> Claim {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Claim::Same;
    }
    let (name, release) = split_name(&value);
    if name.is_some_and(|n| !names(ecosystem).contains(&n)) {
        return Claim::Other;
    }
    let digits = release.starts_with(|c: char| c.is_ascii_digit());
    match ecosystem {
        // Rolling: the number Syft writes is the date of a build, not a release.
        Ecosystem::Arch | Ecosystem::Gentoo => {
            if name.is_some() || digits || release == "rolling" {
                Claim::Same
            } else {
                Claim::Unverified
            }
        }
        Ecosystem::Opensuse(0) => {
            let date = release.len() == 8 && release.bytes().all(|b| b.is_ascii_digit());
            let rolling = matches!(name, Some("opensuse-tumbleweed" | "opensuse-microos"));
            if rolling || release == "tumbleweed" || date {
                Claim::Same
            } else if numbers(release).is_some() {
                Claim::Other
            } else {
                Claim::Unverified
            }
        }
        _ => codename(release, ecosystem).unwrap_or_else(|| {
            numbers(release).map_or(Claim::Unverified, |n| compare(n, ecosystem))
        }),
    }
}

/// Compares a numbered release.
fn compare((major, minor): (u16, Option<u16>), ecosystem: Ecosystem) -> Claim {
    match ecosystem {
        Ecosystem::Debian(v) | Ecosystem::Fedora(v) | Ecosystem::Rocky(v) | Ecosystem::Alma(v) => {
            same(major == v)
        }
        // From 10 on the minor release has its own data, when it is known.
        Ecosystem::Rhel(v) => {
            let (wanted, wanted_minor) = Ecosystem::rhel_release(v);
            let other_minor = wanted_minor.zip(minor).is_some_and(|(a, b)| a != b);
            same(major == wanted && !other_minor)
        }
        Ecosystem::Ubuntu(v) | Ecosystem::Alpine(v) | Ecosystem::Opensuse(v) => match minor {
            Some(minor) => same(u32::from(major) * 100 + u32::from(minor) == u32::from(v)),
            None if major == v / 100 => Claim::Unverified,
            None => Claim::Other,
        },
        _ => Claim::Unverified,
    }
}
