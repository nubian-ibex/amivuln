// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host identity from `/etc/os-release`.

use amivuln_core::Ecosystem;

/// What the host is, as far as amivuln supports it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostInfo {
    /// Package ecosystem of the host.
    pub ecosystem: Ecosystem,
}

/// The supported major release of a Rocky Linux or `AlmaLinux` `VERSION_ID`,
/// which carries the minor too (`9.4`). One rule for hosts and containers.
///
/// `AlmaLinux` Kitten, the development branch ahead of the stable releases,
/// writes `10` without a minor and is not read: the advisories of `AlmaLinux`
/// 10 do not describe it.
pub(crate) fn rebuild_release(id: &str, version_id: &str) -> Option<u16> {
    let mut parts = version_id.split('.');
    let major = parts.next()?.parse().ok()?;
    let supported = match major {
        8 | 9 => true,
        10 => id != "almalinux" || parts.next().is_some(),
        _ => false,
    };
    supported.then_some(major)
}

/// Parses the contents of an `os-release` file.
///
/// Returns `None` for unsupported distributions. Values may be quoted.
#[must_use]
pub fn parse_os_release(content: &str) -> Option<HostInfo> {
    let mut id = None;
    let mut version_id = None;
    for line in content.lines().take(200) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').trim_matches('\'');
        match key {
            "ID" => id = Some(value.to_owned()),
            "VERSION_ID" => version_id = Some(value.to_owned()),
            _ => {}
        }
    }
    let ecosystem = match id.as_deref()? {
        "fedora" => Ecosystem::Fedora(version_id?.parse().ok()?),
        // EndeavourOS installs Arch's own packages from Arch's repositories.
        // Named one by one, never through `ID_LIKE`: other derivatives rebuild
        // or delay packages, which the Arch tracker cannot judge.
        "arch" | "endeavouros" => Ecosystem::Arch,
        // os-release says `debian` with VERSION_CODENAME in newer releases and
        // VERSION_ID as a number in others; a floating version is not possible.
        "debian" => Ecosystem::Debian(version_id?.parse().ok()?),
        "rocky" => Ecosystem::Rocky(rebuild_release("rocky", &version_id?)?),
        // RHEL declares VERSION_ID as major.minor (9.4); the major decides, and
        // from 10 on the minor too.
        "rhel" => {
            let vid = version_id?;
            let mut parts = vid.split('.');
            let major = parts.next()?.parse().ok()?;
            Ecosystem::rhel(major, parts.next().and_then(|m| m.parse().ok()))
        }
        "almalinux" => Ecosystem::Alma(rebuild_release("almalinux", &version_id?)?),
        // Leap writes 15.6 (or 16.0); Tumbleweed has a date for VERSION_ID and
        // one rolling OSV ecosystem.
        "opensuse-leap" => {
            let vid = version_id?;
            let (major, minor) = vid.split_once('.')?;
            Ecosystem::Opensuse(major.parse::<u16>().ok()? * 100 + minor.parse::<u16>().ok()?)
        }
        // MicroOS installs Tumbleweed's snapshots.
        "opensuse-tumbleweed" | "opensuse-microos" => Ecosystem::Opensuse(0),
        // Gentoo is rolling: VERSION_ID, when present, is the profile.
        "gentoo" => Ecosystem::Gentoo,
        // Alpine writes 3.20.3; an edge or alpha image (3.23.0_alpha...) has no
        // OSV release.
        "alpine" => {
            let vid = version_id?;
            if vid.contains('_') {
                return None;
            }
            let mut parts = vid.split('.');
            let major: u16 = parts.next()?.parse().ok()?;
            let minor: u16 = parts.next()?.parse().ok()?;
            Ecosystem::Alpine(major * 100 + minor)
        }
        // Ubuntu releases are "NN.04" or "NN.10", LTS and interim alike. Whether
        // OSV has data for one is checked when it is asked.
        "ubuntu" => {
            let vid: Option<&String> = version_id.as_ref();
            let (maj, min) = vid?.split_once('.')?;
            let maj: u16 = maj.parse().ok()?;
            let min: u8 = min.parse().ok()?;
            if min != 4 && min != 10 {
                return None;
            }
            Ecosystem::Ubuntu(maj * 100 + u16::from(min))
        }
        _ => return None,
    };
    Some(HostInfo { ecosystem })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fedora_and_arch() {
        let f = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n";
        assert_eq!(
            parse_os_release(f).map(|h| h.ecosystem),
            Some(Ecosystem::Fedora(44))
        );
        let a = "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n";
        assert_eq!(
            parse_os_release(a).map(|h| h.ecosystem),
            Some(Ecosystem::Arch)
        );
    }

    #[test]
    fn endeavouros_is_read_as_arch_and_other_derivatives_are_not() {
        let endeavour = "NAME=EndeavourOS\nID=endeavouros\nID_LIKE=arch\n";
        assert_eq!(
            parse_os_release(endeavour).map(|h| h.ecosystem),
            Some(Ecosystem::Arch)
        );
        // `ID_LIKE=arch` alone says nothing about whose packages these are:
        // a derivative that rebuilds or delays them would be judged wrongly.
        for id in ["manjaro", "cachyos", "artix"] {
            let os = format!("ID={id}\nID_LIKE=arch\n");
            assert_eq!(parse_os_release(&os), None, "{id}");
        }
    }

    #[test]
    fn rocky_and_alma_are_read_by_major_release() {
        // The values the official images carry.
        for (version_id, release) in [
            ("8.10", Some(8)),
            ("9.9", Some(9)),
            ("9", Some(9)),
            ("10.0", Some(10)),
            ("10.3", Some(10)),
        ] {
            for (id, ecosystem) in [
                ("rocky", Ecosystem::Rocky as fn(u16) -> Ecosystem),
                ("almalinux", Ecosystem::Alma),
            ] {
                let os = format!("ID=\"{id}\"\nVERSION_ID=\"{version_id}\"\n");
                assert_eq!(
                    parse_os_release(&os).map(|h| h.ecosystem),
                    release.map(ecosystem),
                    "{id} {version_id}"
                );
            }
        }
        // Releases that are not supported stay unrecognised. AlmaLinux Kitten,
        // the development branch, is the one that writes `10` without a minor.
        for os in [
            "ID=rocky\nVERSION_ID=11.0\n",
            "ID=almalinux\nVERSION_ID=11.0\n",
            "ID=rocky\nVERSION_ID=7.9\n",
            "NAME=\"AlmaLinux Kitten\"\nID=almalinux\nVERSION_ID=10\n",
        ] {
            assert_eq!(parse_os_release(os), None, "{os}");
        }
    }

    #[test]
    fn rhel_10_keeps_its_minor_release_and_8_and_9_do_not() {
        for (version_id, release) in [("10.2", 1002), ("10.0", 1000), ("9.6", 9), ("8.10", 8)] {
            let os = format!("ID=rhel\nVERSION_ID={version_id}\n");
            assert_eq!(
                parse_os_release(&os).map(|h| h.ecosystem),
                Some(Ecosystem::Rhel(release)),
                "{version_id}"
            );
        }
    }

    #[test]
    fn opensuse_leap_and_tumbleweed() {
        let leap = "NAME=\"openSUSE Leap\"\nID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n";
        assert_eq!(
            parse_os_release(leap).map(|h| h.ecosystem),
            Some(Ecosystem::Opensuse(1506))
        );
        let tumbleweed = "ID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20251107\"\n";
        assert_eq!(
            parse_os_release(tumbleweed).map(|h| h.ecosystem),
            Some(Ecosystem::Opensuse(0))
        );
        // A Leap without a minor version is not a release OSV knows.
        assert_eq!(parse_os_release("ID=opensuse-leap\nVERSION_ID=15\n"), None);
        // SUSE Linux Enterprise is a different product with its own data.
        assert_eq!(parse_os_release("ID=sles\nVERSION_ID=15.6\n"), None);
        assert_eq!(
            parse_os_release("ID=gentoo\nNAME=Gentoo\n").map(|h| h.ecosystem),
            Some(Ecosystem::Gentoo)
        );
        let microos = "ID=\"opensuse-microos\"\nVERSION_ID=\"20261125\"\n";
        assert_eq!(
            parse_os_release(microos).map(|h| h.ecosystem),
            Some(Ecosystem::Opensuse(0))
        );
    }

    #[test]
    fn unsupported_or_malformed() {
        // Debian and Ubuntu are supported now.
        assert_eq!(
            parse_os_release("ID=debian\nVERSION_ID=12\n").map(|h| h.ecosystem),
            Some(Ecosystem::Debian(12))
        );
        assert_eq!(
            parse_os_release("ID=ubuntu\nVERSION_ID=24.04\n").map(|h| h.ecosystem),
            Some(Ecosystem::Ubuntu(2404))
        );
        assert_eq!(
            parse_os_release("ID=ubuntu\nVERSION_ID=25.10\n").map(|h| h.ecosystem),
            Some(Ecosystem::Ubuntu(2510))
        );
        assert_eq!(parse_os_release("ID=fedora\n"), None);
        assert_eq!(parse_os_release("ID=fedora\nVERSION_ID=rawhide\n"), None);
        assert_eq!(parse_os_release(""), None);
    }

    #[test]
    fn quoted_values() {
        let f = "ID=\"fedora\"\nVERSION_ID=\"43\"\n";
        assert_eq!(
            parse_os_release(f).map(|h| h.ecosystem),
            Some(Ecosystem::Fedora(43))
        );
    }
}
