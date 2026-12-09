// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Package identity.

use core::cmp::Ordering;
use core::fmt;

use amivuln_version::{
    ApkVersion, DebVersion, GentooVersion, PacmanVersion, RpmEvr, SemverVersion, UpstreamVersion,
};

/// Package ecosystem, which decides the version-comparison algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    /// Fedora, with the release number (for example 41).
    Fedora(u16),
    /// Arch Linux (rolling).
    Arch,
    /// Debian, with the release number (for example 12).
    Debian(u16),
    /// Rocky Linux, release 8, 9 or 10.
    Rocky(u16),
    /// `AlmaLinux`, release 8, 9 or 10. A result for 10 is never complete
    /// (ADR-0024).
    Alma(u16),
    /// Red Hat Enterprise Linux. 8 and 9 are the major release. From 10 on OSV
    /// files each minor release apart, so the value is `major * 100 + minor`
    /// (1002 is 10.2), and a bare 10 means the minor is not known.
    Rhel(u16),
    /// Ubuntu, an LTS release: 2004 to 9904, where 2404 is 24.04.
    Ubuntu(u16),
    /// Go modules (OSV ecosystem `Go`), found in binaries by their build info.
    Go,
    /// Rust crates (OSV ecosystem `crates.io`), found by cargo-auditable.
    Crates,
    /// Alpine Linux, with the release as `major * 100 + minor` (320 is 3.20).
    Alpine(u16),
    /// `openSUSE`: Leap as `major * 100 + minor` (1506 is Leap 15.6), and 0 for
    /// the rolling Tumbleweed.
    Opensuse(u16),
    /// Gentoo (rolling): packages are `category/name`, versions are ebuild
    /// versions, and the advisories are the GLSAs.
    Gentoo,
    /// A component of an installed Flatpak runtime, known by its upstream
    /// product and version (no distribution fix status exists for it).
    Flatpak,
}

/// The first RHEL major release OSV files by minor release.
const RHEL_BY_MINOR: u16 = 10;
/// The highest minor asked about; RHEL 8 ended at 8.10.
const RHEL_LAST_MINOR: u16 = 10;

/// The repositories OSV files RHEL 8 and 9 advisories under. `kernel-rt` is in
/// `nfv` and `realtime` alone: a repository left out reads its packages as
/// clean.
const RHEL_REPOSITORIES: [&str; 12] = [
    "baseos",
    "appstream",
    "crb",
    "extensions",
    "fastdatapath",
    "highavailability",
    "nfv",
    "realtime",
    "resilientstorage",
    "sap",
    "sap_hana",
    "supplementary",
];

impl Ecosystem {
    /// A Red Hat Enterprise Linux release, keeping the minor only where the
    /// data needs it.
    #[must_use]
    pub fn rhel(major: u16, minor: Option<u16>) -> Self {
        match minor {
            Some(minor) if major >= RHEL_BY_MINOR && minor < 100 => Self::Rhel(major * 100 + minor),
            _ => Self::Rhel(major),
        }
    }

    /// The major release of a [`Ecosystem::Rhel`] value and, when it holds
    /// one, the minor.
    #[must_use]
    pub fn rhel_release(value: u16) -> (u16, Option<u16>) {
        if value >= RHEL_BY_MINOR * 100 {
            (value / 100, Some(value % 100))
        } else {
            (value, None)
        }
    }

    /// A [`Ecosystem::Rhel`] value as a person writes it: `9`, `10.2`.
    #[must_use]
    pub fn rhel_version(value: u16) -> String {
        match Self::rhel_release(value) {
            (major, Some(minor)) => format!("{major}.{minor}"),
            (major, None) => major.to_string(),
        }
    }

    /// The OSV ecosystem string, when OSV covers this ecosystem.
    #[must_use]
    pub fn osv_ecosystem(&self) -> Option<String> {
        match self {
            Self::Debian(v) => Some(format!("Debian:{v}")),
            Self::Rocky(v) => Some(format!("Rocky Linux:{v}")),
            Self::Alma(v) => Some(format!("AlmaLinux:{v}")),
            // Red Hat splits a release by repository; the BaseOS stream is the
            // primary one, `osv_ecosystems` lists the rest.
            Self::Rhel(v) => Some(match Self::rhel_release(*v) {
                (major, minor) if major >= RHEL_BY_MINOR => {
                    format!("Red Hat:enterprise_linux:{major}.{}", minor.unwrap_or(0))
                }
                (major, _) => format!("Red Hat:enterprise_linux:{major}::baseos"),
            }),
            // The OSV ecosystem keeps the decimal form, and only the LTS
            // releases (April of an even year) carry a suffix:
            // Ubuntu:24.04:LTS, Ubuntu:26.10.
            Self::Ubuntu(v) => {
                let (year, month) = (v / 100, v % 100);
                let lts = if month == 4 && year.is_multiple_of(2) {
                    ":LTS"
                } else {
                    ""
                };
                Some(format!("Ubuntu:{year}.{month:02}{lts}"))
            }
            Self::Go => Some("Go".to_owned()),
            Self::Crates => Some("crates.io".to_owned()),
            // OSV names Alpine releases `Alpine:v3.20`, with no zero padding.
            Self::Alpine(v) => Some(format!("Alpine:v{}.{}", v / 100, v % 100)),
            Self::Opensuse(0) => Some("openSUSE:Tumbleweed".to_owned()),
            Self::Opensuse(v) => Some(format!("openSUSE:Leap {}.{}", v / 100, v % 100)),
            Self::Fedora(_) | Self::Arch | Self::Gentoo | Self::Flatpak => None,
        }
    }

    /// True for an interim Ubuntu release whose nine months of support are
    /// over in `year` and `month`: it ends in January for an April release and
    /// in July of the next year for an October one, and counts as ended from
    /// the month after. LTS releases and other ecosystems are never reported.
    #[must_use]
    pub fn interim_support_ended(&self, year: i16, month: i8) -> bool {
        let Self::Ubuntu(v) = self else {
            return false;
        };
        let (release_year, release_month) = (v / 100, v % 100);
        if release_month == 4 && release_year.is_multiple_of(2) {
            return false;
        }
        let released = (2000 + i32::from(release_year)) * 12 + i32::from(release_month) - 1;
        let now = i32::from(year) * 12 + i32::from(month) - 1;
        now >= released + 10
    }

    /// Every OSV ecosystem a package of this release can be filed under.
    ///
    /// Red Hat files an advisory under the repository a package ships in and
    /// the rpm database does not record which one, so each is asked. Every
    /// other ecosystem has exactly one.
    #[must_use]
    pub fn osv_ecosystems(&self) -> Vec<String> {
        match self {
            Self::Rhel(v) => match Self::rhel_release(*v) {
                // The host's minor and the later ones: what an earlier minor
                // fixed says nothing about a host on a later one.
                (major, minor) if major >= RHEL_BY_MINOR => {
                    let first = minor.unwrap_or(0);
                    (first..=RHEL_LAST_MINOR.max(first))
                        .map(|m| format!("Red Hat:enterprise_linux:{major}.{m}"))
                        .collect()
                }
                (major, _) => RHEL_REPOSITORIES
                    .iter()
                    .map(|repo| format!("Red Hat:enterprise_linux:{major}::{repo}"))
                    .collect(),
            },
            other => other.osv_ecosystem().into_iter().collect(),
        }
    }

    /// True for language ecosystems, whose versions are semantic versions and
    /// whose advisories OSV matches by version range rather than by distro fix.
    #[must_use]
    pub fn is_language(&self) -> bool {
        matches!(self, Self::Go | Self::Crates)
    }
}

impl Ecosystem {
    /// The purl namespace for this ecosystem.
    #[must_use]
    pub fn purl_namespace(&self) -> &'static str {
        match self {
            Self::Fedora(_) => "pkg:rpm/fedora",
            Self::Arch => "pkg:alpm/arch",
            Self::Debian(_) => "pkg:deb/debian",
            Self::Ubuntu(_) => "pkg:deb/ubuntu",
            Self::Rocky(_) => "pkg:rpm/rocky",
            Self::Alma(_) => "pkg:rpm/alma",
            Self::Rhel(_) => "pkg:rpm/redhat",
            Self::Alpine(_) => "pkg:apk/alpine",
            Self::Opensuse(_) => "pkg:rpm/opensuse",
            // purl has no type for ebuilds yet.
            Self::Gentoo => "pkg:generic/gentoo",
            Self::Flatpak => "pkg:generic/flatpak",
            Self::Go => "pkg:golang",
            Self::Crates => "pkg:cargo",
        }
    }
}

/// How the package identity was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Read from the package manager database.
    PackageDb,
    /// Supplied by the user on the command line (`name@version`, purl).
    UserInput,
    /// Read from the file itself: a `.note.package` entry.
    EmbeddedNote,
    /// Read from the file itself: Go build information or cargo-auditable data.
    EmbeddedBuildInfo,
    /// A version banner string found in the file. Low confidence: the
    /// distribution may have backported fixes without changing the banner.
    StringHeuristic,
}

/// A version tagged with its ecosystem; only versions of the same kind compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Version {
    /// RPM `epoch:version-release`.
    Rpm(RpmEvr),
    /// pacman `epoch:version-release`.
    Pacman(PacmanVersion),
    /// Debian `[epoch:]upstream[-revision]`.
    Deb(DebVersion),
    /// Alpine `apk` version.
    Apk(ApkVersion),
    /// Gentoo ebuild version.
    Gentoo(GentooVersion),
    /// An upstream version as the component's authors write it.
    Upstream(UpstreamVersion),
    /// Semantic version, for Go modules and crates.
    Semver(SemverVersion),
}

impl Version {
    /// Compares two versions, or returns `None` when their kinds differ.
    #[must_use]
    pub fn compare(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Rpm(a), Self::Rpm(b)) => Some(a.cmp(b)),
            (Self::Pacman(a), Self::Pacman(b)) => Some(a.cmp(b)),
            (Self::Deb(a), Self::Deb(b)) => Some(a.cmp(b)),
            (Self::Apk(a), Self::Apk(b)) => Some(a.cmp(b)),
            (Self::Gentoo(a), Self::Gentoo(b)) => Some(a.cmp(b)),
            (Self::Upstream(a), Self::Upstream(b)) => Some(a.cmp(b)),
            (Self::Semver(a), Self::Semver(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpm(v) => v.fmt(f),
            Self::Pacman(v) => v.fmt(f),
            Self::Deb(v) => v.fmt(f),
            Self::Apk(v) => v.fmt(f),
            Self::Gentoo(v) => v.fmt(f),
            Self::Upstream(v) => v.fmt(f),
            Self::Semver(v) => v.fmt(f),
        }
    }
}

/// What the builder of a component states about it: the NVD names to look it
/// up by, and the CVEs it has already dealt with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamInfo {
    /// The NVD vendor.
    pub vendor: String,
    /// The NVD product.
    pub product: String,
    /// CVEs the build carries a patch for.
    pub patched: Vec<String>,
    /// CVEs the builder decided do not apply.
    pub ignored: Vec<String>,
}

/// The source of the tree a Tumbleweed kernel is built from, when `source`
/// builds one. Each flavor has a source package of its own, but Tumbleweed's
/// data names only the tree (`kernel-source`, `kernel-source-longterm`), at the
/// version the flavors share with it. Leap's names every flavor.
fn tumbleweed_kernel_tree(source: &str) -> Option<&'static str> {
    match source.strip_prefix("kernel-")? {
        "default" | "default-base" | "kvmsmall" | "vanilla" | "64kb" | "lpae" | "pae" | "debug"
        | "zfcpdump" | "syzkaller" | "obs-build" => Some("kernel-source"),
        "longterm" => Some("kernel-source-longterm"),
        _ => None,
    }
}

/// An installed (or user-specified) package.
#[derive(Debug, Clone, PartialEq)]
pub struct PackageRef {
    /// Ecosystem the package belongs to.
    pub ecosystem: Ecosystem,
    /// Binary package name.
    pub name: String,
    /// Source package name, when it differs (advisories often use it).
    pub source_name: Option<String>,
    /// The source package's version, kept when it differs from the binary's,
    /// and for every Rocky Linux subpackage: its version-release on rpm, where
    /// a fix filed under the source name compares against it, and its whole
    /// version on Debian and Ubuntu.
    pub source_vr: Option<String>,
    /// The module stream an rpm package was installed from, as `nodejs:22`,
    /// when the input states it.
    pub module_stream: Option<String>,
    /// Installed version.
    pub version: Version,
    /// Architecture, when known.
    pub arch: Option<String>,
    /// What the builder of an upstream-versioned component declares about it.
    pub upstream: Option<UpstreamInfo>,
    /// The slot a Gentoo package is installed in (several versions of one
    /// package can coexist, and an advisory names the slots it covers).
    pub slot: Option<String>,
    /// How this identity was established.
    pub provenance: Provenance,
}

/// Whether an rpm version or release is that of a module build: Red Hat and
/// Rocky Linux write `.module+el8`, `AlmaLinux` `.module_el8`.
#[must_use]
pub fn is_module_build(version: &str) -> bool {
    version.contains(".module+") || version.contains(".module_el")
}

/// The build id of a module build (Red Hat, Rocky Linux or `AlmaLinux`), `25285+c731a801` in
/// `22.23.4-2.module+el8.10.0+25285+c731a801`: every package of one build of one
/// module stream carries it.
#[must_use]
pub fn module_build_id(version: &str) -> Option<&str> {
    // AlmaLinux writes `.module_el9.2.0+44+f932b372`, Red Hat and Rocky Linux
    // `.module+el9.2.0+44+f932b372`.
    let (_, tail) = version
        .split_once(".module+")
        .or_else(|| version.split_once(".module_"))?;
    // After the release the module was built for: `el8.10.0` or `el8.0.0.z`.
    let (_, id) = tail.split_once('+')?;
    let (number, context) = id.split_once('+')?;
    let hex = context
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(context.len());
    let numbered = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    (numbered && hex > 0)
        .then(|| id.get(..number.len() + 1 + hex))
        .flatten()
}

impl PackageRef {
    /// Whether an rpm package belongs to a module: the input states its stream,
    /// or its release carries the module marker, which a few packages of a
    /// module lack.
    #[must_use]
    pub fn in_module(&self) -> bool {
        self.module_stream.is_some()
            || matches!(&self.version, Version::Rpm(v) if is_module_build(&v.to_string()))
    }

    /// The name OSV files this package's advisories under: the source package
    /// on Alpine, Debian, Ubuntu and openSUSE, so a binary such as `libssl3` is
    /// asked about as `openssl`, and the installed name elsewhere. A kernel on
    /// openSUSE Tumbleweed is filed under the source of its tree.
    #[must_use]
    pub fn osv_name(&self) -> &str {
        match self.ecosystem {
            Ecosystem::Alpine(_)
            | Ecosystem::Debian(_)
            | Ecosystem::Ubuntu(_)
            | Ecosystem::Opensuse(_) => {
                let source = self.source_name.as_deref().unwrap_or(&self.name);
                match self.ecosystem {
                    Ecosystem::Opensuse(0) => tumbleweed_kernel_tree(source).unwrap_or(source),
                    _ => source,
                }
            }
            _ => &self.name,
        }
    }

    /// The version advisories are compared with. Debian and Ubuntu state the
    /// source package's, which a binary package may not share (`dmsetup` has
    /// an epoch its source `lvm2` has not).
    #[must_use]
    pub fn advisory_version(&self) -> std::borrow::Cow<'_, Version> {
        match (self.ecosystem, &self.source_vr) {
            (Ecosystem::Debian(_) | Ecosystem::Ubuntu(_), Some(source)) => std::borrow::Cow::Owned(
                Version::Deb(source.parse().unwrap_or_else(|never| match never {})),
            ),
            _ => std::borrow::Cow::Borrowed(&self.version),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_id_of_a_module_build_is_read() {
        for (version, id) in [
            (
                "1:22.23.4-2.module+el8.10.0+25285+c731a801",
                Some("25285+c731a801"),
            ),
            (
                "6.gitfa98132.module+el8.0.0.z+3418+a72cf898",
                Some("3418+a72cf898"),
            ),
            (
                "1-1.module+el8.10.0+25285+c731a801.1",
                Some("25285+c731a801"),
            ),
            ("1-1.module_el8.9.0+3827+4dc2c0a1", Some("3827+4dc2c0a1")),
            ("1-1.module+el8.10.0", None),
            ("1-1.module+el8.10.0+x+c731a801", None),
            ("1-1.module+el8.10.0+1+", None),
            ("3.0.7-1.el9", None),
        ] {
            assert_eq!(module_build_id(version), id, "{version}");
        }
    }

    #[test]
    fn mixed_kinds_do_not_compare() {
        let rpm = Version::Rpm("1.0-1".parse().unwrap_or_else(|n| match n {}));
        let pac = Version::Pacman("1.0-1".parse().unwrap_or_else(|n| match n {}));
        assert_eq!(rpm.compare(&pac), None);
        assert_eq!(rpm.compare(&rpm), Some(Ordering::Equal));
    }

    #[test]
    fn rhel_family_osv_ecosystems() {
        assert_eq!(
            Ecosystem::Rocky(9).osv_ecosystem().as_deref(),
            Some("Rocky Linux:9")
        );
        assert_eq!(
            Ecosystem::Alma(8).osv_ecosystem().as_deref(),
            Some("AlmaLinux:8")
        );
    }

    #[test]
    fn rhel_10_is_asked_by_minor_release_from_the_hosts_own_on() {
        // 1002 is 10.2: OSV files each minor apart, and an earlier minor's
        // fix says nothing about a host on a later one.
        let asked = Ecosystem::Rhel(1002).osv_ecosystems();
        assert_eq!(asked.len(), 9, "{asked:?}");
        assert_eq!(asked[0], "Red Hat:enterprise_linux:10.2");
        assert_eq!(asked[8], "Red Hat:enterprise_linux:10.10");
        // A bare 10 knows no minor: every minor is asked.
        assert_eq!(Ecosystem::Rhel(10).osv_ecosystems().len(), 11);
        // A minor past the last one expected is still asked, never skipped.
        assert_eq!(
            Ecosystem::Rhel(1011).osv_ecosystems(),
            ["Red Hat:enterprise_linux:10.11"]
        );
        // 8 and 9 keep the repository ecosystems.
        assert_eq!(Ecosystem::Rhel(9).osv_ecosystems().len(), 12);
    }

    #[test]
    fn an_interim_ubuntu_release_ends_nine_months_after_it_ships() {
        let ended =
            |release, year, month| Ecosystem::Ubuntu(release).interim_support_ended(year, month);
        // 25.04 is supported through January 2026.
        assert!(!ended(2504, 2026, 1));
        assert!(ended(2504, 2026, 2));
        // 25.10 through July 2026.
        assert!(!ended(2510, 2026, 7));
        assert!(ended(2510, 2026, 8));
        // LTS releases and other distributions are not judged by this rule.
        assert!(!ended(2204, 2099, 1));
        assert!(!Ecosystem::Debian(11).interim_support_ended(2099, 1));
    }

    #[test]
    fn tumbleweed_files_kernel_flavors_under_the_kernel_source() {
        let named = |ecosystem, name: &str, source: Option<&str>| {
            PackageRef {
                module_stream: None,
                ecosystem,
                name: name.into(),
                source_name: source.map(str::to_owned),
                source_vr: None,
                version: Version::Rpm("7.0.1-1.1".parse().unwrap_or_else(|n| match n {})),
                arch: None,
                upstream: None,
                slot: None,
                provenance: Provenance::PackageDb,
            }
            .osv_name()
            .to_owned()
        };
        let tumbleweed = Ecosystem::Opensuse(0);
        for flavor in [
            "kernel-default",
            "kernel-default-base",
            "kernel-kvmsmall",
            "kernel-vanilla",
            "kernel-64kb",
            "kernel-lpae",
            "kernel-pae",
            "kernel-debug",
            "kernel-zfcpdump",
            "kernel-syzkaller",
            "kernel-obs-build",
        ] {
            assert_eq!(named(tumbleweed, flavor, Some(flavor)), "kernel-source");
            // Without a stated source the name itself is the flavor's.
            assert_eq!(named(tumbleweed, flavor, None), "kernel-source");
            // Leap files each flavor under its own name.
            assert_eq!(named(Ecosystem::Opensuse(1601), flavor, None), flavor);
        }
        assert_eq!(
            named(tumbleweed, "kernel-longterm-devel", Some("kernel-longterm")),
            "kernel-source-longterm"
        );
        // Packages with no kernel in them, and other distributions, keep theirs.
        for name in [
            "kernel-docs",
            "kernel-syms",
            "kernel-firmware",
            "dtb-aarch64",
        ] {
            assert_eq!(named(tumbleweed, name, Some(name)), name);
        }
        assert_eq!(
            named(Ecosystem::Debian(13), "kernel-default", None),
            "kernel-default"
        );
    }

    #[test]
    fn namespaces() {
        assert_eq!(Ecosystem::Fedora(41).purl_namespace(), "pkg:rpm/fedora");
        assert_eq!(Ecosystem::Arch.purl_namespace(), "pkg:alpm/arch");
        assert_eq!(Ecosystem::Debian(12).purl_namespace(), "pkg:deb/debian");
        assert_eq!(Ecosystem::Ubuntu(2404).purl_namespace(), "pkg:deb/ubuntu");
        assert_eq!(
            Ecosystem::Debian(12).osv_ecosystem().as_deref(),
            Some("Debian:12")
        );
        assert_eq!(
            Ecosystem::Ubuntu(2404).osv_ecosystem().as_deref(),
            Some("Ubuntu:24.04:LTS")
        );
        // Only the LTS releases (April of an even year) carry the suffix.
        for (release, name) in [
            (2204, "Ubuntu:22.04:LTS"),
            (2410, "Ubuntu:24.10"),
            (2504, "Ubuntu:25.04"),
            (2604, "Ubuntu:26.04:LTS"),
            (2610, "Ubuntu:26.10"),
        ] {
            assert_eq!(
                Ecosystem::Ubuntu(release).osv_ecosystem().as_deref(),
                Some(name)
            );
        }
        assert_eq!(Ecosystem::Fedora(41).osv_ecosystem(), None);
        assert_eq!(Ecosystem::Arch.osv_ecosystem(), None);
        assert_eq!(
            Ecosystem::Alpine(320).osv_ecosystem().as_deref(),
            Some("Alpine:v3.20")
        );
        assert_eq!(
            Ecosystem::Alpine(309).osv_ecosystem().as_deref(),
            Some("Alpine:v3.9")
        );
        assert_eq!(Ecosystem::Alpine(320).purl_namespace(), "pkg:apk/alpine");
        assert_eq!(
            Ecosystem::Opensuse(1506).osv_ecosystem().as_deref(),
            Some("openSUSE:Leap 15.6")
        );
        assert_eq!(
            Ecosystem::Opensuse(1600).osv_ecosystem().as_deref(),
            Some("openSUSE:Leap 16.0")
        );
        assert_eq!(
            Ecosystem::Opensuse(0).osv_ecosystem().as_deref(),
            Some("openSUSE:Tumbleweed")
        );
        assert_eq!(
            Ecosystem::Opensuse(1506).purl_namespace(),
            "pkg:rpm/opensuse"
        );
        assert_eq!(
            Ecosystem::Rhel(9).osv_ecosystem().as_deref(),
            Some("Red Hat:enterprise_linux:9::baseos")
        );
        // kernel-rt is filed under nfv and realtime alone, pacemaker under
        // highavailability: a repository left out reads its packages as clean.
        assert_eq!(
            Ecosystem::Rhel(9).osv_ecosystems(),
            [
                "baseos",
                "appstream",
                "crb",
                "extensions",
                "fastdatapath",
                "highavailability",
                "nfv",
                "realtime",
                "resilientstorage",
                "sap",
                "sap_hana",
                "supplementary",
            ]
            .map(|repo| format!("Red Hat:enterprise_linux:9::{repo}"))
        );
        assert_eq!(Ecosystem::Debian(12).osv_ecosystems(), ["Debian:12"]);
        assert!(Ecosystem::Fedora(44).osv_ecosystems().is_empty());
        assert_eq!(Ecosystem::Rhel(9).purl_namespace(), "pkg:rpm/redhat");
    }
}
