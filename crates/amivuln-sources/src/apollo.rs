// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The module stream of each Rocky Linux module build, from Rocky's advisory
//! service (Apollo, ADR-0035).
//!
//! OSV records no module stream, and Rocky builds its modules itself, so Red
//! Hat's build ids say nothing about its packages. Apollo's advisory document
//! names, for every package of an advisory, the module and stream it was built
//! for, next to the NEVRA that carries the build id.

use amivuln_core::module_build_id;
use serde::Deserialize;

use crate::redhat_oval::ModuleBuilds;

/// Where Rocky Linux publishes its advisories.
pub const BASE_URL: &str = "https://apollo.build.resf.org";

/// Largest advisory document accepted; the real ones are under 200 KB.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Most packages read from one advisory.
const MAX_PACKAGES: usize = 200_000;

/// Why a document could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ApolloError {
    /// The document is not an Apollo advisory.
    #[error("not an Apollo advisory: {0}")]
    Malformed(String),
    /// The document is too large or has too many packages.
    #[error("the Apollo advisory exceeds its limits")]
    TooLarge,
}

/// The address of the advisory `id` (`RLSA-2025:11802`).
#[must_use]
pub fn advisory_url(base: &str, id: &str) -> String {
    format!("{}/api/v3/advisories/{id}", base.trim_end_matches('/'))
}

/// Whether `id` is a Rocky Linux advisory id, the only kind the service is
/// asked about.
#[must_use]
pub fn is_rocky_advisory(id: &str) -> bool {
    let Some(rest) = id
        .strip_prefix("RLSA-")
        .or_else(|| id.strip_prefix("RLBA-"))
    else {
        return false;
    };
    let Some((year, number)) = rest.split_once(':') else {
        return false;
    };
    !year.is_empty()
        && !number.is_empty()
        && year.bytes().all(|b| b.is_ascii_digit())
        && number.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Deserialize)]
struct Advisory {
    #[serde(default)]
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default)]
    nevra: String,
    module_name: Option<String>,
    module_stream: Option<String>,
}

/// Adds the module builds one advisory document names to `builds`.
///
/// # Errors
///
/// Fails on a document that is too large or is not an advisory.
pub fn add_module_builds(bytes: &[u8], builds: &mut ModuleBuilds) -> Result<(), ApolloError> {
    if bytes.len() > MAX_BYTES {
        return Err(ApolloError::TooLarge);
    }
    let advisory: Advisory =
        serde_json::from_slice(bytes).map_err(|e| ApolloError::Malformed(e.to_string()))?;
    if advisory.packages.len() > MAX_PACKAGES {
        return Err(ApolloError::TooLarge);
    }
    for package in &advisory.packages {
        if let (Some(name), Some(stream)) = (&package.module_name, &package.module_stream)
            && let Some(id) = module_build_id(&package.nevra)
        {
            builds.insert(id, &format!("{name}:{stream}"));
        }
    }
    Ok(())
}

/// Where `AlmaLinux` publishes its errata.
pub const ALMA_BASE_URL: &str = "https://errata.almalinux.org";

/// Largest errata file accepted; the real one of release 9 is 35 MB.
pub const ALMA_MAX_BYTES: usize = 256 * 1024 * 1024;

/// The address of the errata of one release, a file of every advisory.
#[must_use]
pub fn alma_errata_url(base: &str, release: u16) -> String {
    format!("{}/{release}/errata.json", base.trim_end_matches('/'))
}

#[derive(Deserialize)]
struct AlmaAdvisory {
    pkglist: Option<AlmaPackages>,
}

#[derive(Deserialize)]
struct AlmaPackages {
    module: Option<AlmaModule>,
    #[serde(default)]
    packages: Vec<AlmaPackage>,
}

#[derive(Deserialize)]
struct AlmaModule {
    name: String,
    stream: String,
}

#[derive(Deserialize)]
struct AlmaPackage {
    #[serde(default)]
    version: String,
    #[serde(default)]
    release: String,
}

/// The module builds of `AlmaLinux`'s errata file: each advisory of a module
/// names the module and stream beside the packages, whose release carries the
/// build id.
///
/// # Errors
///
/// Fails on a file that is too large or not the errata.
pub fn alma_module_builds(bytes: &[u8]) -> Result<ModuleBuilds, ApolloError> {
    if bytes.len() > ALMA_MAX_BYTES {
        return Err(ApolloError::TooLarge);
    }
    let advisories: Vec<AlmaAdvisory> =
        serde_json::from_slice(bytes).map_err(|e| ApolloError::Malformed(e.to_string()))?;
    let mut builds = ModuleBuilds::default();
    for advisory in advisories {
        let Some(AlmaPackages {
            module: Some(module),
            packages,
        }) = advisory.pkglist
        else {
            continue;
        };
        for package in &packages {
            let release = format!("{}-{}", package.version, package.release);
            if let Some(id) = module_build_id(&release) {
                builds.insert(id, &format!("{}:{}", module.name, module.stream));
            }
        }
    }
    Ok(builds)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"name":"RLSA-2025:11802","packages":[
      {"nevra":"nodejs-nodemon-0:3.0.1-1.module+el9.6.0+32143+ae966e5b.noarch.rpm","module_name":"nodejs","module_stream":"20"},
      {"nevra":"nodejs-0:22.1.0-1.module+el9.6.0+32322+a8b1fd01.x86_64.rpm","module_name":"nodejs","module_stream":"22"},
      {"nevra":"bash-0:5.1-1.el9.x86_64.rpm","module_name":null,"module_stream":null}]}"#;

    #[test]
    fn the_stream_of_each_build_id_is_read() {
        let mut builds = ModuleBuilds::default();
        add_module_builds(DOC.as_bytes(), &mut builds).unwrap();
        assert!(builds.built_for("3.0.1-1.module+el9.6.0+32143+ae966e5b", "nodejs:20"));
        assert!(!builds.built_for("3.0.1-1.module+el9.6.0+32143+ae966e5b", "nodejs:22"));
        assert!(builds.built_for("22.1.0-1.module+el9.6.0+32322+a8b1fd01", "nodejs:22"));
    }

    #[test]
    fn a_package_outside_a_module_names_no_build() {
        let mut builds = ModuleBuilds::default();
        add_module_builds(DOC.as_bytes(), &mut builds).unwrap();
        assert!(!builds.built_for("5.1-1.el9", "nodejs:20"));
    }

    #[test]
    fn garbage_is_refused() {
        let mut builds = ModuleBuilds::default();
        assert!(add_module_builds(b"<html>", &mut builds).is_err());
        let big = vec![b' '; MAX_BYTES + 1];
        assert!(matches!(
            add_module_builds(&big, &mut builds),
            Err(ApolloError::TooLarge)
        ));
    }

    #[test]
    fn only_rocky_advisory_ids_are_asked_for() {
        assert!(is_rocky_advisory("RLSA-2025:11802"));
        assert!(is_rocky_advisory("RLBA-2024:1"));
        assert!(!is_rocky_advisory("RLSA-2025:../x"));
        assert!(!is_rocky_advisory("RHSA-2025:1"));
        assert!(!is_rocky_advisory("RLSA-2025"));
    }

    #[test]
    fn the_address_is_built_from_the_base() {
        assert_eq!(
            advisory_url("https://x.example/", "RLSA-2025:1"),
            "https://x.example/api/v3/advisories/RLSA-2025:1"
        );
    }

    const ALMA: &str = r#"[
      {"updateinfo_id":"ALSA-2023:6120","pkglist":{"module":{"name":"nginx","stream":"1.22"},
        "packages":[{"version":"1.22.1","release":"3.module_el9.2.0+44+f932b372.1.alma.1"}]}},
      {"updateinfo_id":"ALSA-2023:1","pkglist":{"module":null,
        "packages":[{"version":"5.1","release":"1.el9"}]}},
      {"updateinfo_id":"ALSA-2023:2","pkglist":{"module":{"name":"nginx","stream":"1.24"},
        "packages":[{"version":"1.24.0","release":"1.module_el9.3.0+90+aaaa1111.alma.1"}]}}]"#;

    #[test]
    fn the_streams_of_the_alma_module_builds_are_read() {
        let builds = alma_module_builds(ALMA.as_bytes()).unwrap();
        assert!(builds.built_for("1.22.1-3.module_el9.2.0+44+f932b372.1.alma.1", "nginx:1.22"));
        assert!(!builds.built_for("1.22.1-3.module_el9.2.0+44+f932b372.1.alma.1", "nginx:1.24"));
        assert!(builds.built_for("1.24.0-1.module_el9.3.0+90+aaaa1111.alma.1", "nginx:1.24"));
        assert!(!builds.built_for("5.1-1.el9", "nginx:1.22"));
    }

    #[test]
    fn the_reduced_form_round_trips() {
        let builds = alma_module_builds(ALMA.as_bytes()).unwrap();
        let back = ModuleBuilds::from_reduced(&builds.to_reduced()).unwrap();
        assert_eq!(back, builds);
        assert!(ModuleBuilds::from_reduced(b"no-tab-here\n").is_none());
        assert!(alma_module_builds(b"{}").is_err());
    }
}
