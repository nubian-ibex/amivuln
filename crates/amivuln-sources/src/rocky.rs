// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rocky Linux's `updateinfo.xml`, from Rocky's advisory service (Apollo): the
//! fixed builds of every advisory of a repository (ADR-0040). OSV's copy of the
//! advisories leaves some CVEs out.

use amivuln_core::Severity;
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

use crate::fixes::{VendorFixes, severity_of};

/// Largest file accepted; the real `AppStream` one is about 21 MB.
pub const MAX_BYTES: usize = 256 * 1024 * 1024;
/// Most packages or CVEs of one advisory.
const MAX_PER_UPDATE: usize = 100_000;

/// The repositories read.
pub const REPOSITORIES: [&str; 3] = ["BaseOS", "AppStream", "CRB"];
/// The architectures the service publishes.
pub const ARCHES: [&str; 4] = ["x86_64", "aarch64", "ppc64le", "s390x"];

/// Why the file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum UpdateinfoError {
    /// Larger than a limit.
    #[error("the updateinfo file exceeds its limits")]
    TooLarge,
    /// Not the expected XML.
    #[error("not an updateinfo file: {0}")]
    Invalid(String),
}

/// The address of the file of one repository.
#[must_use]
pub fn updateinfo_url(base: &str, major: u16, repository: &str, arch: &str) -> String {
    format!(
        "{}/api/v3/updateinfo/rocky-linux/{major}/{repository}/updateinfo.xml?arch={arch}",
        base.trim_end_matches('/')
    )
}

fn attribute(element: &BytesStart<'_>, name: &str) -> Option<String> {
    element
        .attributes()
        .flatten()
        .find(|a| a.key.as_ref() == name)
        .and_then(|a| a.normalized_value(XmlVersion::Implicit1_0).ok())
        .map(std::borrow::Cow::into_owned)
}

#[derive(Default)]
struct Update {
    severity: String,
    cves: Vec<String>,
    packages: Vec<(String, String)>,
}

/// Adds the fixed builds of one file to `fixes`.
///
/// # Errors
///
/// Fails on a file that is too large, is cut short or is not `updateinfo` XML.
pub fn add_updateinfo(bytes: &[u8], fixes: &mut VendorFixes) -> Result<(), UpdateinfoError> {
    if bytes.len() > MAX_BYTES {
        return Err(UpdateinfoError::TooLarge);
    }
    let invalid = |why: &str| UpdateinfoError::Invalid(why.to_owned());
    let mut reader = Reader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut update: Option<Update> = None;
    let mut in_severity = false;
    let (mut opened, mut closed) = (false, false);
    loop {
        buf.clear();
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| UpdateinfoError::Invalid(e.to_string()))?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => match e.local_name().as_ref() {
                "updates" => {
                    opened = true;
                    closed |= empty;
                }
                "update" => update = Some(Update::default()),
                "severity" => in_severity = !empty,
                "reference" => {
                    if let Some(u) = update.as_mut()
                        && attribute(&e, "type").as_deref() == Some("cve")
                        && let Some(id) = attribute(&e, "id")
                    {
                        u.cves.push(id);
                        if u.cves.len() > MAX_PER_UPDATE {
                            return Err(UpdateinfoError::TooLarge);
                        }
                    }
                }
                "package" => {
                    if let Some(u) = update.as_mut()
                        && attribute(&e, "arch").as_deref() != Some("src")
                        && let (Some(name), Some(version), Some(release)) = (
                            attribute(&e, "name"),
                            attribute(&e, "version"),
                            attribute(&e, "release"),
                        )
                    {
                        let epoch = attribute(&e, "epoch").unwrap_or_else(|| "0".to_owned());
                        u.packages
                            .push((name, format!("{epoch}:{version}-{release}")));
                        if u.packages.len() > MAX_PER_UPDATE {
                            return Err(UpdateinfoError::TooLarge);
                        }
                    }
                }
                _ => {}
            },
            Event::Text(t) => {
                if in_severity && let Some(u) = update.as_mut() {
                    u.severity.push_str(&t.xml_content(XmlVersion::Implicit1_0));
                }
            }
            Event::End(e) => match e.local_name().as_ref() {
                "severity" => in_severity = false,
                "updates" => closed = true,
                "update" => {
                    if let Some(u) = update.take() {
                        let severity: Severity = severity_of(u.severity.trim());
                        let packages = u.packages.iter().map(|(n, b)| (n.as_str(), b.as_str()));
                        if !fixes.add(severity, &u.cves, packages) {
                            return Err(UpdateinfoError::TooLarge);
                        }
                    }
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    if !(opened && closed) {
        return Err(invalid("it is not a whole list of updates"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<updates>
  <update type="security">
    <id>RLSA-2026:1</id>
    <severity>Important</severity>
    <references>
      <reference id="CVE-2026-0001" type="cve" href="x"/>
      <reference id="123" type="bugzilla" href="x"/>
    </references>
    <pkglist><collection short="c">
      <package name="openssl" arch="x86_64" epoch="1" version="3.5.8" release="1.el9_8" src="s"><filename>f</filename></package>
      <package name="openssl" arch="src" epoch="1" version="3.5.8" release="1.el9_8" src="s"/>
    </collection></pkglist>
  </update>
</updates>"#;

    #[test]
    fn the_fixed_builds_of_each_update_are_read() {
        let mut fixes = VendorFixes::default();
        add_updateinfo(XML.as_bytes(), &mut fixes).unwrap();
        let found: Vec<_> = fixes.for_package("openssl").collect();
        assert_eq!(
            found,
            [("CVE-2026-0001", "1:3.5.8-1.el9_8", Severity::High)]
        );
        assert_eq!(
            updateinfo_url("https://x/", 9, "CRB", "aarch64"),
            "https://x/api/v3/updateinfo/rocky-linux/9/CRB/updateinfo.xml?arch=aarch64"
        );
    }

    #[test]
    fn a_file_that_is_not_whole_is_refused() {
        let mut fixes = VendorFixes::default();
        for bad in [
            "",
            "<html></html>",
            r#"{"error":"No advisories found"}"#,
            XML.split_at(XML.len() / 2).0,
        ] {
            assert!(add_updateinfo(bad.as_bytes(), &mut fixes).is_err(), "{bad}");
        }
        assert!(add_updateinfo(b"<updates/>", &mut fixes).is_ok());
    }
}
