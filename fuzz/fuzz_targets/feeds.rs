// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The KEV, EPSS, Arch, Fedora, NVD and Rocky Linux feeds never panic the parsers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut fixes = amivuln_sources::fixes::VendorFixes::default();
    let _ = amivuln_sources::rocky::add_updateinfo(data, &mut fixes);
    let _ = amivuln_sources::fixes::VendorFixes::from_reduced(data);
    let _ = amivuln_sources::kev::Kev::parse(data);
    let _ = amivuln_sources::epss::EpssScores::parse(data);
    let _ = amivuln_sources::arch::ArchTracker::parse(data);
    let _ = amivuln_sources::fedora::Updateinfo::parse(data);
    let wanted = std::collections::BTreeSet::from(["curl"]);
    let _ = amivuln_sources::fedora::Updateinfo::default().add_changelog(data, &wanted);
    let _ = amivuln_sources::alpine::Secdb::default().add(data);
    let _ = amivuln_sources::alpine::tracker_cves(data, "1.2.3");
    let _ = amivuln_sources::osv::parse_query_cves(data);
    let _ = amivuln_sources::cna::states_affected(data, "openssl", "3.0.7");
    let _ = amivuln_sources::redhat_oval::UnpatchedIndex::parse_bz2(data);
    let _ = amivuln_sources::nvd::parse_response(data, "nginx");
});
