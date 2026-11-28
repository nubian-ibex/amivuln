// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The qualitative rating of a CVSS 3.0, 3.1 or 4.0 vector, for advisories
//! that state a vector and no rating of their own. Version 3 is computed here.
//! Version 4 scores come from a lookup table, which the `cvss` crate holds; it
//! is read only where nothing else rates the advisory (ADR-0025).

/// `CRITICAL`, `HIGH`, `MEDIUM` or `LOW` for a CVSS 3 `vector`. `None` when it
/// is not a complete base vector, or when it scores 0.0 (no impact), so that
/// nothing is claimed that the vector does not say.
pub(crate) fn rating(vector: &str) -> Option<&'static str> {
    band(base_score(vector)?)
}

/// The same rating for a CVSS 4.0 vector, of its base metrics. `None` also
/// when any metric of the vector is invalid.
pub(crate) fn rating_v4(vector: &str) -> Option<&'static str> {
    band(base_score_v4(vector)?)
}

/// The qualitative rating scale, shared by versions 3 and 4.
fn band(score: f64) -> Option<&'static str> {
    Some(match score {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        s if s > 0.0 => "LOW",
        _ => return None,
    })
}

/// The base score of a CVSS 4.0 vector. The threat and environmental metrics
/// are left out, as the temporal ones of version 3 are: they only describe a
/// moment or a site, and an unreported exploit would lower the rating.
fn base_score_v4(vector: &str) -> Option<f64> {
    const BASE: [&str; 11] = [
        "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
    ];
    // The whole text must be valid before parts of it are left out.
    vector.parse::<cvss::v4::Vector>().ok()?;
    let base: Vec<&str> = vector
        .split('/')
        .filter(|part| {
            part.split_once(':').is_some_and(|(name, _)| {
                name == "CVSS" || BASE.iter().any(|b| b.eq_ignore_ascii_case(name))
            })
        })
        .collect();
    let parsed: cvss::v4::Vector = base.join("/").parse().ok()?;
    Some(parsed.score().value())
}

/// The base score as the specification computes it (CVSS 3.1, section 7.1).
fn base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.split('/');
    if !matches!(parts.next()?, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }
    let metrics: std::collections::BTreeMap<&str, &str> =
        parts.filter_map(|p| p.split_once(':')).collect();
    let get = |name: &str| metrics.get(name).copied();
    let changed = match get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let attack_vector = match get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let complexity = match get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let privileges = match (get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let interaction = match get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_of = |name: &str| match get(name)? {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let (c, i, a): (f64, f64, f64) = (impact_of("C")?, impact_of("I")?, impact_of("A")?);
    let loss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (loss - 0.029) - 3.25 * (loss - 0.02).powi(15)
    } else {
        6.42 * loss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * attack_vector * complexity * privileges * interaction;
    let scope = if changed { 1.08 } else { 1.0 };
    Some(round_up((scope * (impact + exploitability)).min(10.0)))
}

/// The specification's rounding: up to one decimal, ignoring float noise.
fn round_up(score: f64) -> f64 {
    let scaled = (score * 100_000.0).round();
    if scaled % 10_000.0 == 0.0 {
        scaled / 100_000.0
    } else {
        ((scaled / 10_000.0).floor() + 1.0) / 10.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_match_the_published_ones() {
        // Scores as NVD publishes them for these vectors.
        for (vector, score) in [
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
            ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3),
            ("AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            let got = base_score(&format!("CVSS:3.1/{vector}")).unwrap();
            assert!((got - score).abs() < 1e-9, "{vector}: {got} != {score}");
        }
    }

    #[test]
    fn an_incomplete_or_foreign_vector_has_no_rating() {
        for vector in [
            "",
            "CVSS:3.1/AV:N/AC:L",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ] {
            assert_eq!(rating(vector), None, "{vector}");
        }
    }

    const BASE_V4: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

    #[test]
    fn version_4_scores_match_the_published_ones() {
        // The base scores of the CVSS v4.0 Examples document of FIRST
        // (version 1.9), and the rating of each.
        for (vector, score, expected) in [
            // CVE-2022-41741
            (
                "AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                7.3,
                "HIGH",
            ),
            // CVE-2020-3549
            (
                "AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                7.7,
                "HIGH",
            ),
            // CVE-2023-3089
            (
                "AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
                8.3,
                "HIGH",
            ),
            // CVE-2021-44714
            (
                "AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                4.6,
                "MEDIUM",
            ),
            // CVE-2022-21830
            (
                "AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
                5.1,
                "MEDIUM",
            ),
            // CVE-2022-22186
            (
                "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
                6.9,
                "MEDIUM",
            ),
            // CVE-2023-21989
            (
                "AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
                5.9,
                "MEDIUM",
            ),
            // CVE-2020-3947
            (
                "AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                9.4,
                "CRITICAL",
            ),
            // CVE-2023-30560, with supplemental metrics
            (
                "AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:N/S:P/V:D",
                8.3,
                "HIGH",
            ),
        ] {
            let vector = format!("CVSS:4.0/{vector}");
            let got = base_score_v4(&vector).unwrap();
            assert!((got - score).abs() < 1e-9, "{vector}: {got} != {score}");
            assert_eq!(rating_v4(&vector), Some(expected), "{vector}");
        }
    }

    #[test]
    fn version_4_threat_and_environment_do_not_move_the_base_score() {
        // CVE-2020-3549 is published as 7.7, and as 5.2 with `E:U`. The
        // rating is the base one, as for version 3.
        let base = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        for suffix in [
            "",
            "/E:X",
            "/E:A",
            "/E:P",
            "/E:U",
            "/e:u",
            "/E:U/CR:L/MAV:P/MVC:N",
        ] {
            let got = base_score_v4(&format!("{base}{suffix}")).unwrap();
            assert!((got - 7.7).abs() < 1e-9, "{suffix}: {got}");
        }
        // Debian's vectors (DEBIAN-CVE-2026-6791 and DEBIAN-CVE-2026-54411,
        // recorded 2026-11-28) spell out every metric. FIRST's calculator
        // scores the first 9.0, and 6.6 with its `E:U`; the second 8.2, and
        // 6.9 with its `E:P`.
        let spelled = |base: &str, e: &str, au: &str, v: &str| {
            format!(
                "CVSS:4.0/{base}/E:{e}/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X\
                 /MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:{au}/R:X/V:{v}/RE:X/U:X"
            )
        };
        for (base, e, au, v, expected) in [
            (
                "AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:H/SC:N/SI:L/SA:H",
                "U",
                "X",
                "X",
                "CRITICAL",
            ),
            (
                "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                "P",
                "N",
                "D",
                "HIGH",
            ),
        ] {
            let full = spelled(base, e, au, v);
            assert_eq!(rating_v4(&full), Some(expected), "{full}");
            assert_eq!(
                base_score_v4(&full),
                base_score_v4(&format!("CVSS:4.0/{base}")),
                "{full}"
            );
        }
    }

    #[test]
    fn a_version_4_vector_without_a_score_has_no_rating() {
        let no_impact = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N";
        for vector in [
            "",
            "/",
            ":",
            "CVSS",
            "CVSS:4.0",
            "CVSS:4.0/",
            "CVSS:4.0//",
            no_impact,
            // Version 3 vectors belong to `rating`.
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            // `X` is not a value of a base metric.
            "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            // A base metric cannot take a modified-only value.
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
        ] {
            assert_eq!(rating_v4(vector), None, "{vector:?}");
        }
        // An invalid metric that the base score would not read still refuses
        // the vector: it is not what it claims to be.
        for suffix in [
            "/",
            "/E",
            "/E:",
            "/E:Z",
            "/E:P:U",
            "/ZZ:N",
            "/AV:N",
            "/E:P/E:U",
            "/\u{e9}:\u{e9}",
            "/MAV:Z",
        ] {
            let vector = format!("{BASE_V4}{suffix}");
            assert_eq!(rating_v4(&vector), None, "{vector:?}");
        }
    }

    /// The binary aborts on panic, so no text may reach one in the parser.
    #[test]
    fn hostile_version_4_vectors_never_panic() {
        let full = format!(
            "{BASE_V4}/E:P/CR:H/IR:M/AR:L/MAV:A/MAC:H/MAT:P/MPR:L/MUI:A/MVC:L/MVI:N\
             /MVA:X/MSC:H/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:H/U:Red"
        );
        assert!(rating_v4(&full).is_some(), "{full}");
        // Every truncation, and every single character replaced.
        for end in 0..=full.len() {
            let _ = rating_v4(&full[..end]);
        }
        for at in 0..full.len() {
            for c in ['/', ':', 'X', 'S', 'Z', 'a', '0', ' ', '\0', '\u{df}'] {
                let mut hostile = full.clone();
                hostile.replace_range(at..=at, &c.to_string());
                let _ = rating_v4(&hostile);
            }
        }
        // Every metric with every value, its own or another metric's, in
        // front of, instead of and behind the legitimate one.
        let names: Vec<&str> = full
            .split('/')
            .skip(1)
            .filter_map(|p| p.split(':').next())
            .collect();
        for name in &names {
            for value in [
                "", "X", "N", "A", "P", "L", "H", "U", "S", "M", "Y", "I", "C", "D", "Green", "?",
            ] {
                let metric = format!("{name}:{value}");
                let _ = rating_v4(&format!("{BASE_V4}/{metric}"));
                let swapped: Vec<&str> = full
                    .split('/')
                    .map(|p| {
                        if p.split(':').next() == Some(*name) {
                            metric.as_str()
                        } else {
                            p
                        }
                    })
                    .collect();
                let _ = rating_v4(&swapped.join("/"));
            }
        }
        for huge in [
            "/".repeat(100_000),
            format!("{BASE_V4}{}", "/E:P".repeat(100_000)),
            format!("CVSS:4.0/{}", "A".repeat(1_000_000)),
        ] {
            assert_eq!(rating_v4(&huge), None);
        }
    }

    /// Only base vectors are scored, and there are few enough to score every
    /// one: no accepted text can reach a panic in the scoring tables.
    #[test]
    fn every_version_4_base_vector_has_a_score() {
        let metrics: [(&str, &str); 11] = [
            ("AV", "NALP"),
            ("AC", "LH"),
            ("AT", "NP"),
            ("PR", "NLH"),
            ("UI", "NPA"),
            ("VC", "HLN"),
            ("VI", "HLN"),
            ("VA", "HLN"),
            ("SC", "HLN"),
            ("SI", "HLN"),
            ("SA", "HLN"),
        ];
        let count: usize = metrics.iter().map(|(_, values)| values.len()).product();
        for mut n in 0..count {
            let mut vector = String::from("CVSS:4.0");
            for (name, values) in metrics {
                let at = n % values.len();
                let value = &values[at..=at];
                n /= values.len();
                vector.extend(["/", name, ":", value]);
            }
            let score = base_score_v4(&vector).unwrap();
            assert!((0.0..=10.0).contains(&score), "{vector}: {score}");
        }
    }
}
