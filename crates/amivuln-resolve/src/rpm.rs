// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Installed package lookup through `rpm`.

use amivuln_core::{
    Ecosystem, PackageRef, ProcessError, ProcessOutput, ProcessRunner, Program, Provenance, Version,
};

use crate::{PackageResolver, ResolveError};

pub(crate) const QUERY_FORMAT: &str =
    "%{EPOCH}\t%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n";

/// [`QUERY_FORMAT`] with the module stream, for the distributions that have
/// module streams.
const MODULE_QUERY_FORMAT: &str =
    "%{EPOCH}\t%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n";

/// Runs `rpm BEFORE --qf FORMAT AFTER`, asking for the module label on RHEL 8
/// and later and its rebuilds. An rpm that does not know the tag (a host's
/// older one reading a container) is asked again without it, and the stream
/// stays unknown. Such an rpm may exit 0 and write nothing, so an empty answer
/// counts as a refusal too.
pub(crate) fn run_query(
    runner: &(impl ProcessRunner + ?Sized),
    ecosystem: Ecosystem,
    before: &[&str],
    after: &[&str],
) -> Result<ProcessOutput, ProcessError> {
    let run = |format: &str| {
        let args: Vec<&str> = before
            .iter()
            .copied()
            .chain(["--qf", format])
            .chain(after.iter().copied())
            .collect();
        runner.run(Program::Rpm, &args)
    };
    let modules = match ecosystem {
        Ecosystem::Rhel(value) => Ecosystem::rhel_release(value).0 >= 8,
        Ecosystem::Rocky(_) | Ecosystem::Alma(_) => true,
        _ => false,
    };
    if modules {
        let out = run(MODULE_QUERY_FORMAT)?;
        if out.success && !out.stdout.is_empty() {
            return Ok(out);
        }
    }
    run(QUERY_FORMAT)
}

/// Resolver backed by the rpm database.
#[derive(Debug)]
pub struct RpmResolver<'a, R> {
    runner: &'a R,
    ecosystem: Ecosystem,
}

impl<'a, R: ProcessRunner> RpmResolver<'a, R> {
    /// Creates a resolver that tags packages with `ecosystem`.
    pub fn new(runner: &'a R, ecosystem: Ecosystem) -> Self {
        Self { runner, ecosystem }
    }

    fn query(&self, flag: &str, subject: &str) -> Result<Vec<PackageRef>, ResolveError> {
        if subject.chars().any(char::is_control) {
            return Err(ResolveError::NotFound(subject.escape_default().to_string()));
        }
        let out = run_query(self.runner, self.ecosystem, &[flag], &["--", subject])?;
        if !out.success {
            // rpm exits non-zero when nothing matches.
            return Err(ResolveError::NotFound(subject.to_owned()));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut pkgs = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            pkgs.push(parse_line(line, self.ecosystem)?);
        }
        if pkgs.is_empty() {
            return Err(ResolveError::NotFound(subject.to_owned()));
        }
        // Multilib: the same build installed for several architectures is one
        // package for vulnerability purposes.
        let mut seen: Vec<(String, String)> = Vec::new();
        pkgs.retain(|p| {
            let key = (p.name.clone(), p.version.to_string());
            let new = !seen.contains(&key);
            if new {
                seen.push(key);
            }
            new
        });
        Ok(pkgs)
    }

    fn single(subject: &str, mut pkgs: Vec<PackageRef>) -> Result<PackageRef, ResolveError> {
        if pkgs.len() == 1 {
            return pkgs
                .pop()
                .ok_or_else(|| ResolveError::NotFound(subject.to_owned()));
        }
        let list = pkgs
            .iter()
            .map(|p| format!("{}-{}", p.name, p.version))
            .collect::<Vec<_>>()
            .join(", ");
        Err(ResolveError::Ambiguous(subject.to_owned(), list))
    }
}

impl<R: ProcessRunner> PackageResolver for RpmResolver<'_, R> {
    fn owner_of(&self, path: &str) -> Result<PackageRef, ResolveError> {
        Self::single(path, self.query("-qf", path)?)
    }

    fn by_name(&self, name: &str) -> Result<PackageRef, ResolveError> {
        Self::single(name, self.query("-q", name)?)
    }

    fn list_all(&self) -> Result<Vec<PackageRef>, ResolveError> {
        let out = run_query(self.runner, self.ecosystem, &["-qa"], &[])?;
        if !out.success {
            return Err(ResolveError::Parse("rpm -qa failed".into()));
        }
        parse_installed(&String::from_utf8_lossy(&out.stdout), self.ecosystem)
    }
}

/// The packages in `rpm -qa --qf QUERY_FORMAT` output, sorted by name then
/// version. Pseudo packages are dropped and a build installed for several
/// architectures (multilib) counts once. Shared with the container reader, so
/// both keep the source package name an advisory database may be keyed by.
///
/// # Errors
///
/// [`ResolveError::Parse`] for a line that is not in the query format.
pub(crate) fn parse_installed(
    text: &str,
    ecosystem: Ecosystem,
) -> Result<Vec<PackageRef>, ResolveError> {
    let mut pkgs = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let p = parse_line(line, ecosystem)?;
        // gpg-pubkey pseudo packages carry no software.
        if p.name != "gpg-pubkey" {
            pkgs.push(p);
        }
    }
    pkgs.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.to_string().cmp(&b.version.to_string()))
    });
    pkgs.dedup_by(|a, b| a.name == b.name && a.version == b.version);
    Ok(pkgs)
}

/// Parses one tab-separated line produced with [`QUERY_FORMAT`].
fn parse_line(line: &str, ecosystem: Ecosystem) -> Result<PackageRef, ResolveError> {
    let bad = || ResolveError::Parse(line.chars().take(120).collect());
    let mut f = line.split('\t');
    let (epoch, name, version, release, arch, srpm) = (
        f.next().ok_or_else(bad)?,
        f.next().ok_or_else(bad)?,
        f.next().ok_or_else(bad)?,
        f.next().ok_or_else(bad)?,
        f.next().ok_or_else(bad)?,
        f.next().ok_or_else(bad)?,
    );
    let label = f.next();
    if f.next().is_some() || name.is_empty() || version.is_empty() {
        return Err(bad());
    }
    let evr = if epoch == "(none)" || epoch.is_empty() {
        format!("{version}-{release}")
    } else {
        format!("{epoch}:{version}-{release}")
    };
    let parsed = evr.parse().unwrap_or_else(|never| match never {});
    let source = source_name(srpm);
    let needed = source
        .as_deref()
        .is_some_and(|s| crate::build::needs_source_release(ecosystem, name, s));
    Ok(PackageRef {
        module_stream: label.and_then(crate::build::module_stream),
        source_vr: source_release(srpm)
            .filter(|vr| needed || *vr != format!("{version}-{release}")),
        ecosystem,
        name: name.to_owned(),
        source_name: source,
        version: Version::Rpm(parsed),
        arch: (arch != "(none)").then(|| arch.to_owned()),
        slot: None,
        upstream: None,
        provenance: Provenance::PackageDb,
    })
}

/// A source rpm's file name without its suffix. A `NoSource` rpm, which leaves
/// some sources out, is a source rpm too.
fn source_stem(srpm: &str) -> Option<&str> {
    srpm.strip_suffix(".src.rpm")
        .or_else(|| srpm.strip_suffix(".nosrc.rpm"))
}

/// `bash-5.3.9-3.fc44.src.rpm` gives `bash`.
pub(crate) fn source_name(srpm: &str) -> Option<String> {
    let base = source_stem(srpm)?;
    let without_release = base.rsplit_once('-')?.0;
    let name = without_release.rsplit_once('-')?.0;
    (!name.is_empty()).then(|| name.to_owned())
}

/// `bash-5.3.9-3.fc44.src.rpm` gives `5.3.9-3.fc44`.
pub(crate) fn source_release(srpm: &str) -> Option<String> {
    let base = source_stem(srpm)?;
    let (rest, release) = base.rsplit_once('-')?;
    let (_, version) = rest.rsplit_once('-')?;
    Some(format!("{version}-{release}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_support::FakeRunner;

    const BASH: &str = "(none)\tbash\t5.3.9\t3.fc44\tx86_64\tbash-5.3.9-3.fc44.src.rpm\n";

    #[test]
    fn owner_of_parses_package() {
        let r = FakeRunner::ok(BASH);
        let p = RpmResolver::new(&r, Ecosystem::Fedora(44))
            .owner_of("/usr/bin/bash")
            .unwrap();
        assert_eq!(p.name, "bash");
        assert_eq!(p.source_name.as_deref(), Some("bash"));
        assert_eq!(p.version.to_string(), "5.3.9-3.fc44");
        assert_eq!(p.arch.as_deref(), Some("x86_64"));
        assert_eq!(p.provenance, Provenance::PackageDb);
        let calls = r.calls.borrow();
        assert_eq!(
            calls[0],
            ["-qf", "--qf", QUERY_FORMAT, "--", "/usr/bin/bash"]
        );
    }

    #[test]
    fn epoch_is_kept() {
        let r = FakeRunner::ok("1\tnginx\t1.26.2\t1.fc41\tx86_64\tnginx-1.26.2-1.fc41.src.rpm\n");
        let p = RpmResolver::new(&r, Ecosystem::Fedora(41))
            .by_name("nginx")
            .unwrap();
        assert_eq!(p.version.to_string(), "1:1.26.2-1.fc41");
    }

    #[test]
    fn several_installed_versions_are_ambiguous() {
        let r = FakeRunner::ok(
            "(none)\tkernel-core\t7.2.11\t200.fc44\tx86_64\tkernel-7.2.11-200.fc44.src.rpm\n\
             (none)\tkernel-core\t7.2.12\t200.fc44\tx86_64\tkernel-7.2.12-200.fc44.src.rpm\n",
        );
        let e = RpmResolver::new(&r, Ecosystem::Fedora(44))
            .by_name("kernel-core")
            .unwrap_err();
        assert!(
            matches!(e, ResolveError::Ambiguous(_, ref l) if l.contains("7.2.11") && l.contains("7.2.12"))
        );
    }

    #[test]
    fn multilib_by_name_is_one_package() {
        let r = FakeRunner::ok(
            "(none)\topenssl-libs\t3.5.9\t1.fc44\tx86_64\topenssl-3.5.9-1.fc44.src.rpm\n\
             (none)\topenssl-libs\t3.5.9\t1.fc44\ti686\topenssl-3.5.9-1.fc44.src.rpm\n",
        );
        let p = RpmResolver::new(&r, Ecosystem::Fedora(44))
            .by_name("openssl-libs")
            .unwrap();
        assert_eq!(p.name, "openssl-libs");
    }

    #[test]
    fn same_package_on_two_arches_owns_a_shared_file() {
        let r = FakeRunner::ok(
            "(none)\tfoo\t1\t1.fc44\tx86_64\tfoo-1-1.fc44.src.rpm\n(none)\tfoo\t1\t1.fc44\ti686\tfoo-1-1.fc44.src.rpm\n",
        );
        assert!(
            RpmResolver::new(&r, Ecosystem::Fedora(44))
                .owner_of("/usr/share/foo")
                .is_ok()
        );
    }

    #[test]
    fn not_found_and_garbage() {
        let r = FakeRunner::failing();
        assert!(matches!(
            RpmResolver::new(&r, Ecosystem::Fedora(44)).by_name("nope"),
            Err(ResolveError::NotFound(_))
        ));
        let r = FakeRunner::ok("garbage\n");
        assert!(matches!(
            RpmResolver::new(&r, Ecosystem::Fedora(44)).by_name("x"),
            Err(ResolveError::Parse(_))
        ));
    }

    #[test]
    fn control_characters_never_reach_rpm() {
        let r = FakeRunner::ok(BASH);
        assert!(
            RpmResolver::new(&r, Ecosystem::Fedora(44))
                .by_name("a\nb")
                .is_err()
        );
        assert!(r.calls.borrow().is_empty());
    }

    #[test]
    fn list_all_skips_pubkeys_and_sorts() {
        let r = FakeRunner::ok(
            "(none)\tzlib\t1\t1.fc44\tx86_64\tzlib-1-1.fc44.src.rpm\n\
             (none)\tgpg-pubkey\t1\t2\t(none)\t(none)\n\
             (none)\tbash\t5\t1.fc44\tx86_64\tbash-5-1.fc44.src.rpm\n",
        );
        let all = RpmResolver::new(&r, Ecosystem::Fedora(44))
            .list_all()
            .unwrap();
        let names: Vec<&str> = all.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["bash", "zlib"]);
        assert_eq!(r.calls.borrow()[0][0], "-qa");
    }

    #[test]
    fn list_all_collapses_multilib() {
        let r = FakeRunner::ok(
            "(none)\tglibc\t2.42\t1.fc44\tx86_64\tglibc-2.42-1.fc44.src.rpm\n\
             (none)\tglibc\t2.42\t1.fc44\ti686\tglibc-2.42-1.fc44.src.rpm\n",
        );
        assert_eq!(
            RpmResolver::new(&r, Ecosystem::Fedora(44))
                .list_all()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn the_source_release_is_kept_when_it_can_matter() {
        let line = "8\tdevice-mapper\t1.02.181\t15.el8\tx86_64\tlvm2-2.03.14-15.el8.src.rpm";
        let p = parse_line(line, Ecosystem::Rocky(8)).unwrap();
        assert_eq!(p.source_name.as_deref(), Some("lvm2"));
        assert_eq!(p.source_vr.as_deref(), Some("2.03.14-15.el8"));
        // The source package itself carries the source's epoch.
        let line = "1\topenssl\t1.1.1k\t12.el8_9\tx86_64\topenssl-1.1.1k-12.el8_9.src.rpm";
        let p = parse_line(line, Ecosystem::Rocky(8)).unwrap();
        assert_eq!(p.source_vr, None);
        // A Rocky Linux subpackage may have an epoch of its own (`perl-doc`
        // has none, `perl` has 4), so its release is kept even when equal.
        let line = "(none)\tperl-doc\t5.32.1\t484.el9_8\tnoarch\tperl-5.32.1-484.el9_8.src.rpm";
        let p = parse_line(line, Ecosystem::Rocky(9)).unwrap();
        assert_eq!(p.source_vr.as_deref(), Some("5.32.1-484.el9_8"));
        let p = parse_line(line, Ecosystem::Fedora(44)).unwrap();
        assert_eq!(p.source_vr, None);
    }

    #[test]
    fn the_module_stream_is_read_from_the_label() {
        let line = "1\tnodejs\t22.1\t2.module+el8.10.0+1+a\tx86_64\tnodejs-22.1-2.module+el8.10.0+1+a.src.rpm";
        let with = |label: &str| {
            parse_line(&format!("{line}\t{label}"), Ecosystem::Rhel(8))
                .unwrap()
                .module_stream
        };
        assert_eq!(
            with("nodejs:22:8100020261104150431:6d880403").as_deref(),
            Some("nodejs:22")
        );
        assert_eq!(with("(none)"), None);
        assert_eq!(with("bad stream:1"), None);
    }

    #[test]
    fn only_the_rhel_family_is_asked_for_the_module_label() {
        let line = "(none)\tbash\t4.4\t1.el8\tx86_64\tbash-4.4-1.el8.src.rpm\n";
        for (ecosystem, asked) in [
            (Ecosystem::Rhel(8), true),
            (Ecosystem::Rocky(9), true),
            (Ecosystem::Alma(8), true),
            (Ecosystem::Rhel(7), false),
            (Ecosystem::Fedora(44), false),
            (Ecosystem::Opensuse(1506), false),
        ] {
            let runner = FakeRunner::ok(line);
            RpmResolver::new(&runner, ecosystem).list_all().unwrap();
            let calls = runner.calls.borrow();
            assert_eq!(
                calls[0].iter().any(|a| a.contains("MODULARITYLABEL")),
                asked,
                "{ecosystem:?}"
            );
        }
    }

    #[test]
    fn an_rpm_without_the_module_tag_is_asked_again_without_it() {
        // rpm 4.14 on openSUSE Leap does not know MODULARITYLABEL: it prints
        // the error, exits 0 and writes nothing. Another may exit non-zero.
        let line = "(none)\tbash\t4.4\t1.el8\tx86_64\tbash-4.4-1.el8.src.rpm\n";
        for first in [(true, ""), (false, "")] {
            let runner = FakeRunner::replies(&[first, (true, line)]);
            let found = RpmResolver::new(&runner, Ecosystem::Rocky(8))
                .list_all()
                .unwrap();
            assert_eq!(found.len(), 1, "{first:?}");
            assert_eq!(found[0].module_stream, None);
            let calls = runner.calls.borrow();
            assert_eq!(calls.len(), 2);
            assert!(!calls[1].iter().any(|a| a.contains("MODULARITYLABEL")));
        }
    }

    #[test]
    fn source_name_cases() {
        assert_eq!(
            source_name("bash-5.3.9-3.fc44.src.rpm").as_deref(),
            Some("bash")
        );
        assert_eq!(
            source_name("python-foo-bar-1.0-2.fc44.src.rpm").as_deref(),
            Some("python-foo-bar")
        );
        assert_eq!(source_name("(none)"), None);
    }

    /// openSUSE builds its kernels and a few other packages from `NoSource`
    /// rpms: the source rpm leaves some tarballs out and says so in its name.
    #[test]
    fn a_nosrc_rpm_names_the_source_too() {
        let line = "(none)\tkernel-default-devel\t6.4.0\t150600.21.3\tx86_64\t\
                    kernel-default-6.4.0-150600.21.3.nosrc.rpm";
        let p = parse_line(line, Ecosystem::Opensuse(1506)).unwrap();
        assert_eq!(p.source_name.as_deref(), Some("kernel-default"));
        assert_eq!(p.source_vr, None);
        assert_eq!(
            source_release("dtb-aarch64-6.4.0-150600.21.1.nosrc.rpm").as_deref(),
            Some("6.4.0-150600.21.1")
        );
    }
}
