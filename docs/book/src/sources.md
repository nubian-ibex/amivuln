# Data sources

- **Arch Security Tracker**: CVE status and fixed version on Arch (`https://security.archlinux.org/issues/all.json`)
- **Fedora changelogs**: the CVEs earlier updates fixed, from `other.xml` of the same repository
- **Fedora `updateinfo`**: security updates and the CVEs they fix on Fedora (`https://dl.fedoraproject.org/pub/fedora/linux/updates/<release>/Everything/<arch>/repodata/`)
- **Alpine security tracker and `secdb`**: what Alpine has fixed, what does not apply and what is open (`https://security.alpinelinux.org`, `https://secdb.alpinelinux.org`)
- **CVE records** (`https://cveawg.mitre.org`, source `upstream-range`, ADR-0046), for Rocky Linux, AlmaLinux and RHEL: Red Hat moves some packages, OpenSSL among them, to a newer upstream version within a release, and the new one's errata list CVEs of code the old one never had. When a fix is in another upstream version and the project's own record says the installed one is not affected, the finding is unverified, not affected. A missing record, or one that cannot be read for sure, leaves it affected. Only CVE ids are sent; `sources.upstream_range.enabled = false` turns it off.
- **OSV**: Debian, Ubuntu, Alpine, openSUSE, Red Hat Enterprise Linux, Rocky Linux, `AlmaLinux`, Go modules and `crates.io` (`https://api.osv.dev/v1/querybatch`, one advisory document per id, and on Ubuntu one per CVE that no advisory rates). Advisories that also exist in the distro trackers carry the same meaning; for Go and crates exact versions are what decide.
- **CISA KEV**: actively exploited CVEs (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
- **FIRST EPSS**: probability of exploitation (`https://api.first.org/data/v1/epss`)

The distribution source is required by default. KEV and EPSS enrich the
result and are optional: if they fail the output says so, but the result is
still complete.

## Why not OSV for Fedora and Arch

The OSV ecosystem list (checked 2026-11-07) contains Debian, Ubuntu, Alpine,
Red Hat, Rocky, AlmaLinux, SUSE and others, but not Fedora or Arch Linux. For
these two, the distribution's own data is the source of truth.

## Fedora specifics

`updateinfo` states which CVEs an update fixed. amivuln reports a CVE as
affecting an installed package when Fedora has published a fix in a newer
version. Only CVE ids that open a bugzilla bug title are trusted; ids that
appear only in free-text descriptions are ignored, because "regression from
the fix for CVE-X" would otherwise mark CVE-X as fixed. A security update that
names no CVE is reported under its update id. A CVE without a published fix is
not visible in this data.

`updateinfo` lists only the last update of each package, so the fixes of the
ones it replaced are read from the `%changelog` of the same repository (source
`fedora-changelog`, ADR-0044). A changelog states no severity: the CVE's record in
OSV rates it, by its CVSS vector (only the CVE id is sent), and with
`--mitigations` Red Hat's rating, which Fedora's bugs carry, is used instead. A changelog keeps few entries and a rebase may name no CVE,
so a Fedora result is a lower bound and says so (source `bodhi`, `skipped`).

## Red Hat Enterprise Linux

RHEL is judged from OSV's `Red Hat` ecosystem, which republishes Red Hat
security advisories (RHSA and RHBA). Enhancement advisories (RHEA) are not
read, so a CVE that only one of them fixes is not shown (ADR-0023). OSV files a
package under the repository it ships in
(`Red Hat:enterprise_linux:9::baseos`) and the rpm database does not record
which, so amivuln asks `baseos`, `appstream`, `crb`, `extensions`,
`fastdatapath`, `highavailability`, `nfv`, `realtime` (the two that hold
`kernel-rt`), `resilientstorage`, `sap`, `sap_hana` and `supplementary`, and
merges the answers. One CVE usually has several fixes, one per minor stream (GA, EUS,
E4S). amivuln follows the Fedora rule: an installed version at or above any
published fix is patched, and an older one is reported against the lowest fix.
A host that is not on the lowest stream can therefore see a fix it cannot
install; the finding names the version so the stream can be checked.

**Unfixed CVEs.** OSV carries advisories that shipped a fix. A CVE that Red Hat
has not fixed (`Affected`, `Fix deferred`, `Will not fix`, `Out of support
scope`) has no advisory there, so on RHEL 8 and 9, and on Rocky Linux and
AlmaLinux 8 and 9, which rebuild the same sources, amivuln also reads Red Hat's
OVAL file "including unpatched" (ADR-0014, source `redhat-oval`): about 11 MB,
read once per cache refresh and reduced to a small index. Each package, whether
of the host, a container image or an SBOM, gets the file of its own release,
whatever the host runs, so a run over several releases downloads one file for
each. A package is matched by its binary or source package name, and each CVE found is
reported as affected with no fix version, never as clean, and Red Hat's own
state for it is shown: `no fix published (Will not fix)` in the text output,
`distro_status.vendor_state` in the JSON, and in CycloneDX and OpenVEX as part
of the analysis (`will_not_fix` as the response for `Will not fix` and `Out of
support scope`). A CVE OSV already has an answer for, for that package, keeps OSV's answer; one that is only unverified becomes affected, on a module package only by an entry of its stream. `Under investigation` is not reported.
The same file names the module stream of its module builds, which decides which
module fixes apply to a RHEL package (see
[Supported distributions](#supported-distributions) and ADR-0023). Red Hat
publishes no such file for release 10, so the source is shown as skipped there
and a result for RHEL 10 or a rebuild of it stays a lower bound. Nothing about the host is sent; turn it
off with `sources.rhel_unpatched.enabled = false`. The data is published by Red
Hat under CC BY 4.0. Kernel packages are listed against hundreds of CVEs,
most of them low and deferred: that is what Red Hat says.
Severity comes from the rating Red Hat links in each advisory (Important maps
to high).

**Rocky Linux fixes OSV leaves out.** OSV's copy of Rocky's advisories does not
name every CVE: on `rockylinux:9.3` ten fixed CVEs of OpenSSL and curl had no
record. So each Rocky Linux package is also compared with two other lists of
fixed builds (source `rocky-errata`, ADR-0040): Rocky's own `updateinfo.xml`
from its advisory service (`apollo.build.resf.org`, BaseOS, AppStream and CRB)
and, on 8 and 9, the fixes of Red Hat's OVAL file, which amivuln already reads
for the unfixed CVEs, because Rocky rebuilds those sources. They only add a CVE
for which OSV has no answer for that package; a package below the earliest of
those builds is affected, with that build as the fix. Module builds are left
to the module sources below. Only the release and architecture are sent. The
files are about 32 MB per release and architecture, generated by the service as
they are asked for, and reduced in the cache, so the first run takes some 30 s
longer. The source is required: when it cannot answer, the result is incomplete
(exit 2). Turn it off with `sources.rocky_errata.enabled = false`, or point
`sources.rocky_errata.url` at a mirror.

Like Red Hat's own data, this flags a package below a rebased version: many
OpenSSL CVEs of code that 3.0.7 does not have are fixed "in" 3.2.2 or 3.5.x,
and are reported until the package is updated.

**Rocky Linux module streams.** OSV records no module stream and Rocky builds
its modules itself, so Red Hat's build ids say nothing about its packages.
For each Rocky Linux module package, amivuln asks Rocky's advisory service
(`apollo.build.resf.org`, source `apollo`, ADR-0035) about each advisory that
names a module fix for it: one small document per advisory, which names the
module and stream of every build. Only advisory ids are sent, nothing about
the host. The source is required: when it cannot answer, the result is
incomplete (exit 2) and the module fixes of those packages are unverified.
Turn it off with `sources.rocky_modules.enabled = false`, which falls back to
the product's major version (ADR-0021); use `sources.rocky_modules.url` for a
mirror. Measured on 2026-12-09, `nginx:1.22` on Rocky Linux 9: 33 findings by
the major version, 14 affected and 19 unverified by the streams: the 19 were
fixes of the `1.24` and `1.26` streams.

**AlmaLinux module streams.** AlmaLinux publishes no document per advisory but
one errata file per release (`errata.almalinux.org/9/errata.json`, about 35 MB,
source `alma-errata`, ADR-0036), which names the module and stream of every
module advisory. For an AlmaLinux 8 or 9 module package it is downloaded, reduced
to the build ids and streams (under a megabyte) and kept in the cache, so it is
read again only when the cache expires. Nothing about the host is sent. The
source is required like the Rocky Linux one; turn it off with
`sources.alma_modules.enabled = false` or point `sources.alma_modules.url` at a
mirror. Measured on 2026-12-09, `nginx:1.22` on AlmaLinux 9: 32 findings by the
major version, 14 affected and 18 unverified by the streams.

## Where the data lives offline

`amivuln db build` packs everything consulted into a `tar.zst` that another
host verifies, `amivuln db pull`, and queries with `--offline` (see the guide). VEX
input comes from documents you supply with `--vex`.

## Supported distributions

How a target is identified, and what the data can and cannot show:

- **Fedora.** The host is read through `rpm`. Data: the `updateinfo` of the release of each package, so a container or `--distro` of another release than the host's gets its own. A CVE with no published fix is not visible.
- **Arch Linux.** The host is read through `pacman`. Data: the Arch Security Tracker, which also lists vulnerable packages with no fix. EndeavourOS is read the same way, because it installs Arch's packages from Arch's repositories; the few packages of its own repository are not in the tracker, so nothing is said about them. Other derivatives are not recognised through `ID_LIKE`: ones that rebuild or delay packages would be judged wrongly. The report names the system `arch`.
- **Red Hat Enterprise Linux 8, 9 and 10.** The host is read through `rpm`; UBI containers work. Data: OSV's Red Hat ecosystem, plus the unfixed CVEs of Red Hat's OVAL file on RHEL 8 and 9 (see below); RHEL 10 stays a lower bound. RHEL 10 is judged by its minor release (ADR-0017), read from `VERSION_ID` or given as `--distro rhel:10.2`: that minor and the later ones are asked, so a host on an earlier minor can be shown a fix only a later one ships, and a RHEL 10 given without a minor is incomplete. The Extended Update Support streams are not read. On a module package of RHEL 8 or 9, a module fix applies only when the build id in its version belongs to the package's module stream in Red Hat's OVAL file (ADR-0023); otherwise, and when that file names no such build (an advisory newer than the file), the CVE is unverified unless Red Hat lists it as unfixed for the stream. Without the file (disabled, not downloadable, or only cached by 1.3.1 or earlier) such a package makes the result incomplete (exit 2).
- **Rocky Linux and AlmaLinux 8, 9 and 10.** The host is read through `rpm`. Data: OSV, which holds one ecosystem for every minor of a release, plus on 8 and 9 the unfixed CVEs of Red Hat's OVAL file for the same release (see below), because both rebuild Red Hat's sources. On Rocky Linux the fixes OSV leaves out are read from Rocky's updateinfo and from the same OVAL file (source `rocky-errata`, ADR-0040; see below). OSV files many Rocky Linux advisories under the source package, so both names are asked (ADR-0018). A subpackage's epoch can differ from its source's, so a fix filed under the source is compared by version and release, unless both state an epoch or their module builds differ. Rocky Linux's errata keep only the last digit of a two-digit epoch (`bind` has 32, its fixes say 2), which amivuln reads back as the installed epoch. A Rocky Linux package given without its source or the source's release, as with `name@version` or a purl whose `upstream` qualifier is not the source rpm's file name, is shown with what is found and is incomplete. A fix built for a module stream is not applied to a RHEL, Rocky Linux or AlmaLinux package installed outside a module. Nor is a fix built outside a module applied to a module package; a CVE with no other fix is unverified. A package of a module stream also gets the unfixed CVEs of that stream, read from the rpm database or the SBOM, and is incomplete without it (ADR-0020). On Rocky Linux the stream of a module fix is the one Rocky's advisories name for its build id (source `apollo`, ADR-0035; see below), and a build they do not name cannot judge. On AlmaLinux 8 and 9 it is the one AlmaLinux's errata name (source `alma-errata`, ADR-0036; see below). With either source disabled, a module fix of another product major version belongs to another stream and is not applied (ADR-0021); streams that share a major version are not told apart then. On Rocky Linux and AlmaLinux 8 and 9, a fix Red Hat shipped is judged even before the rebuild's advisory names it (ADR-0040, ADR-0043).
- **Release 10 of the rebuilds** (ADR-0024). A Rocky Linux 10 result is a lower bound: no list of unfixed CVEs exists, and Red Hat publishes no file to check Rocky's advisories against. An AlmaLinux 10 result is always incomplete (exit 2): many of its advisories, in OSV and in AlmaLinux's own errata, name only the noarch packages of an update, so a vulnerable binary such as `glibc` can read as clean. What is found is shown. AlmaLinux Kitten is not recognised.
- **Debian and Ubuntu.** The host is read from `/var/lib/dpkg` (nothing is run); containers, `--packages-from` lists, SBOMs and `name@version` work too, with the source package's name where the input cannot state it (ADR-0019). Advisories name source packages and their versions, so those are what is compared (the `Source:` field, a purl's `upstream` qualifier or Trivy's source properties), and a signed kernel image is judged as the kernel it was built from (`Built-Using:`). Data: OSV, which also lists open issues (reported as affected with no fix version). An advisory can cover several packages: only a fix that names the package counts, and a package the advisory lists without a fix is affected with none. An Ubuntu notice (`USN-*`) also covers several releases: a CVE only it names, whose own record does not list the package on the release, is unverified (ADR-0042). A release past its support is incomplete (see [Releases past their support](#releases-past-their-support)). A release OSV holds no data for is incomplete too, never clean.
- **openSUSE Leap 15.x and 16.x, Tumbleweed and MicroOS.** MicroOS installs Tumbleweed's snapshots and is judged by its data; on a MicroOS host the update command shown is `transactional-update dup`. The host is read through
  `rpm`, and containers work. Data: OSV, keyed by the *source* package (the
  library `libopenssl3` is built from `openssl-3`): amivuln reads the source
  name from the rpm database or an SBOM, and a package list has to give the
  source package's name (see the Using page). A `.nosrc.rpm` source, which
  openSUSE builds its kernels and Chromium from, names the source as any
  other. Only the security updates (`SUSE-SU`, `openSUSE-SU`) count,
  and only CVEs that shipped a fix are visible. Leap's data names every kernel
  flavor. Tumbleweed's names only the kernel sources, so the flavors
  (`default`, `kvmsmall`, `vanilla`, `64kb`, `lpae`, `pae`, `debug`,
  `zfcpdump`, `syzkaller`), `kernel-default-base` and `kernel-obs-build` are
  judged by `kernel-source`, and `longterm` by `kernel-source-longterm`, at the
  version they share with it (ADR-0015). Tumbleweed publishes little for
  `longterm`: finding nothing for it says less than for the other flavors.
  `kernel-docs`, `kernel-syms` and the device tree packages carry no advisory
  there. SUSE Linux Enterprise has its
  own data and is not read yet.
- **Gentoo.** The host is read from `/var/db/pkg` (nothing is run), and
  containers work. Data: the GLSAs in the host's own Portage tree
  (`/var/db/repos/gentoo/metadata/glsa`), read offline; nothing is
  downloaded. Advisories are judged per slot, and a range with a `slot` only
  applies to a package in that slot. Only advisories that shipped a fix
  exist, so a CVE with no fix yet is not visible. The age of the source is
  the time of the last synchronisation of the tree; a tree that is missing,
  unreadable or empty makes the result incomplete. For a container or another
  machine, point `[sources.distro] path` at a directory with the `glsa-*.xml`
  files. The `arch` attribute of an advisory is not read.
  **Kernels are not judged:** no GLSA has covered a `sys-kernel/` package since
  2004, so a kernel package in scope (`gentoo-sources`, `gentoo-kernel-bin`,
  the kernel of a derivative or an overlay, and the others ADR-0031 lists) makes
  the result incomplete (exit 2) and is named in the detail of the `glsa`
  source. The headers, firmware, initramfs and build tools and the `virtual/`
  packages are not kernels.
- **Alpine 3.x.** The host is read from `/lib/apk/db/installed`; the same other inputs as Debian and Ubuntu. Edge and alpha images have no advisory data and are refused. Data: OSV, keyed by the origin package, for the CVEs that have a fix. The ones Alpine has not fixed (source `alpine-unfixed`, ADR-0045) come from its security tracker, asked by source package name, and from OSV's records of the upstream repository for the packages amivuln knows one of. Alpine's `secdb` has the last word: what it lists as fixed at or below the installed version, or as not affecting the package, is not reported. An open CVE is affected with no fixed version, and `vendor_state` says it comes from upstream data: Alpine has not judged it, so a backport not listed in `secdb` shows as affected.
- **Red Hat CVE data (optional, off by default).** The `mitigation` text Red
  Hat publishes per CVE, used by `--mitigations`. See the guide for what it
  sends and what it does not claim.
- **Flatpak runtimes.** Read from each runtime's `manifest.json`, judged by the
  NVD for the upstream version of each component with the builder's own `patches`
  and `ignored` lists applied. Slow and rate limited; see the guide.
- **Go modules and Rust crates** found in binaries, through OSV.

## Releases past their support

A distributor stops publishing security data for a release when its support
ends, and what was published before keeps answering. So when today (UTC) is
after the last day covered, the distribution source of the run is `failed`, its
detail names each such release with the date, and the result is incomplete (exit
2 under the default policy). The findings are still listed: they are a lower
bound. This applies to hosts, containers, SBOMs, package lists, `name@version`
and purls (ADR-0022).

- **Debian**: the end of LTS. Debian 11 ended on 2026-08-31. Extended LTS (ELTS)
  data is not read.
- **Ubuntu**: the end of standard security maintenance of an LTS release (20.04
  ended on 2025-05-29), and nine months for an interim release (an October
  release, or April of an odd year). Ubuntu Pro (ESM) data is not read, whatever
  the version of a package says.
- **Alpine**: the end of the `main` repository (3.20 ended on 2026-04-01). The
  `community` repository ends sooner, and that is not judged.
- **openSUSE Leap**: the end of openSUSE's own maintenance (15.6 ended on
  2026-04-30).
- **Fedora**: the end of life Fedora had published when this version of amivuln
  was built. Fedora moves the date when a later release slips: a release can then
  read as incomplete for those weeks, until amivuln is updated.
- **Red Hat Enterprise Linux, Rocky Linux and AlmaLinux**: the end of
  maintenance support of the major release (8 ends on 2029-05-31). Red Hat's
  Extended Life Cycle Support data is not read.
- **Arch, Gentoo and openSUSE Tumbleweed** are rolling and never judged by date.

A release older than every date amivuln has is past its support; one newer than
all of them is not judged by date. Every date and its source is in
[ADR-0022](https://github.com/nubian-ibex/amivuln/blob/main/docs/adr/0022-releases-past-support.md).

## Planned

The Fedora Bodhi API as a cross-check, NVD by CPE as a fallback, and
endoflife.date. Red Hat's CSAF VEX archive (412 MB) was weighed and not chosen:
the OVAL file gives the unfixed CVEs in 11 MB (ADR-0014).

## Arch specifics

The tracker marks a group *Vulnerable* with no fixed version for the build
that was current when the entry was written, and some entries stay that way
for years. amivuln reports an installed package as affected only when it has
the same upstream version as the recorded build (a rebuild of it is still
affected). A newer upstream version is reported as *unverified*, because the
entry cannot say whether it still applies. An install older than the recorded
build is outside the entry and is not reported.
