# Data sources

- **Arch Security Tracker**: CVE status and fixed version on Arch (`https://security.archlinux.org/issues/all.json`)
- **Fedora `updateinfo`**: security updates and the CVEs they fix on Fedora (`https://dl.fedoraproject.org/pub/fedora/linux/updates/<release>/Everything/<arch>/repodata/`)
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
||||||| 813e089
security advisories (RHSA and RHBA). OSV files a package under the repository
it ships in (`Red Hat:enterprise_linux:9::baseos`, `::appstream`, `::crb`) and
the rpm database does not record which, so amivuln asks all three and merges
the answers. One CVE usually has several fixes, one per minor stream (GA, EUS,
E4S). amivuln follows the Fedora rule: an installed version at or above any
published fix is patched, and an older one is reported against the lowest fix.
A host that is not on the lowest stream can therefore see a fix it cannot
install; the finding names the version so the stream can be checked.

package under the repository it ships in (`Red Hat:enterprise_linux:9::baseos`,
`::appstream`, `::crb`) and the rpm database does not record which, so amivuln
asks all three and merges the answers. One CVE usually has several fixes, one
per minor stream (GA, EUS, E4S). amivuln follows the Fedora rule: an installed
version at or above any published fix is patched, and an older one is reported
against the lowest fix. A host that is not on the lowest stream can therefore
see a fix it cannot install; the finding names the version so the stream can be
checked.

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
||||||| 813e089
support scope`). A CVE OSV already has an answer for, for that package, keeps OSV's answer. `Under investigation` is not reported.
The file has no state for RHEL 10, so the source is shown as skipped there and
the RHEL 10 result stays a lower bound. Nothing about the host is sent; turn it

and a result for RHEL 10 or a rebuild of it stays a lower bound. Nothing about
the host is sent; turn it
off with `sources.rhel_unpatched.enabled = false`. The data is published by Red
Hat under CC BY 4.0. Kernel packages are listed against hundreds of CVEs,
most of them low and deferred: that is what Red Hat says.
Severity comes from the rating Red Hat links in each advisory (Important maps
to high).

## Where the data lives offline

`amivuln db build` packs everything consulted into a `tar.zst` that another
host verifies, `amivuln db pull`, and queries with `--offline` (see the guide). VEX
input comes from documents you supply with `--vex`.

## Supported distributions

How a target is identified, and what the data can and cannot show:

- **Fedora.** The host is read through `rpm`. Data: the `updateinfo` of the release of each package, so a container or `--distro` of another release than the host's gets its own. A CVE with no published fix is not visible.
- **Arch Linux.** The host is read through `pacman`. Data: the Arch Security Tracker, which also lists vulnerable packages with no fix. EndeavourOS is read the same way, because it installs Arch's packages from Arch's repositories; the few packages of its own repository are not in the tracker, so nothing is said about them. Other derivatives are not recognised through `ID_LIKE`: ones that rebuild or delay packages would be judged wrongly. The report names the system `arch`.
- **Red Hat Enterprise Linux 8, 9 and 10.** The host is read through `rpm`; UBI containers work. Data: OSV's Red Hat ecosystem, plus the unfixed CVEs of Red Hat's OVAL file on RHEL 8 and 9 (see below); RHEL 10 stays a lower bound. RHEL 10 is judged by its minor release (ADR-0017), read from `VERSION_ID` or given as `--distro rhel:10.2`: that minor and the later ones are asked, so a host on an earlier minor can be shown a fix only a later one ships, and a RHEL 10 given without a minor is incomplete. The Extended Update Support streams are not read. On a module package of RHEL 8 or 9, a module fix applies only when the build id in its version belongs to the package's module stream in Red Hat's OVAL file (ADR-0023); otherwise, and when that file names no such build (an advisory newer than the file), the CVE is unverified unless Red Hat lists it as unfixed for the stream. Without the file (disabled, not downloadable, or only cached by 1.3.1 or earlier) such a package makes the result incomplete (exit 2).
- **Rocky Linux and AlmaLinux 8, 9 and 10.** The host is read through `rpm`. Data: OSV, which holds one ecosystem for every minor of a release, plus on 8 and 9 the unfixed CVEs of Red Hat's OVAL file for the same release (see below), because both rebuild Red Hat's sources. OSV files many Rocky Linux advisories under the source package, so both names are asked (ADR-0018). A subpackage's epoch can differ from its source's, so a fix filed under the source is compared by version and release, unless both state an epoch or their module builds differ. Rocky Linux's errata keep only the last digit of a two-digit epoch (`bind` has 32, its fixes say 2), which amivuln reads back as the installed epoch. A Rocky Linux package given without its source or the source's release, as with `name@version` or a purl whose `upstream` qualifier is not the source rpm's file name, is shown with what is found and is incomplete. A fix built for a module stream is not applied to a RHEL, Rocky Linux or AlmaLinux package installed outside a module. Nor is a fix built outside a module applied to a module package; a CVE with no other fix is unverified. A package of a module stream also gets the unfixed CVEs of that stream, read from the rpm database or the SBOM, and is incomplete without it (ADR-0020). On Rocky Linux and AlmaLinux a module fix of another product major version belongs to another stream and is not applied (ADR-0021); streams that share a major version are not told apart. A fix Red Hat shipped that the rebuild has not yet is in neither, so it stays invisible until the rebuild's own advisory exists.
- **Release 10 of the rebuilds** (ADR-0024). A Rocky Linux 10 result is a lower bound: no list of unfixed CVEs exists, and OSV leaves some CVEs out of some advisories. An AlmaLinux 10 result is always incomplete (exit 2): many of its advisories, in OSV and in AlmaLinux's own errata, name only the noarch packages of an update, so a vulnerable binary such as `glibc` can read as clean. What is found is shown. AlmaLinux Kitten is not recognised.
- **Debian and Ubuntu.** The host is read from `/var/lib/dpkg` (nothing is run); containers, `--packages-from` lists, SBOMs and `name@version` work too, with the source package's name where the input cannot state it (ADR-0019). Advisories name source packages and their versions, so those are what is compared (the `Source:` field, a purl's `upstream` qualifier or Trivy's source properties), and a signed kernel image is judged as the kernel it was built from (`Built-Using:`). Data: OSV, which also lists open issues (reported as affected with no fix version). An advisory can cover several packages: only a fix that names the package counts, and a package the advisory lists without a fix is affected with none. A release past its support is incomplete (see [Releases past their support](#releases-past-their-support)). A release OSV holds no data for is incomplete too, never clean.
- **openSUSE Leap 15.x and 16.x, and Tumbleweed.** The host is read through
||||||| 813e089
- **Red Hat Enterprise Linux 8, 9 and 10.** The host is read through `rpm`; UBI containers work. Data: OSV's Red Hat ecosystem, plus the unfixed CVEs of Red Hat's OVAL file on RHEL 8 and 9 (see below); RHEL 10 stays a lower bound. RHEL 10 is judged by its minor release (ADR-0017), read from `VERSION_ID` or given as `--distro rhel:10.2`: that minor and the later ones are asked, so a host on an earlier minor can be shown a fix only a later one ships, and a RHEL 10 given without a minor is incomplete. The Extended Update Support streams are not read.
- **Rocky Linux and AlmaLinux 8 and 9.** The host is read through `rpm`. Data: OSV, plus the unfixed CVEs of Red Hat's OVAL file for the same release (see below), because both rebuild Red Hat's sources. OSV files many Rocky Linux advisories under the source package, so both names are asked (ADR-0018): a Rocky Linux package given without its source, as with `name@version` or a purl without an `upstream` qualifier, is shown with what is found and is incomplete. A fix built for a module stream is not applied to a RHEL, Rocky Linux or AlmaLinux package installed outside a module. A package of a module stream also gets the unfixed CVEs of that stream, read from the rpm database or the SBOM, and is incomplete without it (ADR-0020); the fixes of one stream are not told apart from another's. A fix Red Hat shipped that the rebuild has not yet is in neither, so it stays invisible until the rebuild's own advisory exists.
- **Debian and Ubuntu.** The host is read from `/var/lib/dpkg` (nothing is run); containers, `--packages-from` lists, SBOMs and `name@version` work too, with the source package's name where the input cannot state it (ADR-0019). Advisories name source packages and their versions, so those are what is compared (the `Source:` field, a purl's `upstream` qualifier or Trivy's source properties), and a signed kernel image is judged as the kernel it was built from (`Built-Using:`). Data: OSV, which also lists open issues (reported as affected with no fix version). An advisory can cover several packages: only a fix that names the package counts, and a package the advisory lists without a fix is affected with none. An Ubuntu interim release (an October release, or April of an odd year) is supported for nine months: after that it gets no new advisories, so its result keeps what OSV still holds but is marked incomplete (exit 2). A release OSV holds no data for is incomplete too, never clean.
- **openSUSE Leap 15.x and 16.0, and Tumbleweed.** The host is read through

- **Release 10 of the rebuilds** (ADR-0024). A Rocky Linux 10 result is a lower bound: no list of unfixed CVEs exists, and OSV leaves some CVEs out of some advisories. An AlmaLinux 10 result is always incomplete (exit 2): many of its advisories, in OSV and in AlmaLinux's own errata, name only the noarch packages of an update, so a vulnerable binary such as `glibc` can read as clean. What is found is shown. AlmaLinux Kitten is not recognised.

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
- **Alpine 3.x.** The host is read from `/lib/apk/db/installed`; the same other inputs as Debian and Ubuntu. Edge and alpha images have no advisory data and are refused. Data: OSV, keyed by the origin package; only CVEs that shipped a fix are visible.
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
