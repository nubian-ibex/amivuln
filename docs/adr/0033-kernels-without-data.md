# ADR-0033: A kernel the data cannot judge is not read as clean

- Status: Accepted (2026-12-05)
- Date: 2026-11-28
- Amends: ADR-0015
- Related: ADR-0031 (Gentoo kernels)

## Context

ADR-0015 judges a kernel by the distribution's data, like any package. A
package the data names nowhere has no finding, so a kernel the distribution
says nothing about reads as clean in a complete result, exit 0. ADR-0031
proposes to end this on Gentoo. The same happens on other distributions.

## What was checked (2026-11-28)

Sources: OSV (API and bulk files), the Arch Security Tracker
(`issues/all.json`), Alpine's `APKINDEX` and `secdb`, the package indexes of
Debian, Ubuntu, openSUSE, ELRepo, XanMod, Proxmox and Raspberry Pi, and
amivuln 1.3.1 on purls of the packages below.

Arch (the tracker):

- `linux` has 128 groups and 361 CVEs, one of them newer than 2023
  (CVE-2026-31431, AVG-2908). Partly covered.
- `linux-lts`, `linux-zen` and `linux-hardened`: the newest groups are
  AVG-2834 to AVG-2836, whose newest CVE is CVE-2023-25012. Nothing since.
  Partly covered: an old version gets findings, a current one none.
- `linux-rt` and `linux-rt-lts`: no group. Not covered.
- No name mapping helps. The versions of the flavors are not those of `linux`
  (`linux-lts` 6.18.65 is neither older nor newer than a fix in `linux`
  6.19.12 in any useful sense).

Alpine (OSV and `secdb`):

- `linux-virt` is built from `linux-lts` and is already asked under it.
- `linux-lts`: 8 or 9 advisories on 3.20 to 3.23, the newest of January 2024
  (`secdb` states no fix after 6.6.13-r1); none on 3.24. Partly covered up to
  3.23, not covered on 3.24.
- `linux-rpi`, `linux-edge` and `linux-stable`: no advisory in OSV and no
  entry in `secdb`. Not covered.

openSUSE:

- Leap names every flavor. Covered; OSV lacks some updates the repositories'
  `updateinfo` has (241 CVEs of `kernel-default` on 16.0, 3 on 15.6).
- Tumbleweed names `kernel-source` and `kernel-source-longterm`; judging the
  flavors by them is a separate fix (ADR-0015, amendment of the same date).
  The `longterm` data stops at 6.18.16 (March 2026). Partly covered.

Red Hat family:

- RHEL, Rocky Linux and AlmaLinux name `kernel` and its subpackages, and the
  rebuilds `kernel-rt` too. Covered.
- RHEL 8 and 9 file `kernel-rt` under repositories that were not asked. That is
  a defect with a fix of its own (ADR-0012, amendment of the same date).

Debian and Ubuntu:

- Debian 12 and 13: `linux`, `linux-6.12` and the signed sources. Covered.
- Ubuntu LTS: most kernel sources of the archive have data. These
  `linux-image` sources of 22.04, 24.04 and 26.04 have none: `linux-nvidia-5.19`,
  `linux-oracle-5.19`, `linux-oracle-6.2`, `linux-aws-6.11`,
  `linux-nvidia-6.14`, `linux-vmware-6.17` and `linux-oem-7.3`. Not covered.
- Raspberry Pi OS says `ID=debian` and builds a source named `linux` with an
  epoch of its own (`1:6.18.60-1+rpt1`). Debian's fixes have no epoch, so every
  one reads as present: `1:6.1.21-1+rpt1` gets 338 open CVEs and no fixed one,
  where the same version without the epoch has 13,224. Wrongly judged.

Fedora: `kernel` is in `updateinfo`. Its kernel updates often name no CVE and
are then reported under the update's id (ADR-0007). Covered for what has a fix.

Third-party kernels: the distribution publishes nothing under their names.

- ELRepo `kernel-ml` and `kernel-lt` (RHEL family).
- XanMod (source `linux-upstream`), Liquorix (`linux-liquorix`) and Proxmox
  (`proxmox-kernel-*`, `proxmox-kernel-signed-*`) on Debian.
- Kernels from Fedora COPR and the Arch User Repository.

The not covered ones tried (`kernel-ml`, `kernel-lt`, `linux-upstream`,
`linux-liquorix`, a Proxmox signed source, `kernel-cachyos`, an AUR name,
`linux-rt-lts`, `linux-edge`, `linux-stable`, `linux-rpi` and four of the Ubuntu
sources) gave 0 findings, complete, exit 0. ELRepo also ships `perf`, `bpftool`
and `python3-perf` under the distribution's own names: they are compared with
the distribution's fixes by version. `perf@7.3.6-1.el9.elrepo` on AlmaLinux 9
gets no finding with a fix, where `5.14.0-70.13.1.el9_0` gets 1,311.

## Options

1. Fail the distribution source, naming the kernel packages: incomplete, exit
   2, as ADR-0031 does on Gentoo.
2. List each such kernel as unresolved (exit 3): the result still says it is
   complete.
3. Unverified findings: there is no advisory to hang them on.
4. Warn on stderr only.
5. Judge a flavor by another kernel's data, or by upstream versions: the first
   is a guess unless both are built from one tree at one version, the second
   was rejected by ADR-0015.

## Proposed decision

Option 1, with the behaviour of ADR-0031: the distribution source is `failed`
and required for the run, its detail names the packages (ten at most, then a
count), findings the data does state are still reported, and the package
`--kernel` resolves counts whatever its name is.

What is unjudged is decided by what the data holds, and by a list only where
the data cannot tell:

- By the data, on OSV distributions: a kernel package is unjudged when OSV
  holds nothing for the release under any name it is asked by, probed at a
  version no package has, as ADR-0019 probes a name. A covered kernel answers
  the probe, so it cannot be marked. Kernel packages are recognised as the
  Alpine origins `linux-*` (not `linux-firmware`, `linux-headers` or
  `linux-pam`), the deb binaries `linux-image-*`, `proxmox-kernel-*` and
  `pve-kernel-*` (judged by their source, so a metapackage of `linux-meta*` is
  left out), and the rpm packages `kernel`, `kernel-core`, `kernel-rt[-core]`
  and `kernel-{ml,lt}[-core]`.
- By a list: Arch's `linux-lts`, `linux-zen`, `linux-hardened`, `linux-rt` and
  `linux-rt-lts` are unjudged, and so is any Debian `linux` source whose
  version carries `+rpt`, whose findings are not trusted as patched.

Not implemented with this ADR. It needs the recognition of kernel packages per
ecosystem, a probe in the OSV pass, a rule in the Arch pass and messages in
both languages, on top of the plumbing of ADR-0031, and it changes the exit
code of hosts that pass today.

## Left for the maintainer

- Whether to accept exit 2 for these hosts, and whether a switch should accept
  this one gap without `policy.fail_on_incomplete = false`, as asked in
  ADR-0031.
- Data that stopped is not data that is absent, and the probe above does not see
  it: Alpine's `linux-lts` up to 3.23, Tumbleweed's `longterm` and Arch's
  `linux` have some. The cautious choice is to list Alpine's `linux-lts` and
  Arch's `linux` as unjudged too, which makes every Arch host with the default
  kernel incomplete. This ADR does not propose it, because the findings they do
  get are right and a date to cut at would be this project's invention.
- Kernels under names outside the rules (a COPR `kernel-cachyos`, an AUR
  `linux-xanmod`) stay clean under `--all`. Reading which package owns an image
  under `/boot` or `/usr/lib/modules` would find them on a host, not in a list
  or an SBOM.
- A third-party package under a distribution's name (ELRepo's `perf`) needs the
  package's vendor, which is not read today.

## Consequences

- A host with one of these kernels gets exit 2 from `--all`, `pending` and
  `cve`, including a run that used to pass in CI.
- A kernel released days ago, before its first advisory, is reported the same
  way until the data has it. That is what is known about it.
- The footer says a required source failed, although it answered: the detail
  says what is missing.
