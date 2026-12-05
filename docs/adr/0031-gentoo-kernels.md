# ADR-0031: A Gentoo kernel is never judged by the GLSAs

- Status: Accepted (2026-12-05)
- Date: 2026-11-28
- Amends: ADR-0015

## Context

Gentoo is judged by its GLSAs. Gentoo's security team stopped publishing them
for kernels long ago: a package without an advisory has no finding, so every
installed kernel read as clean in a complete result, on 1.3.1 and before.

## What was checked (2026-11-28)

- `data/glsa.git` at `0aa3bce` (2026-11-26), 3872 advisories: the only ones
  that name a `sys-kernel/` package are 200401-01, 200402-06, 200403-02,
  200407-02, 200407-12, 200407-16 and 200408-24. None after 2004-08-25 does,
  and none names a virtual for kernels.
- A `gentoo/stage3` container with a `sys-kernel/gentoo-sources` entry in
  `/var/db/pkg`: `--all` on 1.3.1 exits 0, `result: complete`.
- `sys-kernel/` of the Gentoo repository at `e65a935` (2026-11-28), every
  package, for the list below.
- On a genkernel layout the image is `/boot/kernel-genkernel-ARCH-RELEASE`,
  which no package records, so `--kernel` found no kernel (exit 3).

## Options

1. Fail the GLSA source, naming the kernel packages: incomplete, exit 2.
2. List each kernel as unresolved: exit 3, and the result still says it is
   complete, which a consumer of the JSON reads as clean.
3. Unverified findings: a finding needs an advisory or CVE id, and there is
   none. It would take invented ids or a new field in the schema.
4. Warn on stderr and keep the exit code.
5. Match the kernel's version against upstream data: rejected by ADR-0015.

## Decision

- Option 1, as ADR-0019 and ADR-0020 do for what the data cannot judge: when a
  kernel package is in scope, from a host, a container, a list or a purl, the
  `glsa` source is `failed`, required whatever `sources.distro.required` says,
  with the packages named (ten at most, then a count). A source that already
  failed keeps its reason, and a disabled one stays `skipped`. Findings the
  advisories do state are still reported.
- A kernel package is one of `sys-kernel/` named `*-sources`, `*-kernel`,
  `*-kernel-bin`, `*-image` or `linux-*`, or `gnumach`; `linux-headers`,
  `linux-firmware` and `linux-docs` are not. In the Gentoo repository this is
  `asahi-sources`, `gentoo-kernel`, `gentoo-kernel-bin`, `gentoo-sources`,
  `git-sources`, `gnumach`, `linux-next`, `mips-sources`, `pf-sources`,
  `raspberrypi-image`, `raspberrypi-sources`, `rt-sources`, `vanilla-kernel`,
  `vanilla-sources` and `zen-sources`. Names are used, not a fixed list, so
  that the kernels of derivatives and overlays count
  (`sys-kernel/linux-argent`, `sys-kernel/calculate-sources`).
- Not kernels: the headers, firmware and documentation, `dracut`, `genkernel`,
  `genkernel-next`, `installkernel`, `ugrd`, `dkms` and the other tools,
  `gentoo-kernel-modprep` (build files for modules, nothing that boots) and the
  `virtual/` packages, which install nothing.
- The package `--kernel` resolves is unjudged whatever its name is.
- On Gentoo `--kernel` asks the package database about the image of the running
  release, then about the `Makefile` of the source tree: the one
  `/lib/modules/RELEASE/build` or `source` links to below `/usr/src`, then
  `/usr/src/linux-RELEASE`. It no longer reads an unowned image for version
  banners. A kernel no package installed stays unresolved (exit 3).

## Consequences

- A Gentoo host with any kernel package gets exit 2 from `--all`, `pending`
  and `cve`, including a run that used to pass in CI. The only way to a zero
  exit is `policy.fail_on_incomplete = false`, which hides every other cause
  too. A switch that accepts this one gap is left for the maintainer to decide.
- A kernel under a name outside these rules (another category, or a suffix such
  as `-lts`) is still read as clean by `--all`; `--kernel` catches it when it
  is the one running.
- A tool of an overlay named like a kernel makes the result incomplete
  although nothing is missing.
- The source tree names the package that installed it, not proof that the
  running image was built from exactly that revision.
- The footer says a required source failed, although the advisories were read:
  the detail of the source says what is missing.

## The same gap elsewhere (not changed here)

Observed with 1.3.1's rules on 2026-11-28; each needs its own decision.

- openSUSE Tumbleweed: `kernel-default` is built from a `.nosrc.rpm`, whose
  name is not read as a source, so OSV is asked about `kernel-default`, under
  which it holds nothing for Tumbleweed (84 advisories are under
  `kernel-source`). A Tumbleweed container whose `rpm` reports
  `kernel-default 6.4.0-1.1` gets 0 findings, complete, exit 0.
- Arch: the tracker's newest groups for `linux-lts`, `linux-zen` and
  `linux-hardened` are AVG-2834 to AVG-2836, from 2023 (`linux` has one of
  2026). Their later CVEs are not listed and the result is complete.
- Alpine: OSV holds nothing for `linux-virt` or `linux-rpi`; `linux-virt` is
  asked under its origin `linux-lts`, which has 9 advisories, the newest of
  2024-01.
- Third-party kernels (`kernel-ml` from ELRepo on the RHEL family,
  `linux-xanmod` or Proxmox kernels on Debian and Ubuntu) have no advisory in
  the distribution's data and read as clean, like any third-party package.
