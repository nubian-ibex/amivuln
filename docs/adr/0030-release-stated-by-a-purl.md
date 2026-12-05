# ADR-0030: The release a purl states is compared, never ignored

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

The `distro` qualifier of a purl was ignored. A purl, a package list or an SBOM
of another release was judged as whatever `--distro` or the host says:
`distro=debian-11` with `--distro debian:12` was reported as Debian 12.

## What was measured (2026-11-28)

CycloneDX from Syft 1.57.2 and Trivy 0.76.2 of 40 images.

- Syft writes `<ID>-<VERSION_ID>`: `debian-12.0`, `ubuntu-24.04`,
  `alpine-3.20.10`, `alpine-3.25.0_alpha20260805`, `rocky-9.9`,
  `almalinux-8.10`, `rhel-9.6`, `fedora-44`, `opensuse-leap-15.6`,
  `opensuse-tumbleweed-20261124`, `arch-20261122.0.629543`; and `debian` alone
  on testing and unstable, which have no `VERSION_ID`.
- Trivy writes `<family>-<release>`: `redhat-9.6`, `alma-9.9`, the others as
  Syft; on Alpine the release alone (`3.20.10`); `debian-forky/sid` on testing
  and unstable, and also on an Ubuntu development image, which it took for
  Debian. It lists no package on Arch Linux or Gentoo.
- The purl specification's examples use codenames (`jessie`) and `fedora-25`.

## Options

1. Refuse every value that cannot be shown to agree.
2. Mark every disagreement incomplete and judge the package anyway.
3. Refuse a proven disagreement; judge and mark what cannot be compared.

## Decision

Option 3.

- Another distribution or release is refused like another namespace already is:
  a list or SBOM exits 64, a purl target is unresolved. Judging it would answer
  with the wrong advisories.
- Compared: the major release on Debian, Fedora, Rocky Linux, AlmaLinux and
  RHEL (and the minor from RHEL 10 on, when both name one); major and minor on
  Ubuntu, Alpine and openSUSE Leap; the name only on Arch Linux, Gentoo and
  Tumbleweed, whose numbers are build dates.
- A value with no comparable release (a family name alone, `sid`, a matching
  codename followed by `/sid`, `rawhide`, an unknown word) is judged as asked
  and adds an `unresolved` entry, so the run exits 3. Refusing it would refuse
  real SBOMs of Debian testing.
- A codename of another release is a disagreement, `forky/sid` against
  `debian:12` included.

## Consequences

- A script that passed one `--distro` for SBOMs of several releases now fails
  with the release each purl states.
- The codename tables must grow with each release; until then a new codename is
  unverified, not refused.
- Purls without the qualifier are judged as before, the documents amivuln
  writes among them. Writing the qualifier, or reading the operating-system
  component of an SBOM, would close that and is not done here.
- An unverified release shows in `cve` and `pending` only once those commands
  report unresolved inputs (ADR-0029).
