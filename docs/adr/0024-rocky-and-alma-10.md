# ADR-0024: Rocky Linux 10 is a lower bound, AlmaLinux 10 is never complete

- Status: Proposed
- Date: 2026-11-28
- Amends: ADR-0014, ADR-0018

## Context

amivuln refused Rocky Linux 10 and AlmaLinux 10 (ADR-0018 read 8 and 9). OSV
files them under `Rocky Linux:10` and `AlmaLinux:10`, one ecosystem for every
minor release, unlike RHEL 10 (ADR-0017). Red Hat publishes no OVAL file
"including unpatched" for release 10 (the URL answers 404), so the CVEs it has
not fixed are invisible there.

## What was measured (2026-11-28)

Advisory package lists, against the `updateinfo` of every minor (10.0 to 10.3;
BaseOS, AppStream and CRB, x86_64):

- AlmaLinux 10: 1069 security advisories in the repositories, all in OSV. In 283
  of them OSV lists only noarch packages although the repository ships x86_64
  binaries (281 of 1056 without CRB). `errata.almalinux.org/10/errata.full.json`
  holds 495 ALSA records and has the same 283 lists. For `ALSA-2026:76781`, a
  `glibc` update with four CVEs, both name `glibc-doc` alone. On AlmaLinux 8 and
  9, none of 2142 and 1990 advisories is partial (BaseOS and AppStream).
- Rocky Linux 10: 905 security advisories in the repositories, 903 of them in
  OSV. In 17 of those OSV lacks CVEs the repository lists.
- No build that holds its own minor's fix was read as vulnerable, and no case of
  an earlier minor's fix hiding a later one was seen.

Findings with a fix in containers, as (package, CVE) pairs, against `dnf
updateinfo list --security --with-cve` read from every minor's repositories and
united. The current repositories alone understate the truth: they list 136 pairs
on an AlmaLinux 10.0 image where the union lists 486. "Extra" images add `httpd`,
`nginx`, `bind-utils`, `perl-utils`, `vim` and others from the image's own minor.
These runs include the epoch fixes of ADR-0018's amendments of 2026-11-28.

| Image | listed by dnf | matched | missed |
| --- | --- | --- | --- |
| Rocky Linux 10.0 | 465 | 465 | 0 |
| Rocky Linux 10.0, extra | 863 | 815 | 48 |
| Rocky Linux 10.1 | 424 | 420 | 4 |
| Rocky Linux 10.1, extra | 765 | 718 | 47 |
| Rocky Linux 10.3 | 55 | 55 | 0 |
| Rocky Linux 10.3, extra | 53 | 53 | 0 |
| AlmaLinux 10.0 | 486 | 390 | 96 |
| AlmaLinux 10.0, extra | 1134 | 746 | 388 |
| AlmaLinux 10.1 | 415 | 344 | 71 |
| AlmaLinux 10.1, extra | 987 | 655 | 332 |
| AlmaLinux 10.3 | 67 | 67 | 0 |
| AlmaLinux 10.3, extra | 65 | 65 | 0 |

- Every AlmaLinux pair missed (96, 388, 71 and 332) belongs to an advisory
  whose OSV list leaves the binary out. `glibc` misses 15 CVEs on 10.0 and shows
  4.
- The Rocky pairs missed are CVEs OSV leaves out of an advisory (most of them,
  `httpd`), a CVE of a bugfix advisory OSV does not hold, and pairs where the
  installed build already holds its own minor's fix.
- amivuln also reports pairs `dnf` does not list on Rocky Linux (73 to 322 on
  10.0 and 10.1). On the base images and the 10.1 ones, each has an installed
  build older than the stated fix; the repositories' `updateinfo` lacks the
  advisory or the binary, or states an epoch the package does not have.
- Without the epoch fixes of ADR-0018, Rocky Linux 10.0 extra misses 68 pairs
  instead of 48, an up to date 10.3 shows 6 wrong `perl` findings, and old
  `bind` packages show nothing.

## Options

For AlmaLinux 10:

1. Keep it unsupported (exit 64) until its advisory data is whole. Nothing can
   be misread, and nothing is said about a host, although what is found is
   right.
2. Support it as always incomplete: findings are shown, the OSV source is
   failed and required, and the exit code is 2. A run is never read as clean.
3. Read AlmaLinux's repository `updateinfo` of every minor as a source of its
   own. It is whole for the measured advisories, but it is a new source (several
   repositories per minor, a new source id in the JSON, new offline data).
4. Support it like Rocky Linux. It reads a vulnerable `glibc` as clean.

For Rocky Linux 10: support it as a lower bound, as RHEL 10 is, or keep it
unsupported.

## Decision

- Rocky Linux 10 is supported as a lower bound. The `redhat-oval` source is
  skipped, with a detail that names the rebuild.
- AlmaLinux 10 is supported with option 2. The failure is set on the final
  report, whatever `sources.distro.required` says, so mirrors are not asked
  again and findings are kept. A disabled source stays "skipped".
- AlmaLinux Kitten, which writes `VERSION_ID=10` without a minor, is not
  recognised: it runs ahead of the stable releases the advisories describe.
- Nothing is reported to AlmaLinux by this change; whether to is the
  maintainer's decision.

## Consequences

- An AlmaLinux 10 host always exits 2 (or 1 when `--fail-on` is reached), also
  when it is up to date. A pipeline that accepts that can set
  `policy.fail_on_incomplete = false`, and then reads a lower bound as a result.
- Findings missing on AlmaLinux 10 stay missing; only the state of the result
  says so. `amivuln cve` can answer that it has no record of a CVE that applies.
- When AlmaLinux repairs its data, the rule has to be removed by a release; it
  does not notice by itself.
- Rocky Linux 10 can miss a CVE OSV leaves out of an advisory, and every
  unfixed one.
- This decision needs the epoch fixes of ADR-0018 to be right on Rocky Linux 10.
