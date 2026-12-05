# ADR-0022: A release past its support is never complete

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

A distributor stops publishing security data for a release when its support
ends. The advisories already published keep answering, so a system on such a
release reads as complete, and as clean once it holds the last updates. Only an
Ubuntu interim release was judged by date. Fedora depended on its updates
repository answering 404 after the release was archived.

## What was measured (2026-11-28)

- With 1.3.1, the official images of `debian:11`, `debian:9`, `ubuntu:20.04`,
  `alpine:3.20` and `opensuse/leap:15.6` are `complete: true` with exit 0.
  `debian:11` (96 packages) and Leap 15.6 (135 packages) have no finding at
  all.
- In OSV's exports of 2026-11-27, Debian 9 and 10 have one record published
  after their end (the next day) and Debian 11 none. openSUSE Leap 15.6 has one,
  15.5 five and 15.4 eleven, all within weeks of the end.
- The data does not always stop at once. Ubuntu keeps publishing CVE records
  under the standard ecosystem of an ended release (20.04: 18,091 after its
  end, 16,798 of them without a fix, because fixes go to Ubuntu Pro). Alpine
  3.20 has 106 records published after its end. Neither is a commitment, and
  nothing tells which fixes are missing.
- The Fedora updates repositories of releases 40 to 42 answer 404.

## Options

1. Judge every release by a table of dates built into the program.
2. Ask a service for the dates at run time (Fedora's Bodhi, `endoflife.date`,
   each distributor's own page). Follows a moved date without a release of
   amivuln, but adds a source that can fail, a request for every run, and no
   single distributor format; offline runs would still need the table.
3. Infer the end from the data: no advisory newer than some age. A quiet
   release and a dead one look alike, and the age would be a guess.
4. Leave it to the user, with a warning only. A pipeline reading the exit code
   or `complete` would still read the system as clean.

For a date that moves (Fedora), within option 1:

- a. Take the date as published when the program was built. A later date reads
  as incomplete until amivuln is updated.
- b. Add a grace period. Every day of grace is a day a really ended release
  reads as clean.
- c. Keep relying on the 404. It comes weeks or months after the end, and a
  mirror may never answer it.

## Decision

Options 1 and 1a.

- When today (UTC, from the program's clock) is after the last day covered, the
  distribution source of the run fails with a reason naming the release. The
  findings are kept and the result is incomplete (exit 2 under the default
  policy). This holds for hosts, containers, SBOMs, package lists,
  `name@version` and purls.
- Several ended releases in one run give one reason each, in the one report of
  their source, followed by any other failure of that source.
- The check runs after the sources are loaded: an ended release does not send
  the run to a mirror, and a mirror cannot clear it.
- A release older than every date in the table has ended. A release newer than
  the table, or not listed between two entries, is not judged by date; the
  check for a release without data still applies.
- An Ubuntu interim release keeps the rule of nine months.
- Extended support is never inferred from a version suffix (`+esm1`,
  `+deb11u1`). Where the distributor has one (Debian ELTS, Ubuntu Pro, Red Hat
  ELS), the reason says its data is not read.
- Rolling distributions (Arch, Gentoo, openSUSE Tumbleweed) are never judged by
  date.

## The dates

The last day covered, checked on 2026-11-28. Where two sources of one
distributor differ, a source that states the day wins over one that states the
month, and of two that state the day the earlier one wins.

- Debian, the end of LTS: 7 2018-05-31, 8 2020-06-30, 9 2022-06-30,
  10 2024-06-30, 11 2026-08-31, 12 2028-06-30, 13 2030-06-30.
  <https://wiki.debian.org/LTS>, <https://www.debian.org/releases/> (which gives
  2022-07-01 for Debian 9).
- Ubuntu, the end of standard security maintenance of the LTS releases:
  14.04 2019-04-25, 16.04 2021-04-30, 18.04 2023-05-31, 20.04 2025-05-29,
  22.04 2027-06-01, 24.04 2029-05-31, 26.04 2031-05-29.
  `ubuntu.csv` of
  <https://git.launchpad.net/ubuntu/+source/distro-info-data>,
  <https://ubuntu.com/about/release-cycle> (months only; it says May 2027 for
  22.04).
- Alpine, the end of the `main` repository: 3.2 2017-05-01, 3.3 2017-11-01,
  3.4 2018-05-01, 3.5 2018-11-01, 3.6 2019-05-01, 3.7 2019-11-01,
  3.8 2020-05-01, 3.9 2020-11-01, 3.10 2021-05-01, 3.11 2021-11-01,
  3.12 2022-05-01, 3.13 2022-11-01, 3.14 2023-05-01, 3.15 2023-11-01,
  3.16 2024-05-23, 3.17 2024-11-22, 3.18 2025-05-09, 3.19 2025-11-01,
  3.20 2026-04-01, 3.21 2026-11-01, 3.22 2027-05-01, 3.23 2027-11-01,
  3.24 2028-06-01. <https://alpinelinux.org/releases.json>.
- openSUSE Leap: 15.0 2019-12-03, 15.1 2021-02-02, 15.2 2022-01-04,
  15.3 2022-12-31, 15.4 2023-12-31, 15.5 2024-12-31, 15.6 2026-04-30,
  16.0 2027-10-31, 16.1 2028-10-31. Leap 42.x is older than all of them.
  <https://en.opensuse.org/Lifetime>, <https://en.opensuse.org/openSUSE:Roadmap>.
  The data read is OSV's record of openSUSE's own updates for each Leap
  release; the longer support of SUSE Linux Enterprise is another product, and
  its data is not read. The dates of 16.0 and 16.1 are planned ones.
- Fedora: 40 2025-05-13, 41 2025-12-15, 42 2026-05-27, 43 2026-12-02,
  44 2027-06-02, 45 2027-12-08. The `eol` field of
  `https://bodhi.fedoraproject.org/releases/F<N>`;
  <https://docs.fedoraproject.org/en-US/releases/eol/>.
- Red Hat Enterprise Linux, the end of maintenance support: 8 2029-05-31,
  9 2032-05-31, 10 2035-05-31.
  <https://access.redhat.com/support/policy/updates/errata>.
- Rocky Linux, the end of life: 8 2029-05-31, 9 2032-05-31, 10 2035-05-31.
  <https://docs.rockylinux.org/releases/>.
- AlmaLinux, the end of security support: 8 2029-05-31, 9 2032-05-31,
  10 2035-05-31. <https://wiki.almalinux.org/release-notes/>.

## Consequences

- A run that was exit 0 or 1 on an ended release is now exit 2, which takes
  precedence over a `--fail-on` violation. The findings are still listed.
- A mixed run is incomplete when any release in it has ended.
- Someone who pays for extended support gets exit 2 too. The ways to accept it,
  `fail_on_incomplete = false` or `required = false` on the source, also accept
  a real outage. A setting that accepts ended releases alone was not added.
- The table is part of the program. Each new release has to be added, and until
  then it is not judged by date. A date that a distributor moves later, which
  Fedora does when a release slips, reads as incomplete until amivuln is
  updated; a date moved earlier reads as complete until then.
- A clock set in the past hides the end of a release, except for one older than
  the table.
- What ends before the release does is not judged: Alpine's `community`
  repository (3.22 ended it on 2025-11-01), the packages and architectures
  Debian LTS leaves out, Ubuntu's `universe`, and the minor releases of RHEL and
  its rebuilds.
