# ADR-0023: On RHEL the stream of a module fix is read from its build id

- Status: Accepted (2026-12-05)
- Date: 2026-11-28
- Supersedes: ADR-0021, which stays in force for Rocky Linux and AlmaLinux
- Amends: ADR-0014, ADR-0020

## Context

OSV states no module stream in a structured field. ADR-0021 guessed it from the
first component of the fix version. That holds for some modules and not for
others: all `nginx` streams are 1.x, `php` 7.2 to 7.4 are 7.x, `perl` and
`ruby` share majors across streams, and `container-tools` streams ship packages
of unrelated versions. A package was reported with another stream's fix, and a
CVE could read as patched because of one.

The build id of a module build (`25285+c731a801` in
`.module+el8.10.0+25285+c731a801`) is shared by every package of one build of
one stream. Red Hat's OVAL "including unpatched" file, which amivuln already
downloads (ADR-0014), requires the stream (`Module nodejs:22 is enabled`) in the
criteria of every module fix it names.

## What was measured (2026-11-28)

With Red Hat's files of 2026-11-23 and the OSV exports of 2026-11-27:

- RHEL 8 has 1000 build ids and RHEL 9 183. None belongs to two streams, apart
  from a module and its `-devel` companion (82 of RHEL 8's).
- Of 33,672 module fix entries of OSV's Red Hat ecosystem, 98.94% have a build
  id the file names. The rest belong to 11 advisories, all published after the
  file was generated.
- Over (installed build, fix) pairs of one package, the ADR-0021 rule admits
  40.67% of the fixes of other streams and excludes 16.18% of the own stream's.
- No build id of Rocky Linux or AlmaLinux is in the files: they build their own.
- The binary, on 63 RHEL 8 and 36 RHEL 9 older module package versions, scored
  against the streams Red Hat's CSAF files state. Of the pairs (package, CVE)
  with a fix of the own stream above the installed version, RHEL 8 reported the
  lowest such fix for 1210 of 1618 before and 1602 after; "affected with a fix"
  on a CVE that its stream had fixed already or never fixed went from 1258 pairs
  to 14: 4 are fixes the reference omits, and 10 are CVEs with an earlier and a
  later fix of the stream where OSV matches only the later one, as before. On
  RHEL 9 that second figure went from 383 to 0; 70 of 489 affected pairs lost
  the fix version and read as unfixed, because their advisory was newer than the
  file.

## Options for RHEL

1. The build id, from the OVAL file already downloaded. No new request, source
   or dependency.
2. The build id, and ADR-0021 for the ids the file does not name. It would name
   a fix on the day of an advisory, and admit other streams' fixes again.
3. Red Hat's CSAF advisories, which state the stream. One request per advisory.
4. The stream named in the advisory's summary. Prose, with no contract.

## Decision

Option 1, for packages of RHEL:

- A module fix judges a module package only if its build id belongs to the
  package's `module:stream`. A module and its `-devel` companion count as one.
- A build id the file does not name cannot judge, and neither can anything when
  the package's stream or the file is not known. A CVE left with no fix that
  judges is unverified.
- A fix built outside a module cannot judge a module package, and a module fix
  cannot judge a package outside one, on RHEL, Rocky Linux and AlmaLinux.
- Red Hat's unfixed entry reports an unverified CVE as affected: the entry of
  the installed stream for a module package, the package's own outside one.
- The file is read before the packages are judged. Its reduced form holds the
  build ids and has a cache key of its own, so what 1.3.1 cached is never read
  as having them.

What the output says about the `redhat-oval` source when a RHEL module package
is in the run:

- Fresh: `ok`.
- Older than the cache lifetime and within `stale_max_age`, or from the offline
  database: `stale`, complete. Builds newer than the file are unverified.
- Download failed with nothing to fall back to, or offline with nothing cached:
  `failed` and required, so the result is incomplete (exit 2) and the module
  fixes are unverified.
- Disabled (`sources.rhel_unpatched.enabled = false`): `skipped` and required,
  incomplete, for the same reason.
- Only an index cached by 1.3.1 or earlier, which has the unfixed CVEs and no
  build ids, offline or when the download fails: its CVEs are reported, and the
  source is `failed` and required.
- A package given without its stream: `failed` and required, as in ADR-0020.

No run without a RHEL module package is made incomplete by this.

## Rocky Linux and AlmaLinux

Their build ids are their own, so they keep the ADR-0021 rule: over the same
kind of pairs, with the streams of the repositories' `modules.yaml` as
reference, it admits 40.55% (AlmaLinux) and 67.36% (Rocky Linux) of other
streams' fixes and excludes 5.84% and 2.89% of the own stream's. They lose
nothing and gain the two rules above that do not need a stream. Sources
considered, none added here:

1. Their build compared with Red Hat's by name, epoch, version and the release
   before the module marker, which the same file gives. No new request or
   dependency. It matches 88.80% of AlmaLinux's module fix entries and 72.65% of
   Rocky Linux's, naming only wrong streams for 0.76% and 3.27% of those with a
   reference. With ADR-0021 for what does not match, other streams' fixes
   admitted would fall to 6.82% and 31.24%, and own fixes excluded to 0.91% and
   1.71%. It infers the stream from a rebuild's version, which nobody states.
2. Rocky Linux's Apollo v3 API states `module_name` and `module_stream`. A new
   host.
3. AlmaLinux's `modules.yaml` states the stream of every build. It needs a YAML
   parser, a new dependency. Its `errata.json` names another stream than
   `modules.yaml` for 2.95% of the module package builds both describe.
4. Unverified for every module fix: never wrong, and no module package of these
   systems would have a verdict.

Option 1 is the candidate for a follow up; the choice among them is open.

## Enhancement advisories are still not read

amivuln drops the id of a Red Hat enhancement advisory (RHEA) that OSV returns.
Measured on 2026-11-28:

- 19 of them name CVEs for the RHEL 8 and 9 repositories, and Red Hat's CVE data
  lists each of those 19 for its CVEs.
- In OSV's export, 429 (release, package, CVE) entries have no RHSA or RHBA fix
  of the same stream beside the RHEA's. 38 have a lower one too, from three
  advisories: `krb5` (RHEA-2023:3850), `nginx:1.22` (RHEA-2023:6562) and .NET 8
  (RHEA-2023:6741).
- The binary reading them, on 256 package versions of RHEL 8 and 9: 189 pairs
  (package, CVE) that were not shown at all become affected, 126 unverified ones
  become affected (21 of them `nodejs-nodemon`), 21 name a lower fix, and 21
  read as affected while the installed build is the RHSA fix. OSV returns only
  the advisories whose range holds the installed version, so the RHSA that the
  build satisfies is not there to settle it.

Reading them as the other advisories are read therefore adds false results, and
this change does not do it. The cost is the project's first rule: those CVEs of
a package outside a module read as clean, as in 1.3.1, and some module CVEs that
1.3.1 reported with another stream's fix are now unverified. Open choices:

1. Read them all, and accept the false results of the three advisories.
2. Read them, and for a package one matches, ask OSV for every advisory of the
   package, to see whether the build holds a lower fix. More requests; not built
   or measured. The candidate for a follow up.
3. Let them settle only a CVE that is otherwise unverified: no false result in
   the sample, one is possible, and the 189 pairs stay hidden.
4. Skip the three advisories by id: a list that has to be kept.

## Consequences

- On RHEL many findings of an up to date module package move from affected to
  unverified. Often its stream holds the fix already, which OSV cannot show: an
  advisory is not matched by the version that is its fix. `--fail-on` counts
  unverified findings only with `--strict`.
- Between an advisory and the next file from Red Hat, its fix judges nothing. A
  CVE the file still lists as unfixed for the stream stays affected, without the
  fix version, even where the installed build is the fix; one it did not list is
  unverified. The files of 2026-11-23 were still the published ones on
  2026-11-28, and Red Hat marks OVAL v2 as in maintenance mode (ADR-0014).
- A run on RHEL module packages that disables the file, or cannot read it, now
  exits 2 where it exited 0.
- Reading the RHEL 9 file takes about 1.2 s more CPU once per refresh (about
  10%).
