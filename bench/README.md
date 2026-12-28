# Benchmark: one target

Compares amivuln with Grype, Trivy and cve-bin-tool on a single target:
wall-clock time, false positives (CVEs reported that do not affect the build)
and false negatives (affecting CVEs not reported).

## Method

1. Pick an image and one source package in it. The target here is the
   `libc6` and `libc-bin` binaries of `docker.io/library/debian:12.0`, source
   package `glibc`, installed version `2.36-9`. Backported fixes are common in
   glibc, so a matcher that ignores them reports many false positives.
2. Build the ground truth by hand in `truth/`: for each CVE the distribution
   tracker lists for that source package and release, whether the installed
   build is affected. The file records the source, the date and the rule.
3. Run `bench/run.sh IMAGE TRUTH OUT [PKGS] [PRODUCTS]`. It exports the image
   to a root file system, runs each tool that is installed, keeps the CVE ids
   reported for the packages of the target and scores them: a reported CVE of
   an `affected*` class is a true positive, of a `not-built` class neither,
   of any other class a false positive; one the truth does not list is
   counted as unlisted and not judged. It also times each tool: one warm-up
   run, then the median of `RUNS` runs (default 5). cve-bin-tool is timed
   once.
4. Publish the tool versions, the distribution release and the date next to
   every number.

A tool that is missing or cannot run is reported as such, never as zero.

## Result (2026-11-12)

Target: glibc 2.36-9 on Debian 12.0. Truth: 46 CVEs from the Debian security
tracker (`bench/truth/glibc-bookworm-2.36-9.tsv`): 20 fixed in a later
bookworm update and 26 still open.

- amivuln 0.0.14 plus the open-issue fix in this commit: reported 46, true
  positives 46, false positives 0, false negatives 0. Median 0.6 to 0.8 s,
  including `podman export` of the container and the OSV queries.
- Grype 0.121.3 (database schema v6.1.10, built 2026-11-11): reported 44, true
  positives 44, false positives 0, false negatives 2. Median 2.35 s.
- Trivy 0.76.2: reported 44, true positives 44, false positives 0, false
  negatives 2. Median 0.21 s.
- cve-bin-tool 3.4: **not measured.** It needs the NVD data and none of the
  three ways to get it worked here: `json-mirror` and `json-nvd` ended with
  "No data in CVE Database", `api2` without a key was refused, and the default
  run needs `gsutil`. The backport false-positive behaviour this benchmark
  was designed to expose belongs to tools that match upstream versions, so the
  missing row is the one that would have told the most.

Grype and Trivy both miss `CVE-2026-100290` and `CVE-2026-115819`, which the
tracker lists as open with no assigned fix.

Machine: Fedora 44, 24 cores, warm databases and caches, network available.

## What this does and does not show

- **The truth and the tools share a source.** The truth is the Debian tracker.
  Grype, Trivy and amivuln (through OSV's Debian records, which are generated
  from it) all read it. The result measures how well each tool turns that
  data into a verdict for an installed version, not how complete the data is.
  An independent truth (for example a manually audited list) would be needed
  for that.
- **One target, one release.** Nothing here generalises to other packages,
  ecosystems or to the language-package scanners of these tools.
- **The tools do different work.** amivuln was given the container (it reads
  the dpkg database), Grype and Trivy catalogued the exported file system. The
  timings include those differences and are not a pure matching benchmark.
- **A first run of this benchmark found a real amivuln bug.** amivuln first
  scored 20 true positives and 26 false negatives: OSV returned the 26 open
  CVEs (records with an `introduced` event and no `fixed` event), and amivuln
  discarded every record that offered no fix. They are now reported as
  affected with no fix version.

## Fairness rules

- Run every tool with its defaults on the same input, with a warm database,
  and say so.
- Do not tune one tool's flags without giving the others the same attention.
- Keep the raw output of a run (`OUT/*.json`) with the published numbers so
  anyone can recount.

## Result (2026-12-05, one target, refreshed)

Target: glibc 2.36-9 on Debian 12.0 (`libc6`, `libc-bin`), the same truth of
2026-11-12. Tool versions of the day: amivuln 1.4.0, Grype 0.122.1 (database schema
v6.1.10, built 2026-12-05), Trivy 0.77.0. All three now report the same set
on this target: 50 CVEs for the `libc6` binaries, the 46 of the truth plus
four glibc CVEs published after the truth was written (CVE-2026-121757,
CVE-2026-121758, CVE-2026-124024, CVE-2026-126765), which all three report.
Median of five runs, export of the container included: amivuln 0.69 s,
Grype 2.34 s, Trivy 0.18 s. cve-bin-tool stays unmeasured: it needs the NVD
feed and none of its mirrors worked here in 2026-11 (see the run of
2026-11-12 below).

## Result (2026-12-05, whole containers)

The same image bits (digests pinned) through every tool, OS packages only,
unique CVE ids, against amivuln's answer as the reference of the
distribution's own data (the tools: Trivy 0.77.0, Grype 0.122.1,
OSV-Scanner 2.7.1; Rocky Linux by digest `d644d203`, Debian 12 by
`bcaa875e`, Debian 13 by `1c2fd309`, Ubuntu 24.04 by `b7521181`):

| Image | amivuln | Trivy | Grype | OSV-Scanner |
| --- | --- | --- | --- | --- |
| Rocky Linux 9.3 | 718 CVEs (1.4 s) | 353 (+0/−365) 1.9 s | 748 (+44/−14) 5.3 s | 232 advisory findings, no CVE aliases |
| Debian 12 | 110 (0.8 s) | 109 (+0/−1) 1.5 s | 108 (+0/−2) 3.5 s | 110 (+0/−0) 5.7 s |
| Debian 13 | 94 (0.9 s) | 92 (+0/−2) 1.7 s | 92 (+0/−2) 3.7 s | 94 (+0/−0) 2.8 s |
| Ubuntu 24.04 | 52 (0.5 s) | 33 (+6/−25) 1.9 s | 44 (+0/−8) 2.7 s | 46 (+0/−6) 2.6 s |

`+x/−y` beside a tool: x CVEs it reports and amivuln does not, y CVEs amivuln
reports and it does not. Trivy's `TEMP-*` placeholders (CVEs without a number
in the NVD yet) are not counted: they are not CVE ids.

- On Debian and Ubuntu the tools differ by a handful of CVEs, and the
  direction is the same everywhere: what amivuln has and they do not are
  CVEs the distribution says affect the package with no fix released yet
  (Debian 12: CVE-2025-8941, CVE-2023-45853; Ubuntu 24.04: 25 for Trivy, 8
  for Grype, all `affected` with `fixed_in: null`). A tool that only speaks
  advisories cannot say that.
- Trivy's extra CVEs on Ubuntu (6, for example CVE-2026-102010) are CVEs the
  NVD knows and Ubuntu's own data does not list for these packages: the
  release's rule "the distribution's data decides" leaves them out, and so
  do Grype and OSV-Scanner.
- On Rocky Linux 9.3 the gap is structural. 365 of amivuln's 718 CVEs are on
  the list of CVEs Red Hat says it has not fixed and does not intend to fix
  (ADR-0014); they have no erratum, so Trivy (353 CVEs) cannot see them.
  Grype sees 748: 704 with amivuln, 44 CVEs only Grype reports, none of
  which Red Hat's own data lists for these packages (for example
  CVE-2021-32256, CVE-2023-27043), and it misses 14 amivuln has.
  OSV-Scanner reports the Rocky advisories (RLSA) without CVE aliases, so a
  CVE-level comparison is not possible from its output; on the same run it
  also once returned no advisories at all without an error (the number here
  is of a retry).
- The Debian and Ubuntu rows match OSV-Scanner exactly (110/110, 94/94):
  it reads the same OSV data amivuln does.

Times are one pass on a warm database, `podman export` included for amivuln.
The raw outputs of this run are kept with the numbers when the release is
published.

## Result (2026-12-05, a whole host)

The Ubuntu 26.10 test machine, its root file system through Trivy 0.77.0
(`rootfs /`, database of the day) against amivuln 1.4.0 (`--all`, the run of
2026-12-04 kept in the release validation): amivuln reports 4011 distinct
CVEs on the machine's packages, Trivy 2799. Trivy reports nothing amivuln
does not (0 extra); it does not report 1212 of amivuln's CVEs, of which 1179
are CVEs Ubuntu says affect the machine with no fix released yet
(`fixed_in` null) and 33 have a fix in a version the machine does not have.

## Result (2026-12-05, Vuls and OpenSCAP)

Vuls 0.43.0 with gost 0.7.4 (the Debian security tracker as its database)
on the Debian 13 test machine, local scan: Vuls reports 3084 CVEs, amivuln
3319. The overlap is 3014, and every difference is explained:

- 278 of the 305 CVEs Vuls misses are kernel CVEs on the 6.12.117 image the
  machine still has installed beside the fixed 6.12.118 one it runs: Vuls
  judges the running kernel, amivuln judges every installed one (ADR-0015);
- 27 more are CVEs the tracker lists as open with no fix version yet, which
  gost's "installed is older than the fix" comparison cannot express and
  amivuln reports as affected with no fix;
- 66 of Vuls's 70 extras are the Debian tracker's `TEMP-*` placeholders,
  not CVE ids; the other 4 are kernel CVEs the tracker already has and
  OSV's Debian data (amivuln's source) has not imported yet.

OpenSCAP 1.3.16 was not usable for the comparison: offline evaluation of
Red Hat's CVE OVAL against a Rocky 9.3 container rootfs returned every
definition as unaffected, in four variants tried (oscap-chroot, the chroot
with a RHEL CPE patched into os-release, the evaluation inside the
container, and podman's `--rootfs`): the offline mode does not support the
uname probe, the collection collapses, and the CPE applicability of the
content is Red Hat's. The supported path, `oscap-podman` against a real
RHEL machine, evaluates the same errata file amivuln reads (ADR-0014), so
the comparison would be of engines, not of data; cve-bin-tool still needs
the NVD feed.

## Result (2026-12-27, truth from upstream and the source packages)

Three source packages (curl, OpenSSL, glibc) on two images, with a truth that
reads no security tracker, OVAL or errata feed, and with cve-bin-tool
measured.

- `docker.io/library/debian:12.0` (`sha256:60774985...`) with `curl`,
  `ca-certificates` and `openssl` installed from
  `snapshot.debian.org/archive/debian/20230612T000000Z`: curl 7.88.1-10,
  OpenSSL 3.0.9-1, glibc 2.36-9.
- `docker.io/library/rockylinux:9.3` (`sha256:d644d203...`), unmodified:
  curl-minimal 7.76.1-26.el9_3.2.0.1, OpenSSL 3.0.7-24.el9, glibc
  2.34-83.el9.7.

### How the truth is built

`bench/truth/build.py` takes every CVE the upstream project has published for
the package (curl's `vuln.json`, the OpenSSL `secjson` records, glibc's
`advisories/` directory, all fetched 2026-12-27) and gives each a class:

- `fixed`: the distribution's source package of the installed version names
  the CVE in a patch or changelog;
- `out`: the upstream version is outside the range upstream publishes;
- `not-built`: the code is not in this build (Windows, another TLS or SSH
  backend, a protocol curl-minimal disables);
- `affected`: everything else.

`bench/truth/overrides.tsv` holds what was decided by hand, with a reason for
each: the `not-built` CVEs, and two glibc ones settled by reading the patches
(CVE-2023-5156). The OpenSSL and curl files are the ones named after a
package version; the glibc files of this run are `glibc-upstream-*`.

The hand decisions came partly after seeing where the tools disagreed with
the first truth, and only disagreements were looked into. So both truths are
reported: **raw** is `build.py` with an empty override file, **reviewed** is
the committed files.

### Tools

- amivuln 1.8.2, the released static binary, `--container`, empty cache at
  the start.
- Grype 0.122.1, database schema v6.1.11 built 2026-12-26.
- Trivy 0.77.0, database updated 2026-12-27.
- cve-bin-tool 3.4 (Python 3.12 container), scanning the whole exported file
  system offline, with the NVD, Red Hat and curl data of 2026-12-27 (GAD, OSV
  and EPSS disabled; 454,091 NVD records).

cve-bin-tool could not get its data unaided: the default mirror
(`mirror.cveb.in`) was an empty directory, the NVD 1.1 path needs feeds NVD no
longer publishes, the API path asks an NVD dashboard URL that answered HTTP
403 before doing anything, and with that replaced the keyless download made no
progress. `bench/cve-bin-tool-run.py` feeds the official NVD 2.0 yearly files
to the tool's own importer, after fixing two misspelled names that stop it at
the first record without a CVSS score. The first stock update also stopped
with a YAML error while GAD was enabled. Parsing and matching are untouched.

### Reviewed truth

True positives / false positives / false negatives:

| Target (positives) | amivuln | Grype | Trivy | cve-bin-tool |
| --- | --- | --- | --- | --- |
| Debian curl (50) | 50/5/0 | 50/5/0 | 50/5/0 | 50/10/0 |
| Debian OpenSSL (55) | 55/2/0 | 55/2/0 | 55/2/0 | 48/2/7 |
| Debian glibc (17) | 17/0/0 | 17/0/0 | 17/0/0 | 12/1/5 |
| Rocky curl (30) | 27/16/3 | 28/16/2 | 13/17/17 | 30/29/0 |
| Rocky OpenSSL (55) | 44/33/11 | 53/34/2 | 41/32/14 | 48/16/7 |
| Rocky glibc (11) | 11/0/0 | 11/0/0 | 11/0/0 | 9/2/2 |
| Total (218) | 204/56/14 | 214/57/4 | 187/56/31 | 197/60/21 |

Raw truth, totals (264 positives): amivuln 228/57/36, Grype 240/58/24, Trivy
201/57/63, cve-bin-tool 243/58/21. The review removes 46 positives, 27 of
them from Rocky curl, mostly code curl-minimal does not build. On the raw truth cve-bin-tool has the
highest recall.

### Where amivuln does worse

- **Rocky Linux: fixes it cannot see.** amivuln reports nothing, and says the
  result is complete, for ten CVEs that Red Hat records as fixed in a package
  newer than the installed one: CVE-2023-2975, CVE-2023-3446, CVE-2023-3817,
  CVE-2023-5363, CVE-2023-5678, CVE-2023-6237, CVE-2024-0727,
  CVE-2024-13176 and CVE-2026-75803 (OpenSSL) and CVE-2024-2398 (curl).
  Grype reports all ten. amivuln reads Rocky's advisories through OSV, whose
  answer for this OpenSSL has no record naming the first eight (the first
  seven were fixed by 3.0.7-25 and -27, which Rocky ships in 9.3 and 9.4).
  CVE-2026-75803 is listed for RLSA-2026:67165 by Rocky's own advisory
  service and missing from OSV's copy of that advisory.
- The other misses are CVEs Red Hat calls not affected (CVE-2024-9143,
  CVE-2022-32205) or has no record of (CVE-2026-120664, CVE-2025-0167).

### Rocky Linux again, after ADR-0040

The same image (`sha256:d644d203...`), truth and day, with amivuln built from
the change that reads Rocky's updateinfo and the fixes of Red Hat's OVAL file.
Grype and Trivy gave the same counts as above. The Debian targets were not
rerun: the change touches Rocky Linux only. The raw truth was not rebuilt.

| Target (positives) | amivuln before | amivuln after | Grype |
| --- | --- | --- | --- |
| Rocky curl (30) | 27/16/3 | 28/16/2 | 28/16/2 |
| Rocky OpenSSL (55) | 44/33/11 | 53/34/2 | 53/34/2 |
| Rocky glibc (11) | 11/0/0 | 11/0/0 | 11/0/0 |

With the Debian rows unchanged, amivuln totals 214/57/4, as Grype does. The
ten CVEs listed above are all reported, and the new false positive
(CVE-2026-2673) is of the rebase kind described below. On the whole image the
change adds 45 CVEs (770 to 815) and removes or alters no finding; on the
`rockylinux:9`, `rockylinux:8` and `rockylinux:10` images of the day it adds 1,
10 and 1. A first run with an empty cache went from 23 s to 54 s on 9.3,
almost all of it the advisory service writing its files.

### False positives

amivuln, Grype and Trivy mostly share them, because they follow the
distribution's data.

- Rocky OpenSSL: 31 of amivuln's 33 have a fix "in" OpenSSL 3.2.2 or 3.5.x.
  RHEL 9 rebased OpenSSL, the errata of the rebased package list CVEs of code
  3.0.7 does not have (for example CVE-2024-12797, raw public keys, 3.2 and
  later), and "installed is older than the fix" marks 3.0.7 as affected.
- Rocky curl: 15 of 16 have no fix, and upstream says the flaw begins after
  7.76.1. The three looked up are "Fix deferred" for RHEL 9 in Red Hat's own
  API. The 16th, CVE-2025-9086, has a RHEL 9 fix although upstream says
  7.76.1 is not affected. These are disagreements between Red Hat and
  upstream; the code was not audited to say who is right.
- Debian: 7 in total, the same three tools, CVEs the tracker lists as open or
  fixed later although upstream's range excludes 7.88.1 or 3.0.9.
- Trivy also reports 16 curl CVEs whose patches Rocky's installed build
  carries (for example CVE-2023-38545), with a fixed version of
  7.76.1-43.el9.
- cve-bin-tool's false positives are mostly backports, as expected of
  version matching: all 10 on Debian curl, 28 of 29 on Rocky curl, 13 of 16
  on Rocky OpenSSL.

### Time

Median of five runs, `podman export` included for amivuln only: amivuln 0.8
to 1.2 s, Grype 3.7 to 3.9 s, Trivy 0.25 to 0.75 s. cve-bin-tool took 210 to
270 s, one run each, in a new container, over the whole file system. Machine:
Fedora 44, 24 cores.

### Limitations

- The truth shares no feed with the tools, but it is not an audit: `fixed`
  trusts the CVE names in the distribution's packaging, and `out` trusts
  upstream's ranges. A distribution that backports vulnerable code, or a fix
  without a CVE name, is judged wrongly; only the cases named above were
  checked in the source.
- glibc publishes advisories from 2023 on only (21 CVEs), so most of what the
  tools report for glibc is unlisted and not judged (38 of 55 on Debian).
- Two images, three packages, one day. No whole host was measured in this run,
  and OSV-Scanner and Vuls were not rerun.
- The glibc rows do not compare with the tracker-based runs above: the CVE
  set is different.

To rebuild a truth file, unpack the distribution's source package and run,
for example:

```
python3 -I bench/truth/build.py curl 7.88.1 vuln.json SOURCE_DIR \
    bench/truth/overrides.tsv debian-curl
```

## Result (2026-12-27, Ubuntu, Alpine and AlmaLinux)

The method of the run above (truth from upstream advisories and distribution
source packages, no tracker, OVAL or errata feed) on three more distributions.

- Ubuntu 24.04: `docker.io/library/ubuntu:noble-20240423`
  (`sha256:28a2b328...`) with `curl`, `ca-certificates` and `openssl` installed
  from `snapshot.ubuntu.com/ubuntu/20240501T000000Z` (pockets `noble`,
  `noble-updates`, `noble-security`): curl 8.5.0-2ubuntu10.1, OpenSSL
  3.0.13-0ubuntu3, glibc 2.39-0ubuntu8.
- Alpine 3.22: `docker.io/library/nginx:1.29.0-alpine` (`sha256:845b5424...`),
  unmodified: curl 8.14.1-r1, OpenSSL 3.5.1-r0, musl 1.2.5-r10. Alpine keeps no
  package snapshots, so an image that already ships old packages stands in.
- AlmaLinux 9.5: `docker.io/library/almalinux:9.5` (`sha256:91387bd5...`),
  unmodified: curl-minimal 7.76.1-31.el9, OpenSSL 3.2.2-6.el9_5.1, glibc
  2.34-125.el9_5.8.alma.1.

Source packages: Launchpad for Ubuntu, aports at the commit each installed apk
records, the AlmaLinux 9.5 vault. musl publishes no advisory feed, so
`bench/truth/musl-alpine322-1.2.5-r10.tsv` is written by hand from the CVE
records, musl's `WHATSNEW` and the aports patches (2 positives).

Tools: amivuln 1.10.0 (released musl binary, empty cache at the start), Grype
0.122.1 (database v6.1.11, built 2026-12-27), Trivy 0.77.0 (database of
2026-12-27), cve-bin-tool 3.4 (NVD and Red Hat data of 2026-12-27, 454,358 and
29,096 records; GAD, OSV and EPSS disabled; one scan per image).

### Reviewed truth

True positives / false positives / false negatives. "n/d": cve-bin-tool did not
detect the component at all, which is not a score of zero.

| Target (positives) | amivuln | Grype | Trivy | cve-bin-tool |
| --- | --- | --- | --- | --- |
| Ubuntu curl (44) | 41/22/3 | 40/4/4 | 40/4/4 | 44/3/0 |
| Ubuntu OpenSSL (48) | 48/29/0 | 48/2/0 | 47/2/1 | 42/2/6 |
| Ubuntu glibc (42) | 41/1/1 | 40/0/2 | 40/0/2 | 15/0/27 |
| Alpine curl (54) | 19/0/35 | 53/0/1 | 19/0/35 | 53/0/1 |
| Alpine OpenSSL (72) | 57/0/15 | 71/0/1 | 57/0/15 | n/d |
| Alpine musl (2) | 2/0/0 | 2/0/0 | 2/0/0 | n/d |
| AlmaLinux curl (29) | 27/16/2 | 27/16/2 | 12/1/17 | 29/31/0 |
| AlmaLinux OpenSSL (3) | 1/73/2 | 2/73/1 | 1/66/2 | 3/5/0 |
| AlmaLinux glibc (35) | 31/2/4 | 32/2/3 | 24/1/11 | 11/7/24 |
| Total, all nine (329) | 267/143/62 | 315/97/14 | 242/74/87 | - |
| Total, the seven cve-bin-tool detects (255) | 208/143/47 | 242/97/13 | 183/74/72 | 197/48/58 |

Raw truth (empty override file), totals: all nine (396 positives) amivuln
288/143/108, Grype 354/97/42, Trivy 251/74/145; the seven (319) amivuln
227/143/92, Grype 278/97/41, Trivy 190/74/129, cve-bin-tool 261/47/58.

The review removes 67 positives. All are code the build does not contain
(other TLS or SSH backend, other platform, disabled protocol), plus one glibc
fix AlmaLinux ships without naming the CVE (CVE-2023-5156, the Rocky Linux
decision). The reasons are in `bench/truth/overrides.tsv`; the AlmaLinux ones
are copied from the Rocky Linux rows. They were written after a first raw run,
so read both tables.

**amivuln does worse than Grype here**, both in misses and in false positives.

### amivuln false positives: a defect on Ubuntu

49 CVEs that amivuln reports, and Grype does not, on the Ubuntu curl and
OpenSSL targets (22 and 27) are all **not-affected** in Ubuntu's own status for
24.04, and so are the 2 extras on glibc. For the 49, `UBUNTU-CVE-*` in OSV does
not list 24.04, while a `USN-*` notice does name the CVE. A notice covers
several releases and lists every CVE of all of them, with one fixed version per
release; amivuln applies each of those CVEs to each release. The finding reads
`affected` with a fixed version, for example CVE-2025-9231 "fixed in
3.0.13-0ubuntu3.6" on 24.04, a release without the code. On the whole Ubuntu
image 64 of the 69 CVEs amivuln reports and Grype does not are of this
not-affected kind. This is a product defect, not fixed by this change. It also
flatters one number: CVE-2026-12064 counts as a true positive for amivuln on
Ubuntu curl only through such a notice (upstream's range includes 8.5.0,
Ubuntu says the code is not there).

The other false positives are shared with Grype and are of the two kinds of the
run above: RHEL's OpenSSL rebase (73 on AlmaLinux OpenSSL, fixes "in" 3.5.x for
code 3.2.2 does not have) and disagreements between a distribution and
upstream (16 on AlmaLinux curl).

### Ubuntu again, after ADR-0042

The same three targets, truth and day, with an image built the same way and
amivuln built from the change that reports these as unverified.

| Target (positives) | before | after | Grype |
| --- | --- | --- | --- |
| Ubuntu curl (44) | 41/22/3 | 40/4/4 | 40/4/4 |
| Ubuntu OpenSSL (48) | 48/29/0 | 48/2/0 | 48/2/0 |
| Ubuntu glibc (42) | 41/1/1 | 40/1/2 | 40/0/2 |

With the other targets unchanged, amivuln totals 265/98/64 on the nine. The
two true positives that move are unverified, not gone.

### amivuln false negatives

- **Alpine, 50 of 62: a data limit, but amivuln says "complete".** Alpine's
  security database lists only fixes it has released. None of the 35 curl and
  15 OpenSSL CVEs missed is in `secdb.alpinelinux.org/v3.22/main.json`, so
  there is nothing for amivuln (or Trivy, same result) to read. Grype finds
  them by matching NVD CPEs, with no distribution verdict. The amivuln result
  still reads `complete: true`: a clean Alpine scan does not mean no open CVE.
- **AlmaLinux, 2 real gaps.** CVE-2025-8058 (glibc) and CVE-2024-13176
  (OpenSSL) have a fixed package for RHEL 9 in Red Hat's data (RHSA-2025:12748,
  RHBA-2025:20537) and no advisory for that package in AlmaLinux's errata, so
  amivuln, which reads the latter, reports neither and says complete. Grype
  reports both from Red Hat's data. It is the class of gap ADR-0040 closed for
  Rocky Linux.
- **The other 6 on AlmaLinux and 4 on Ubuntu are not defects**: Red Hat or
  Ubuntu say not affected (CVE-2022-32205, CVE-2024-9143, CVE-2026-19931,
  CVE-2026-86410, CVE-2026-92390, CVE-2026-5358, the last on both), or Red Hat
  has no record (CVE-2025-0167, CVE-2026-145112, CVE-2026-146837). Upstream's
  range says otherwise, so they stay positives.

### AlmaLinux again, after ADR-0043

The same image and truth, with amivuln built from the change that judges
AlmaLinux by the fixes of Red Hat's OVAL file too.

| Target (positives) | before | after | Grype |
| --- | --- | --- | --- |
| AlmaLinux curl (29) | 27/16/2 | 27/16/2 | 27/16/2 |
| AlmaLinux OpenSSL (3) | 1/73/2 | 2/73/1 | 2/73/1 |
| AlmaLinux glibc (35) | 31/2/4 | 32/2/3 | 32/2/3 |

On the whole image amivuln goes from 740 to 746 CVEs and removes no finding.

### Whole images: agreement, not accuracy

No truth exists for a whole image, so this only says where the tools agree.
Unique CVE ids of OS packages; `+x/-y`: x CVEs the tool reports and amivuln
does not, y the reverse. More is not better.

| Image | amivuln | Grype | Trivy |
| --- | --- | --- | --- |
| Ubuntu 24.04 (the image above) | 398 | 329 (+0/-69) | 322 (+0/-76) |
| Alpine 3.22 (the image above) | 187 | 274 (+88/-1) | 190 (+3/-0) |
| AlmaLinux 9.5 | 740 | 746 (+8/-2) | 353 (+0/-387) |
| `python:3.12.5-bookworm` (`sha256:5f05ce30...`) | 11472 | 1380 (+0/-10092) | 11466 (+0/-6) |

- Debian: almost all of Grype's gap is `linux-libc-dev`, the kernel headers:
  amivuln reports 10087 findings on that package, Trivy reports them too, Grype
  none. Without it: amivuln 1385, Grype and Trivy 1380 (+0/-5 each).
- Ubuntu: 64 of the 69 CVEs only amivuln has against Grype are the defect
  above; Ubuntu's status for the other 5 is released (3), needs-triage (1) and
  deferred (1).
- Alpine: Grype's extras come with its NVD matching. Of Trivy's 3, two are
  CVEs OSV's record dates to a later version than the installed one
  (CVE-2026-22695, CVE-2026-89162) and one is a **real miss**: CVE-2026-46675
  (libpng, fixed in 1.6.59-r0 in Alpine's database) has no record in OSV.
- AlmaLinux: Grype's 8 extras come from Red Hat's data and are not in
  AlmaLinux's errata; Trivy lacks what has no advisory.

Every scan above read `complete: true`.

### Time

Median of five runs, `podman export` included for amivuln only: amivuln 0.3 to
1.3 s, Grype 2.9 to 4.9 s, Trivy 0.1 to 0.4 s. cve-bin-tool: one scan per
image, 42 to 295 s. Machine: Fedora 44, 24 cores.

### Not measured

- A whole host, Fedora, and whole images with cve-bin-tool. OSV-Scanner and
  Vuls were not rerun.
- Any package beyond the three per image, and any language ecosystem.
- The truth trusts CVE names in patches and changelogs and upstream's version
  ranges; the source was not audited CVE by CVE.

## Result (2026-12-28, Fedora, Go and Rust)

Two severe amivuln defects came out of this run. Neither is fixed yet.

### Fedora 44

`registry.fedoraproject.org/fedora:44` with curl, OpenSSL and glibc taken back
to the versions of the release (8.18.0-4, 3.5.5-1, 2.43-2), truth from
`bench/truth/build.py` over the upstream advisories and the Fedora source
packages, **raw** (no override file): it also counts code the build does not
contain. amivuln 1.11.0, Grype 0.122.1. Trivy 0.77.0 has no Fedora
vulnerability data and cve-bin-tool was not run.

True positives of the positives, with no false positive in any row:

| Target | positives | amivuln | Grype |
| --- | --- | --- | --- |
| curl | 74 | 3 | 40 |
| OpenSSL | 60 | 0 | 1 |
| glibc | 33 | 0 | 1 |

**Cause.** The `updateinfo.xml` of Fedora's updates repository lists only the
last update of each package. A CVE fixed by an update that a later one
replaced is not in it, so amivuln does not report it and the result reads
complete. On the day, curl had one entry there and more than ten stable
security updates in Bodhi.

**What Bodhi would add.** The CVEs of the positives named by the bug titles of
every stable F44 update of the package: curl 44, OpenSSL 1, glibc 1. Counting
the free text of the update notes too: 44, 16 and 21. Rebases and branch
syncs that list no CVE stay invisible.

On a whole up to date Fedora 44 host, amivuln reported 1 CVE and Grype 3
Fedora advisories without a CVE id. With the data above, this says nothing
about what either misses.

### Go and Rust programs

A static Go 1.24.0 program with old versions of `golang.org/x/net`,
`golang-jwt/jwt` and `yaml.v3`, and a Rust program built with cargo-auditable
0.7.0 with old `chrono`, `regex`, `smallvec` and `time`. No truth exists, so
this is agreement only.

| Program | amivuln | Grype | Trivy | govulncheck | cargo-audit |
| --- | --- | --- | --- | --- | --- |
| Go (flaws found, union 101) | none | 11 | 101 | 89 | not applicable |
| Rust (advisories found, union 4) | none | 3 | 3 | not applicable | 4 |

govulncheck found the vulnerable symbol in the binary for 10 of its 89.

**Cause.** amivuln answers `unresolved` (exit 3) for both programs. Its Go
parser expects a layout of the build information that Go does not write, and
its Rust parser looks for a plain JSON marker where cargo-auditable writes
zlib-compressed JSON. The tests passed on fixtures with the same wrong layouts.
`pkg:golang` and `pkg:cargo` purls are refused too.

### Fedora again, after ADR-0044

Same versions and truth, with the changelogs of the updates repository read:

| Target | positives | before | after | outside the truth |
| --- | --- | --- | --- | --- |
| curl | 74 | 3 | 40 | 0 |
| OpenSSL | 60 | 0 | 30 | 2 |
| glibc | 33 | 0 | 21 | 0 |

Of the two outside the truth for OpenSSL, one is a CVE the truth marks as not
in the build and one the truth does not list. A query takes about 1 s from the
cache.

### Go and Rust again, with the parsers fixed

The two programs rebuilt from the same sources, without a direct
`golang.org/x/text` import, so the union differs from the run above. All tools
ran on the same files. No truth exists, so this is agreement only.

| Program | amivuln | Grype | Trivy | govulncheck | cargo-audit |
| --- | --- | --- | --- | --- | --- |
| Go (union 99) | 99 | 11 | 99 | 87 | not applicable |
| Rust (union 5) | 5 | 3 | 3 | not applicable | 4 |


## Result (2026-12-28, all eighteen targets)

The targets of the runs above, measured again on the same day: Debian 12.0,
Rocky Linux 9.3, Ubuntu 24.04, Alpine 3.22, AlmaLinux 9.5 and Fedora 44, the
same images and package versions, the same truth method. amivuln built from
the change that reports Alpine's open CVEs (ADR-0045, static musl binary),
Grype 0.122.1 (database v6.1.11, built 2026-12-28), Trivy 0.77.0 (database of
2026-12-28). cve-bin-tool was not rerun. The Ubuntu snapshot now redirects to
HTTPS, so the image is built with the host's CA bundle for that step only.

### The truth was reviewed again

`overrides.tsv` got 21 rows, all code the x86_64 build does not contain,
taken from the text of each CVE and the build's features (`curl -V` on
Fedora): Fedora had none before, and POWER8 code in glibc and SCP with
libssh2 in curl-minimal had been missed on other distributions. The review
read every positive of the Fedora targets, not only the disagreements.

### Reviewed truth

True positives / false positives / false negatives:

| Target (positives) | amivuln | Grype | Trivy |
| --- | --- | --- | --- |
| Debian curl (50) | 50/5/0 | 50/5/0 | 50/5/0 |
| Debian OpenSSL (55) | 55/2/0 | 55/2/0 | 55/2/0 |
| Debian glibc (17) | 17/0/0 | 17/0/0 | 17/0/0 |
| Rocky curl (29) | 27/16/2 | 27/16/2 | 13/17/16 |
| Rocky OpenSSL (55) | 53/34/2 | 53/34/2 | 41/32/14 |
| Rocky glibc (11) | 11/0/0 | 11/0/0 | 11/0/0 |
| Ubuntu curl (44) | 40/4/4 | 40/4/4 | 40/4/4 |
| Ubuntu OpenSSL (48) | 48/2/0 | 48/2/0 | 47/2/1 |
| Ubuntu glibc (41) | 39/1/2 | 39/0/2 | 39/0/2 |
| Alpine curl (54) | 54/0/0 | 53/0/1 | 19/0/35 |
| Alpine OpenSSL (72) | 70/0/2 | 71/0/1 | 57/0/15 |
| Alpine musl (2) | 2/0/0 | 2/0/0 | 2/0/0 |
| AlmaLinux curl (28) | 26/16/2 | 26/16/2 | 12/1/16 |
| AlmaLinux OpenSSL (3) | 2/73/1 | 2/73/1 | 1/66/2 |
| AlmaLinux glibc (34) | 31/2/3 | 31/2/3 | 24/1/10 |
| Fedora curl (62) | 40/0/22 | 40/0/22 | 0/0/62 |
| Fedora OpenSSL (58) | 28/1/30 | 1/0/57 | 0/0/58 |
| Fedora glibc (32) | 20/0/12 | 1/0/31 | 0/0/32 |
| Total (695) | 613/156/82 | 567/154/128 | 428/130/267 |
| Without Fedora (543) | 525/155/18 | 525/154/18 | 428/130/115 |

Raw truth (before any hand decision): amivuln 686/156/147 of 833, Grype
637/154/196, Trivy 453/130/380.

What this says:

- **Outside Fedora amivuln and Grype are even**, within one CVE. The lead in
  the total is Fedora alone, where Grype reads advisories only and Trivy has
  no data.
- **False positives are not better.** 107 of amivuln's 156 are on OpenSSL on
  Rocky and AlmaLinux, 98 of them with a fix "in" 3.2.2 or 3.5.x: RHEL 9
  rebased OpenSSL, and the errata of the rebased package list CVEs of code the
  installed version does not have. Grype shares them because both follow the
  distribution's data.
- **The Alpine numbers share an origin with the truth.** OSV's upstream
  records for curl and OpenSSL, which amivuln now reads, come from the same
  projects' advisories the truth is built from. The `nginx:1.29.0-alpine`
  total (289 CVEs against Grype's 274) covers packages with no truth.
- **Fedora still misses 64 of 152**: fixes no changelog entry names.

### Time

Median of five runs with warm caches, `podman export` included for amivuln
only: amivuln 0.45 to 1.7 s, Grype 3.0 to 5.0 s, Trivy 0.16 to 0.45 s.
A first run of amivuln with an empty cache, whole image: 19 to 28 s, and 58 s
on Rocky Linux 9.3. Grype's and Trivy's first runs, which download their
databases, were not measured.

Go and Rust programs were not rerun.

### RHEL's OpenSSL rebase again, after ADR-0046

The same Rocky Linux and AlmaLinux images and truth, with amivuln built from
the change that makes unverified a finding whose fix is in a newer upstream
version and whose CVE record says the installed one is not affected. Only the
two OpenSSL targets changed:

| Target (positives) | before | after | Grype |
| --- | --- | --- | --- |
| Rocky OpenSSL (55) | 53/34/2 | 53/2/2 | 53/34/2 |
| AlmaLinux OpenSSL (3) | 2/73/1 | 2/8/1 | 2/73/1 |

Over the eighteen targets amivuln goes to 613/59/82 (raw: 686/59/147), against
567/154/128 for Grype, and without Fedora to 525/58/18 against 525/154/18. No
true positive moved.

**This gain is partly by construction.** The truth calls a CVE not affecting
when upstream's range excludes the version, and the change reads upstream's
range, from the CVE record the same project wrote. It shows the rule does what
it says without losing a positive, not that upstream is right. Red Hat's data
disagrees, which is why the findings stay visible as unverified.

A first version that read the tag lists of OSV's records was rejected: they
leave out 3.0.x for several OpenSSL CVEs, and nine real ones moved.

On the whole images, 32 CVEs of Rocky Linux 9.3 and 65 of AlmaLinux 9.5 are
now only unverified.

## Result (2026-12-28, the first run)

A scan with an empty cache, whole image, 1.12.0 against the change that
decompresses Red Hat's OVAL file on several threads, fetches the independent
sources at the same time and asks OSV for 32 records at once instead of 8.
Static musl binaries, median of three alternating runs, `podman export`
included. The findings, severities and source statuses were the same on all
six images.

| Image | 1.12.0 | after |
| --- | --- | --- |
| Debian 12.0 | 23.1 s | 11.5 s |
| Rocky Linux 9.3 | 59.3 s | 39.2 s |
| Ubuntu 24.04 | 25.5 s | 11.0 s |
| Alpine 3.22 | 22.7 s | 17.1 s |
| AlmaLinux 9.5 | 27.7 s | 13.9 s |
| Fedora 44 | 8.6 s | 6.7 s |

The OVAL file is 771 MB inside: reading it alone went from 13.7 s to 3.6 s on
24 cores (eight are used). What is left on Rocky Linux is mostly its advisory
service, which takes up to 28 s to write a file. These times depend on the
network and on the servers of the day.
