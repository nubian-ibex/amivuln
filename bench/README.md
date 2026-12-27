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
