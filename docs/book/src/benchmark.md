# Benchmarks

Wall-clock times of 1.4.0, measured on 2026-12-04 and 2026-12-05 with the
released static binary. One run per case: treat them as orders of magnitude,
not lab numbers. **Cold** starts with an empty cache, **warm** repeats the
same scan immediately after. `RSS` is the peak resident memory of the
process, read from `/usr/bin/time`. The script is `bench/scan-benchmarks.sh`
in the repository; it ran on the machines below.

The machines: the development workstation (Fedora 45, many cores, NVMe) and
VirtualBox VMs with 4 vCPUs and 4 to 6 GB of RAM: Ubuntu 26.10 (KDE), Debian
13 (GNOME), Fedora 45 (KDE) and openSUSE Leap 16.1 (XFCE). Flatcar (2 vCPUs)
runs the container matrix below.

## A whole host

| Host | Packages | Findings | Cold | Warm | Offline | RSS |
| --- | --- | --- | --- | --- | --- | --- |
| Ubuntu 26.10 | 2129 | 45768 | 742 s¹ | 22 s | 15 s² | 73 MB |
| Debian 13 | 2300 | 14456 | 298 s | 0.7 s | <1 s² | - |
| Fedora 45 VM | 2247 | 256 | 5.0 s | 1.0 s | 0.8 s | 51 MB |
| openSUSE Leap 16.1 | 1821 | 9226 | 43 s | 1.1 s | 1.0 s | 30 MB |
| Dev workstation | 2675 | 270 | 4.6 s | 1.3 s | 0.9 s³ | 87 MB |

¹ The Ubuntu cold run exits 2 on 1.4.0: one OSV page of the kernel's answer
timed out and the circuit of queries refused the rest, 45544 of 45768
findings. The fix (a timed-out query fails alone, not on the circuit) is on
`main` after 1.4.0; with it the same machine reads complete.
² From the 1.3.1 → 1.4.0 pair with a shared cache: the offline run stands in
for the whole scan from the cache alone. On this machine the first run that
built the cache took 8 to 12 minutes over the day, of which the OSV kernel
pages and the advisory downloads are most.
³ The dev workstation's offline database was built by an earlier version, so
its offline runs read incomplete (ADR-0026): a rebuilt database reads
complete.

- The Ubuntu and Debian cold runs are dominated by the advisory downloads
  (around 5300 documents on Ubuntu): the known gap of the first run.
- A warm scan of a real host is 22 s or less everywhere, and the desktops
  with the longest advisory lists are bounded by parsing, not network.
- The findings grew against the 1.3.0 numbers measured a week before (the
  Ubuntu kernel went from 15768 to 45768) from the sources added on the way:
  the 45 s OSV query wait, Debian's urgency by source package, the module
  streams of openSUSE matched by build id and CVSS 4 severities.

## One target at a time (cold / warm, seconds)

| Case | Ubuntu 26.10 | Debian 13 | Fedora 45 VM | Leap 16.1 | Dev workstation |
| --- | --- | --- | --- | --- | --- |
| `--kernel` | 487 / 28 | 112 / 0.4 | 2.2 / 0.2 | 11.3 / 0.2 | 7.3 / 0.5 |
| `openssl` (a package) | 4.4 / 0.05 | 3.3 / 0.1 | 2.3 / 0.2 | 4.8 / 0.02 | 6.9 / 0.4 |
| `/usr/bin/bash` (a path) | 6.7 / 0.1 | 2.5 / 0.1 | 4.9 / 0.2 | 2.0 / 0.05 | 2.1 / 0.4 |
| `pending` | 549 / 23 | 312 / 0.6 | 7.7 / 1.0 | 54.2 / 0.9 | 7.7 / 1.3 |
| `services` | 29 / 3.9 | 16.6 / 5.3 | 7.6 / 1.7 | 7.5 / 1.3 | 4.6 / 1.7 |

A single kernel target downloads its advisories (2543 documents for the
Ubuntu desktop kernel, 2819 open CVEs on Leap), and each OSV page of the
Ubuntu kernel's answer can take tens of seconds, so the cold kernel and
`pending` runs there are the two pathological cases of the set: 8 and 9
minutes. One package costs about the start-up of the process and the first
fetch of the sources' metadata.

## Output formats (the same host scan)

With a warm cache every format lands within about a second of the JSON scan
on every machine but the Ubuntu desktop, whose 45768 findings take 14 s to
23 s to read: on the dev workstation between 1.3 s and 1.4 s, on Debian 13
between 0.6 s and 1.1 s, on Leap 16.1 between 0.9 s and 1.3 s, on Fedora 45
between 0.9 s and 1.7 s. Cold, the format runs are full rescans and cost
what a cold scan costs. CycloneDX is the heaviest reader: 610 MB RSS on the
Ubuntu desktop, 142 MB on the Leap VM, 87 MB on the dev workstation (121 MB
for OpenVEX there).

## Containers

Scanning a container exports its root file system first, and that export
dominates: the warm cache does not make it smaller. Measured on the dev
workstation with 1.3.0, cold / warm (the export dominates and these numbers
do not change with the version):

| Image (5.5 G) | Podman, direct | Docker, from a runner |
| --- | --- | --- |
| Rocky Linux 9.3 (141 packages) | 23 s / 22 s | 40 s / - |
| AlmaLinux 9.3 (148) | 30 s / 24 s | 26 s / - |
| Debian 13 (78) | 7.2 s / 9.9 s | 8.3 s / - |
| Ubuntu 24.04 (92) | 5.4 s / 6.0 s | 7.2 s / - |
| Alpine 3.22 (16) | 2.6 s / 1.9 s | 3.0 s / - |

"Docker, from a runner" is amivuln inside a Rocky Linux 9.3 container with
the host's Docker socket mounted, which is also how a host without `rpm`
scans Fedora-family images.

The same runner on the Flatcar VM (2 vCPUs, Docker) read nine images with a
warm cache: Rocky Linux 9.3 in 27 s, AlmaLinux 9.3 in 27 s, the UBI 9 image
in 24 s, Fedora 43 in 5.8 s, Debian 13 in 8.0 s, Ubuntu 24.04 in 6.9 s,
Leap 15.6 in 4.1 s and Alpine 3.22 in 2.1 s. Every image's findings matched
the dev workstation's exactly, and a CentOS Stream 9 image is refused
(exit 64) because amivuln does not read CentOS Stream.

With 1.4.0 the same Flatcar VM read the matrix of 29 images (2026-12-04,
released binaries of 1.3.1 and 1.4.0 against the same images): the findings
of every supported distribution matched 1.3.1's exactly. Five images turned
from a complete answer into an honest incomplete one (Alpine 3.20, Debian
11, Ubuntu 20.04, Leap 15.6 and Fedora 43: releases past their support,
ADR-0022), AlmaLinux 10 reads with 83 findings and says it is incomplete
because its errata omit binary packages, and Rocky Linux 10, refused by
1.3.1, reads with 71 findings. A CentOS Stream 9 image is still refused.

## Tested distributions

The releases above are the ones the numbers were measured on. Across this
and earlier runs the tool was compared with the distribution's own data on:
Fedora 45 (workstation and VM, KDE) and 44, Ubuntu 26.10 (KDE) and 24.04,
Debian 13.8 (GNOME) and 12, openSUSE Leap 16.1 (XFCE) and 15.6, Alpine 3.18
to 3.24, Rocky Linux 8, 9.3 and 10, AlmaLinux 8, 9.3 and 10, Red Hat UBI 8,
9 and 10, CentOS Stream 9 (refused), Gentoo derivatives (Calculate Linux
and Argent, both refused: their Portage trees carry no GLSA advisories) and
Flatcar (no package database; its containers are read through the runner
above).

## Accuracy

The run of 2026-12-27 scored amivuln 1.8.2, Grype 0.122.1, Trivy 0.77.0 and
cve-bin-tool 3.4 on curl, OpenSSL and glibc in a Debian 12.0 and a Rocky
Linux 9.3 image, against a truth built from upstream advisories and the
distributions' source packages, not from their trackers. True positives,
false positives and false negatives, after the hand review:

| Tool | True | False | Missed (of 218) |
| --- | --- | --- | --- |
| amivuln | 204 | 56 | 14 |
| Grype | 214 | 57 | 4 |
| Trivy | 187 | 56 | 31 |
| cve-bin-tool | 197 | 60 | 21 |

amivuln missed more than Grype, all of it on Rocky Linux: ten of its 14 were
CVEs Red Hat records as fixed in a newer package and the Rocky advisories in
OSV do not name, and the result still read complete. Since then amivuln also
reads Rocky's updateinfo and the fixes of Red Hat's OVAL file (ADR-0040). The
Rocky Linux image scanned again on the same day against the same truth scores
like Grype on all three packages, which brings amivuln to 214 true, 57 false
and 4 missed. The method, the raw numbers without the hand review and the
limitations are in `bench/README.md` in the repository.

The same method on Ubuntu 24.04, Alpine 3.22 and AlmaLinux 9.5 images
(2026-12-27, amivuln 1.10.0, reviewed truth, curl, OpenSSL and glibc or musl)
is less favorable:

| Tool | True | False | Missed (of 329) |
| --- | --- | --- | --- |
| amivuln | 267 | 143 | 62 |
| Grype | 315 | 97 | 14 |
| Trivy | 242 | 74 | 87 |

cve-bin-tool did not detect two of the nine components and is compared on the
other seven in `bench/README.md`. Most of amivuln's extra false positives were a
defect on Ubuntu: a security notice (USN) lists the CVEs of several
releases and amivuln applied all of them to each. 50 of its misses are Alpine
CVEs with no released fix, which Alpine's security database does not list, and
the result then read complete.

Two changes followed the same day. A CVE that only an Ubuntu notice names is
unverified (ADR-0042), and Red Hat's fixes judge AlmaLinux (ADR-0043). The
targets of each were measured again against the same truth, which brings
amivuln to 267 true, 98 false and 62 missed; Grype stays at 315, 97 and 14.
Most of the misses that remain are the Alpine CVEs with no released fix.

## Fedora, Go and Rust

A run on 2026-12-28 found two severe defects, both fixed since.

- **Fedora:** the `updateinfo` amivuln reads lists only the last update of
  each package. On a Fedora 44 image taken back to the release's versions of
  curl, it reported 3 of 74 CVEs (Grype: 40) and called the result complete.
  Reading the changelogs too (ADR-0044): curl 40 of 74, OpenSSL 30 of 60,
  glibc 21 of 33, and the result says it is a lower bound.
- **Go and Rust programs:** the modules and crates of a binary were not read,
  and amivuln answered `unresolved`. Read correctly, it finds 99 of the 99
  flaws any tool found in the Go program and 5 of 5 in the Rust one.

The numbers and causes are in `bench/README.md`.

## All eighteen targets

Later the same day, after Alpine's open CVEs were added (ADR-0045), the
targets of the three runs above were measured again (Debian, Rocky Linux,
Ubuntu, Alpine, AlmaLinux and Fedora), with a truth reviewed again. True
positives, false positives and false negatives:

| Tool | True | False | Missed (of 695) | Without Fedora (of 543) |
| --- | --- | --- | --- | --- |
| amivuln | 613 | 59 | 82 | 525 / 58 / 18 |
| Grype | 567 | 154 | 128 | 525 / 154 / 18 |
| Trivy | 428 | 130 | 267 | 428 / 130 / 115 |

Both find the same CVEs outside Fedora, and amivuln has fewer false positives:
a flaw a RHEL rebase brought into the errata is unverified when the project's
own CVE record says the installed version is not affected (ADR-0046). That
gain is partly by construction, since the truth reads upstream's ranges too. A
scan with a warm cache took 0.45 to 1.7 s (Grype 3.0 to 5.0 s, Trivy 0.16 to
0.45 s); a first run with an empty cache took 19 to 58 s, and 7 to 39 s
after the work of the same day on it.

## Compared with the other scanners

The comparison of 2026-12-05 (`bench/README.md` in the repository) runs
amivuln against Trivy 0.77.0, Grype 0.122.1 and OSV-Scanner 2.7.1 on the
same bits, OS packages only, unique CVE ids:

| Case | amivuln | Trivy | Grype | OSV-Scanner |
| --- | --- | --- | --- | --- |
| glibc 2.36-9, Debian 12.0 (one target) | 50 | 50 | 50 | - |
| Rocky Linux 9.3 (image) | 718 | 353 (+0/−365) | 748 (+44/−14) | 232 advisories |
| Debian 12 (image) | 110 | 109 (+0/−1) | 108 (+0/−2) | 110 (+0/−0) |
| Debian 13 (image) | 94 | 92 (+0/−2) | 92 (+0/−2) | 94 (+0/−0) |
| Ubuntu 24.04 (image) | 52 | 33 (+6/−25) | 44 (+0/−8) | 46 (+0/−6) |
| Ubuntu 26.10 (whole host) | 4011 | 2799 (+0/−1212) | - | - |

`+x/−y`: x CVEs the tool reports and amivuln does not, y CVEs amivuln
reports and the tool does not. Three findings shape the rest:

- On Debian and Ubuntu, OSV-Scanner reads the same OSV data amivuln does and
  matches it exactly where the distributions' data is complete. What Trivy
  and Grype miss are the CVEs the distribution says affect a package with no
  fix released yet (Debian 12: CVE-2025-8941 and CVE-2023-45853; the Ubuntu
  host: 1179 of the 1212): an advisory-only scanner has nothing to report
  while no fix exists.
- On Rocky Linux 9.3, 365 of amivuln's 718 CVEs are on Red Hat's list of
  what it has not fixed and does not intend to fix (ADR-0014): no erratum,
  so no advisory, so nothing for Trivy to see. Grype reports 44 CVEs none of
  which Red Hat's own data lists for these packages.
- Vuls 0.43.0 (with the Debian tracker as its database) on the Debian 13
  machine reports 3084 CVEs to amivuln's 3319: 278 of its misses are kernel
  CVEs on the older image the machine still has installed beside the fixed
  one it runs (Vuls judges the running kernel, amivuln judges every
  installed one), 27 are open CVEs with no fix version yet, and 66 of its
  70 extras are the tracker's `TEMP-*` placeholders, not CVE ids.

OpenSCAP cannot evaluate Red Hat's CVE OVAL offline against a container
rootfs (four variants tried, every definition read as unaffected); its
supported path, `oscap-podman` on a real RHEL machine, evaluates the same
errata file amivuln reads. cve-bin-tool is measured in the run of 2026-12-27
above. The full numbers, the tool versions, the ground truth
rules and the raw outputs are in `bench/README.md`.
