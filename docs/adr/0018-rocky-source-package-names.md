# ADR-0018: Rocky Linux advisories are also read by source package

- Status: Accepted (2026-11-26), amended the same day: ADR-0019 reads the source a purl or SBOM states, and the module rule covers RHEL and AlmaLinux. Amendments of 2026-11-28 (subpackage epochs, cut epochs): Proposed
- Date: 2026-11-26

## Context

amivuln asked OSV about an RPM package by its installed name. OSV files many
Rocky Linux advisories under the source package only (`openssl`, not
`openssl-libs`), so a subpackage read as having fewer CVEs than it has, or none,
and the result read as complete. Separately, hosts and containers of Rocky
Linux and AlmaLinux were not recognised, because `VERSION_ID` carries the minor
release (`9.4`) and the major alone was expected.

## What was measured (2026-11-26)

Findings with a fix on the official images, against `dnf updateinfo` inside the
same image, as (package, CVE) pairs:

| Image | listed by dnf | by binary name | by both names |
| --- | --- | --- | --- |
| Rocky Linux 8 | 343 | 156 | 338 |
| Rocky Linux 9.3 | 558 | 319 | 553 |

- With `--distro rocky:9` in 1.2.0, `openssl` shows 38 high findings and
  `openssl-libs`, at the same version, none.
- AlmaLinux 8, 9 and 9.3 miss no pair by the binary name alone; their advisories
  list the binaries. A sample of three packages each on RHEL 8 and 9 showed one
  advisory filed under the source name only.
- The five pairs still missing per image are differences in the data: OSV does
  not list the CVE, or states an earlier fix than the repository does.
- Advisories of module streams also match packages outside the module: asking by
  both names on a Rocky Linux 8 image with `perl` installed gave 256 findings
  from `.module+el8` builds that `dnf` does not apply to those packages.

## Decision

- On Rocky Linux, ask OSV by the binary name and by the source name.
- Some subpackages have a version of their own (`device-mapper` from `lvm2`,
  many Perl modules from `perl`). For them the source's release, read from
  `SOURCERPM`, is asked from epoch 0 on, and a fix filed under the source name
  alone is compared with that release, leaving the epoch out of both; the fix
  shown is then the source package's version. A fix naming the binary wins.
- A fix whose release is a module build (`.module+`) does not apply to a Rocky
  Linux package installed outside a module.
- A Rocky Linux package given without its source (`name@version`, a purl,
  `--packages-from`, a package note) keeps what is found and is incomplete
  (exit 2).
- `VERSION_ID` is read by its major release, for 8 and 9. Release 10 stays
  unsupported.

## Consequences

- Rocky Linux makes up to twice as many queries.
- Inventories and SBOMs of Rocky Linux cannot give a complete result. The
  `upstream` qualifier of a purl is not read.
- Streams of one module are not told apart.
- A CVE OSV lists only for a module stream is still counted as known, so the
  unfixed list of Red Hat (ADR-0014) does not add it for the package outside the
  module.
- The same module-stream mismatch can affect AlmaLinux and RHEL 8, which this
  change does not touch.

## Amendment (2026-11-26)

ADR-0019 reads the source an SBOM or a purl states, so only a Rocky Linux
package without it is incomplete.

## Amendment (2026-11-26, second)

The module rule applies to RHEL and AlmaLinux too (AlmaLinux writes
`.module_el`). On AlmaLinux 8 with Perl installed, 266 findings came from module
builds; without them the findings with a fix are the 31 `dnf updateinfo` lists,
no more and no fewer. On UBI 8 with Perl, the 266 removed pairs cover 7 CVEs:
Red Hat states nothing for the packages outside the module for 4, and the
installed packages already hold the fix of the other 3.

A CVE listed only for a module stream no longer keeps Red Hat's unfixed entry
out for the package outside the module (ADR-0014).

Streams of one module are still not told apart: an AlmaLinux 8 image with an old
`nodejs:20` showed 336 findings from other streams besides the 91 `dnf` lists.

A package version typed without its module marker is read as one outside the
module.

## Amendment (2026-11-28, Proposed): a subpackage's epoch

The decision above compared a subpackage by its source's release only when its
version-release differed from the source's. An epoch can differ alone, in both
directions:

- Rocky Linux 9: `perl-doc`, `perl-utils`, `perl-ph` and `perl-meta-notation`
  have epoch 0 and the version-release of `perl`, whose epoch is 4. Up to date
  images read as affected by three CVEs for each, forever.
- Rocky Linux 9.3: `mod_ssl` has epoch 1 and `httpd` none. Its old builds read
  as patched: 45 CVE pairs of `dnf updateinfo` were missing, and the result
  said complete. `rmt` of `star` and the `linux-firmware` subpackages have the
  same shape.
- RHEL and AlmaLinux advisories list `httpd` (epoch 0) beside `mod_ssl`
  (epoch 1). "At or above any published fix" matched the source's lower one:
  the same 45 pairs were missing on AlmaLinux 9.3.

Decision:

- On every RPM package, a fix that names the package and can judge it wins over
  one filed under its source where the two do not compare. They compare when the
  package has its source's version and release, and either the epochs match or
  the package is below the source's fix as written: then both count, so the
  lowest build that fixes the package is reported. `RLSA-2026:55439` files an
  earlier `curl` build under the source, and `RLSA-2026:100686` names
  `curl-minimal` in a later one. On Rocky Linux a subpackage's own epoch is left
  out of the source's fix here too (`mod_ssl`).
- On Rocky Linux the source's release is kept for every subpackage, so a fix
  filed under the source alone is compared by release, without epochs.
- A Rocky Linux subpackage whose source is named without its release is
  incomplete, like one without a source.
- The wider questions (the source from epoch 0 on, and a cut epoch below) also
  bring back advisories the build already satisfies and fixes of other module
  streams, which OSV leaves out when asked for the installed version. They must
  change nothing:
  - While advisories are open for the build, that is, it is below one of their
    fixes, only they count. An earlier minor's fix does not settle a CVE a later
    advisory keeps open (`vim` on Rocky Linux 10.1).
  - A satisfied advisory is no answer, so Red Hat's unfixed entry is shown for a
    subpackage as for its source (`buildah-tests` of a Rocky Linux 8 module).
  - Without an open advisory, a CVE is unverified only when the installed
    version would have returned a fix that cannot judge the build, and no
    satisfied one.
- A fix filed under the source is compared with its epoch, as OSV compares it,
  when both sides state one (`skopeo` went from 2 to 3), when one side is a
  module build and the other is not, or when the two are module builds of
  different versions (`numpy` of the python38 and python27 modules). Otherwise
  a subpackage's own epoch is the only difference, and it is left out.
- Beside a source of another stream, a build a subpackage of its own version
  holds settles nothing.

Measured with a fix, against `dnf updateinfo` in the same container: Rocky
Linux 9.3 with `mod_ssl` went from 50 missing pairs to 6, all
`CVE-2023-31122`, for which OSV states an earlier fix than the repository; an
up to date Rocky Linux 9 with the four Perl packages went from 12 wrong
findings to none.

Consequences: Rocky Linux asks the source from epoch 0 on for every
subpackage, so a few more advisory documents are read (3 to 32 on a Rocky
Linux 9 image). For a subpackage of its own version, whose source's epoch is
always left out, a source that raised its epoch while its version went down
within one major release would read an older build as patched; ADR-0018 already
accepted this, and no case is known.

## Amendment (2026-11-28, second, Proposed): cut epochs

Rocky Linux's errata, and OSV's Rocky Linux data with them, keep only the last
digit of a two-digit epoch: `bind` and `bind9.16` (32) are written with 2,
`aspell` and `dhcp` (12) with 2, `libpcap` and `tcpdump` (14) with 4,
`qemu-kvm` (17 and 18) with 7 and 8, on releases 8, 9 and 10. Compared as
written, every old build of them reads as patched, and `dnf updateinfo` first
listed nothing for them either. Later the same day the Rocky Linux 9 and 10
repositories listed `bind` with its whole epoch, while OSV still wrote 2. On a
Rocky Linux 9.3 image with the 9.3 `bind`, `libpcap` and `tcpdump`, amivuln
1.3.1 showed no finding with a fix for them.

Decision: on Rocky Linux, when the installed epoch has two or more digits, OSV
is also asked with the last digit alone, and a fix written with that digit is
read as having the installed epoch. After it the same image shows 32 findings
with a fix for each `bind` package, 2 for `libpcap` and 1 for `tcpdump`; up to
date Rocky Linux 8 and 9 images show none.

Consequences: a fix that really carries the last digit as its epoch (a package
whose epoch went from 2 to 32 within a release) is compared by version and
release, which can only report more. None is known. Once Rocky Linux publishes
whole epochs, the extra question returns every advisory of the package, the
satisfied ones too: the rule on open advisories keeps them from settling a CVE,
and the question can then be removed. Reporting it to Rocky Linux is left to the
maintainer.
