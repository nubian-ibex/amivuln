# ADR-0044: Fedora's earlier fixes come from the repository changelogs

- Status: Accepted (2026-12-28)
- Date: 2026-12-28
- Related: ADR-0007

## Context

The `updateinfo` of Fedora's updates repository lists only the last update of
each package. On a Fedora 44 image taken back to the release's curl, amivuln
reported 3 of 74 CVEs and called the result complete (`bench/README.md`).

## Options

Positives of curl, OpenSSL and glibc (74, 60 and 33) each source names:

1. Bodhi, every stable update of the installed packages: 44, 1 and 1 from the
   bug titles, 44, 16 and 21 with the update notes. A request takes seconds to
   tens of seconds and 50 packages took 8 pages, too slow for `--all`.
2. The `%changelog` of the same repository (`other.xml`): 40, 30 and 21, with
   one CVE outside the truth. One download of 2.6 MB, with its SHA-256 in
   `repomd.xml`, kept by the cache and the offline database.

## Decision

Option 2. The source `fedora-changelog` reads the entries of the packages being
checked. A CVE named by an entry is fixed at the version in its header, never
later than the build listed. Lines that revert or drop a patch, or name a
regression or a CVE that does not apply, are ignored. It is required as the
distro source is.

## Consequences

- curl 40 of 74, OpenSSL 30 of 60, glibc 21 of 33, instead of 3, 0 and 0.
- The result is still a lower bound and says so (source `bodhi`, `skipped`): a
  changelog keeps few entries and a rebase may name no CVE.
- A changelog gives no severity. The CVE's record in OSV rates it, sending only
  the CVE id, as Ubuntu's records are read (about three in four had a vector).
  With `[sources.mitigations]`, opt-in, Red Hat's rating in the document read
  for the mitigation is used instead (almost all had one). Red Hat is not asked
  by default for this.
- A packager who names a CVE in an entry that does not fix it causes a false
  positive on older versions.
- The JSON schema's source ids gain `fedora-changelog`: additive, in schema
  version 1.
