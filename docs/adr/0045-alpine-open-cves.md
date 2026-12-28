# ADR-0045: Alpine's open CVEs are reported as affected

- Status: Accepted (2026-12-28)
- Date: 2026-12-28
- Related: ADR-0043, which this supersedes for Alpine

## Context

Alpine's `secdb` lists released fixes only, so a CVE with no fix was not seen:
on `nginx:1.29.0-alpine`, curl 19 of 54 CVEs and OpenSSL 57 of 72, against 53
and 71 for Grype, which matches NVD ranges.

## Options

1. Keep saying the result is a lower bound (ADR-0043).
2. Read the NVD: one request every 6 s without a key.
3. Read Alpine's security tracker, per source package: curl 32, OpenSSL 63
   with `secdb`.
4. Ask OSV about the upstream repository at the upstream version: curl 54,
   OpenSSL 65 with `secdb`, for the packages with a known repository.

And for a CVE they name that Alpine has not judged: report it apart as
unverified, or as affected with no fix, as an open CVE of Debian is.

## Decision

Options 3 and 4 together: curl 54, OpenSSL 70. Such a CVE is **affected**, with
no fixed version and a `vendor_state` that says it comes from upstream data.
`secdb` has the last word: fixed at or below the installed build, or listed
under version `0` (not affected), and it is not reported.

This narrows the rule that unknown status is never counted as affected: here
the version is in the affected range and no fix is published, which the user
acts on as on any open CVE.

## Consequences

- Source package names go to `security.alpinelinux.org`, and the upstream
  repository and version of known packages to OSV.
  `[sources.alpine_unfixed]` turns both off; the result then says it is a lower
  bound.
- A backport Alpine did not record in `secdb` shows as affected.
- The list of upstream repositories is curated and short of the whole archive;
  the other packages depend on the tracker alone.
- The source is required: without it the result is incomplete.
- Fixes `secdb` has and OSV's copy lacks are reported too.
