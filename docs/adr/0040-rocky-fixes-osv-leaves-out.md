# ADR-0040: Rocky Linux fixes that OSV leaves out

- Status: Accepted (2026-12-27)
- Date: 2026-12-27
- Related: ADR-0014, ADR-0018, ADR-0035

## Context

Rocky Linux is judged from OSV's copy of Rocky's advisories. On
`rockylinux:9.3`, ten CVEs of OpenSSL and curl that Red Hat records as fixed in
a newer package were not reported, and the result read complete
(`bench/README.md`, 2026-12-27). Rocky ships those builds; the records in OSV
do not name the CVEs.

## What was measured (2026-12-27)

- Rocky's own advisory service (Apollo) publishes `updateinfo.xml` per release,
  repository and architecture. It names only two of the ten: CVE-2024-2398 and
  CVE-2026-75803. The other eight are in no Rocky advisory.
- Red Hat's OVAL file "including unpatched", which amivuln already downloads
  for the unfixed CVEs (ADR-0014), names all ten in its `patch` definitions,
  2,592 of them for the main stream of RHEL 9 (no EUS streams).

## Options

1. Apollo alone: fixes two of the ten.
2. Red Hat's fixes alone: fixes all ten, but not a CVE Rocky fixes and names
   that Red Hat's file does not, and nothing on release 10.
3. Both, only for what OSV does not answer.

## Decision

Option 3, as the source `rocky-errata` (`sources.rocky_errata`), required by
default.

- Apollo's `updateinfo.xml` of BaseOS, AppStream and CRB, for each release and
  architecture in the run, reduced and cached.
- Red Hat's `patch` definitions, kept in the reduced form of the OVAL file, on
  Rocky 8 and 9.
- A CVE is added only to a package for which OSV gave no answer, affected or
  settled, and only when the installed build is below the earliest fix of the
  two lists. The earliest, because the lists disagree on the build (Apollo has
  `curl` 7.76.1-43.el9 where Red Hat has 29.el9_4.1) and the later one would
  flag a patched package.
- Module packages and module builds are left to ADR-0035.
- AlmaLinux is not changed: its OSV records were not found to have the gap.
- Only the release and architecture are sent.

## Consequences

- The ten CVEs are reported. On the images of the day nothing is removed or
  changed: 45 CVEs more on 9.3, one on an up to date 9 and 10, ten on 8.
- A fix Red Hat shipped that Rocky has not yet built is reported, with a fix
  version Rocky's repositories do not have yet.
- Red Hat's rebased packages flag CVEs of code the installed version lacks, as
  they do on RHEL.
- A first run downloads about 32 MB more per release and architecture, which
  the service takes some 30 s to write. A release it cannot read makes the
  result incomplete.
- An OVAL index cached by an earlier version has no fixed builds: it is read
  again, and if only that copy is available the result is incomplete.
- The JSON schema's source ids and the configuration keys gain `rocky-errata`
  and `rocky_errata`: additive, in schema version 1.
