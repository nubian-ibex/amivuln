# ADR-0043: Red Hat's fixes judge AlmaLinux, and Alpine says it is a lower bound

- Status: Accepted (2026-12-27)
- Date: 2026-12-27
- Related: ADR-0024, ADR-0040

## Context

The benchmark of 2026-12-27 found two results that read complete while missing
CVEs. On `almalinux:9.5`, CVE-2025-8058 and CVE-2024-13176 have a fixed build
in Red Hat's data and no advisory for the package in AlmaLinux's errata. On
Alpine, the security database lists released fixes only, so 50 open CVEs of
curl and OpenSSL were not reported.

## Options

1. Mark both results incomplete: every Alpine and AlmaLinux run would exit 2.
2. Say in the output that each is a lower bound.
3. Read more data.

## Decision

- **AlmaLinux 8 and 9:** option 3, with data already downloaded. The fixed
  builds of Red Hat's OVAL file judge AlmaLinux as they do Rocky Linux
  (ADR-0040): only a CVE OSV does not answer for the package, below the
  earliest fix, module builds left out. AlmaLinux's own errata are not read
  again, because OSV's copy was not found to lack what they name.
- **Alpine:** option 2, because no source Alpine publishes lists open CVEs.
  The source `alpine-unfixed` is reported as `skipped`, not required, with the
  reason. The result stays complete, as RHEL 10 does.

## Consequences

- On `almalinux:9.5`, six CVEs more and no finding removed; on up to date
  `almalinux:8` and `almalinux:9`, no change. The two misses of the benchmark
  are found.
- A fix Red Hat shipped that AlmaLinux has not built yet is reported.
- With the OVAL source disabled or cached by 1.9.0 or earlier, AlmaLinux is
  judged by OSV alone.
- An Alpine result that lists nothing can still have open CVEs, and says so.
- The JSON schema's source ids gain `alpine-unfixed`: additive, in schema
  version 1.
