# ADR-0036: On AlmaLinux the stream of a module fix is read from its errata

- Status: Accepted (2026-12-09)
- Date: 2026-12-09
- Supersedes: ADR-0021 for AlmaLinux 8 and 9, which is now in force for neither
  rebuild
- Related: ADR-0023, ADR-0035

## Context

AlmaLinux builds its modules itself, like Rocky Linux, so ADR-0021 judged them
by the product's major version, which fails when streams share one (ADR-0035
has the measurement for Rocky Linux).

## What was measured (2026-12-09)

`errata.almalinux.org/9/errata.json` is one file of 2,277 advisories, 35 MB
decoded (gzip on the wire, 1.6 s). 154 advisories are of modules, and each
names the module and stream (`pkglist.module`) beside the packages, whose
release carries the build id (`3.module_el9.2.0+44+f932b372.1.alma.1`: the
`_el` spelling, not Red Hat's `+el`). The 8,304 module packages have 189 build
ids; 6 belong to two streams, all builds shared by streams of one module
(`nodejs-packaging`-like), which the any-stream rule of ADR-0023 already
handles. There is no per-advisory document (404).

A real case: an `nginx:1.22` package of AlmaLinux 9 reads 32 findings by the
major version, and 14 affected plus 18 unverified by the streams.

## Decision

- For each release (8 or 9) with an AlmaLinux module package in the run, the
  errata file is downloaded, reduced to `(build id, module:stream)` and kept in
  the cache under its own key (748 KB instead of 35 MB), so the file is read
  again only when the cache expires. An older copy or the offline database
  stands in when the download fails (status `stale`).
- The build id is read from `.module_el` as well as `.module+el`
  (`module_build_id`); the test that pinned the old limitation now states the
  new reading.
- The rule is ADR-0023's: a module fix judges a package only if its build id
  belongs to the package's stream; a build the data does not name cannot judge,
  and a CVE left with none is unverified.
- The source is `alma-errata`, configured as `sources.alma_modules` (`enabled`,
  `required`, `url`), required by default; a failure makes the result
  incomplete and the module fixes unverified. Disabled, AlmaLinux falls back to
  the major version, and the report says so. AlmaLinux 10 has no modules and
  stays never complete (ADR-0024).
- Nothing about the host is sent.

## Consequences

- The first scan of an AlmaLinux host with module packages downloads 35 MB
  (18 s here, 86 MB of memory); the next ones read the reduced index.
- The errata file grows with time: the limit is 256 MB.
- Additive: the schema's source ids and the configuration keys gain
  `alma-errata` and `alma_modules`.
