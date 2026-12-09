# ADR-0035: On Rocky Linux the stream of a module fix is read from Rocky's advisories

- Status: Accepted (2026-12-09)
- Date: 2026-12-09
- Supersedes: ADR-0021 for Rocky Linux; it stays in force for AlmaLinux
- Related: ADR-0023

## Context

ADR-0023 reads the stream of a RHEL module fix from the build id Red Hat's
OVAL file names. Rocky Linux builds its modules itself, with build ids of its
own that no Red Hat file contains, so ADR-0021 kept guessing the stream from
the product's major version. That guess is wrong whenever streams share a major
version.

## What was measured (2026-12-09)

OSV's Rocky Linux 9 advisories of 19 module products (nodejs, nginx, php,
perl, ruby, python, postgresql, mariadb, redis, container-tools and others):
216 advisories, 105 with module builds, 10,734 module packages. Rocky's Apollo
(`/api/v3/advisories/{id}`) names `module_name` and `module_stream` for each
NEVRA, and the NEVRA carries the build id. Of 43 (module, product major)
pairs, 22 belong to more than one stream: `nginx` 1.22, 1.24 and 1.26 are all
major 1; `php` 8.1 to 8.4 are all major 8; `ruby` 3.1, 3.3 and 4.0 share 3 and
`nodejs` has up to five streams at once.

A real case: an `nginx:1.22` package of Rocky Linux 9 read 33 findings by the
major version. By the streams it reads 14 affected and 19 unverified; the 19
were fixes of the `nginx:1.24` and `1.26` streams, which cannot judge it.

## Options

1. Apollo's advisory documents: one request per advisory a module package
   needs. The same rule as ADR-0023 applies to the result.
2. The `modules.yaml` of Rocky's repositories: lists the builds of the day, not
   the history of fixes, so older advisories would be unnamed.
3. Keep the major version: wrong for 22 of 43 pairs.

## Decision

Option 1.

- For each Rocky Linux module package, every advisory (`RLSA-`, `RLBA-`) that
  names a module fix for it or its source is fetched from Apollo, once, through
  the cache (and so the offline database). The documents give `(build id,
  module:stream)`.
- A module fix judges a module package only if its build id belongs to the
  package's stream; a build no document names cannot judge, and a CVE left with
  no fix that judges is unverified (ADR-0023's rule).
- The source is `apollo`, configured as `sources.rocky_modules` (`enabled`,
  `required`, `url`), required by default. When it fails the module fixes are
  unverified and the result is incomplete. Only when it is disabled does Rocky Linux
  fall back to ADR-0021's major version, and the report says so.
- Only advisory ids are sent. Nothing about the host leaves it.
- AlmaLinux keeps ADR-0021: its errata service was not measured.

## Consequences

- Packages of streams that share a major version are judged by their own
  stream's fixes.
- A Rocky Linux scan with module packages makes one request per advisory the
  first time (hundreds of small documents at most), then reads the cache.
- The JSON schema's source ids and the configuration keys gain `apollo` and
  `rocky_modules`: additive, in schema version 1.
