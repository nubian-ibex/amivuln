# ADR-0037: An sqlite rpm database is read by amivuln, not by `rpm`

- Status: Accepted (2026-12-09)
- Date: 2026-12-09

## Context

The packages of a Fedora-family container were read by running the host's
`rpm --dbpath`. A host that ships none (Flatcar) left such a container
unresolved (exit 3), though dpkg and apk containers are read in-process. Since
Fedora 36 and RHEL 9 the database is `rpmdb.sqlite`: one row per package, the
package's header in rpm's binary form.

## What was measured (2026-12-09)

A reader of the seven tags amivuln needs (epoch, name, version, release, arch,
source rpm, module label) was compared with `rpm -qa --qf` on the 2,913
packages of the development workstation: identical output, no difference, in
0.25 s. Fedora 44 and Rocky Linux 9.3 images, scanned with the released 1.7.0
(host `rpm`) and with this reader, give the same targets and findings (146 and
6; 141 and 1,119).

## Decision

- An `rpmdb.sqlite` in the exported tree is read in this process, read-only and
  immutable (no journal is created), through `rusqlite`, which the cache
  already uses. The header is parsed with every length, count and offset
  checked: the file comes from an image, so nothing in it is trusted. A tag
  with a control character, a missing name, or a type other than the expected
  one is refused.
- A database that is not sqlite (RHEL 8 and its rebuilds keep Berkeley DB, some
  images use `ndb`), or that cannot be read, falls back to the host's `rpm`, as
  before.
- The output is the same text `rpm -qa` prints, so the parsing, the module
  label and the source package work as they did.

## Consequences

- A host without `rpm` scans Fedora 36+, RHEL 9+, Rocky Linux 9 and AlmaLinux 9
  images. RHEL 8 and its rebuilds still need it.
- `amivuln-resolve` depends on `rusqlite`, a crate the project already
  depends on and has audited.
- The host's own packages are still read with `rpm`.
