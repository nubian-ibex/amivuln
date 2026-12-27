# ADR-0038: A Berkeley DB rpm database is read by amivuln, not by `rpm`

- Status: Accepted (2026-12-27)
- Date: 2026-12-27

## Context

ADR-0037 reads `rpmdb.sqlite` in-process. RHEL 8, its rebuilds and Amazon
Linux 2 keep the database as `/var/lib/rpm/Packages`, a Berkeley DB hash file,
so a host without `rpm` (Flatcar) still left those containers unresolved.

## Options

1. A Berkeley DB library: a C dependency, with a large surface for a file that
   comes out of an untrusted image.
2. A crate that reads the format: none found that is maintained and audited.
3. A reader of the subset rpm writes: hash pages that point at overflow chains.
   The header in each record is the one `rpmdb.sqlite` holds, already parsed.

## Decision

Option 3. The reader walks every hash page, takes the values (off-page chains,
and inline ones long enough to be a header) and hands them to the header parser
of ADR-0037. No bucket is walked and no key looked up.

- The file is read only when there is no `rpmdb.sqlite`.
- Every page number, offset and length is checked; a chain ends at the declared
  length; all records together may not exceed the file.
- Encrypted or checksummed databases, other page types and other item kinds are
  refused. A refused file falls back to the host's `rpm`, as before.

## What was measured (2026-12-27)

The `Packages` files of the `almalinux:8` and `rockylinux:8` images give the
same lines as `rpm -qa` run inside each image: 156 and 148 packages, no
difference.

## Consequences

- A host without `rpm` scans RHEL 8, Rocky Linux 8 and AlmaLinux 8 images.
- amivuln maintains a parser of a binary format for untrusted input.
- A big-endian database is read, though only synthetic ones were tested.
- The `ndb` format still needs the host's `rpm`.
