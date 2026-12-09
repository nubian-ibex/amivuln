# ADR-0034: Cache bodies are stored compressed

- Status: Accepted (2026-12-09)
- Date: 2026-12-09

## Context

A cold scan of one Ubuntu 24.04 kernel (`linux@6.8.0-31.31`) cached 12,721
documents and 6.5 GB, almost all of it `UBUNTU-CVE-*` records of about 520 KB
each (the largest USN advisory is 4.5 MB). The same records compress about 9
to 1. That cache filled the disk of a 21 GB test machine twice, and an offline
database built from it would have been just as large.

The time of such a run is not in the cache: SQLite wrote the whole set in
seconds in a test, and the server sends no compressed body, so the run is
bound by bandwidth (about 5 MB/s here, whatever the parallelism). Raising the
number of parallel fetches from 8 to 24 changed nothing.

## Decision

- Bodies are stored zstd-compressed (the encoder already in the tree for the
  offline archive, level `Fastest`). Bodies under 1 KiB are stored as they
  are. Reading decompresses; a stored body is compressed when it starts with
  the zstd magic, so a raw body is never taken for one.
- The schema version is 2. A version 1 file is read as it is (its bodies are
  raw) and upgraded when opened for writing; a read-only open leaves it alone.
  An amivuln that only knows version 1 refuses a version 2 file with its
  "newer schema" message, and `amivuln cache clear` fixes that.
- `cache info` reports the stored bytes.

## Consequences

- The cache of the kernel above falls from 6.5 GB to about 1 GB (measured:
  2,328 documents, 189 MB instead of 1.2 GB).
- An offline database built by this version needs this version or a later one
  to be read.
- A cold run is as slow as before: the first scan of a host with a large
  kernel advisory list stays bound by the 5 to 10 MB/s the OSV API gives.
