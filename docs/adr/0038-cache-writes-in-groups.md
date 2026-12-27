# ADR-0038: The cache writes of an OSV load are committed in groups

- Status: Accepted (2026-12-27)
- Date: 2026-12-27

## Context

A cold `pending` on an Ubuntu 26.10 desktop (1194 queries, 5554 advisories,
2 GB of JSON) took 742 and 812 s. Every `put` was a transaction of its own,
made durable before it returned, on the one thread that also drives the
downloads. Those writes added up to 140 s (25 ms each) in the second run.

Alone, with 1000 inserts of 70 KB on the same disk, per insert:

| SQLite setting | ms |
| --- | --- |
| rollback journal, `synchronous=FULL` (before) | 16 to 27 |
| rollback journal, `synchronous=NORMAL` | 14 to 19 |
| WAL, `synchronous=NORMAL` | 0.9 to 1.6 |
| rollback journal, 64 inserts to a transaction | 0.9 to 1.5 |

## Options

1. WAL with `synchronous=NORMAL`. It does not work on a database shared over a
   network file system, such as a home directory used from several hosts, and
   `db build` copies the main file, which would no longer hold everything.
2. `synchronous=OFF`. A power loss can corrupt the cache.
3. Commit in groups.

## Decision

Option 3. While the OSV data is loaded, the cache holds what it is given and
commits it 64 entries at a time, and at the end. Lookups see the held entries.
The database is locked only during a commit, never while a request is waited
for. The journal mode and the durability of each commit are unchanged.

## Consequences

- A run that is killed loses up to 63 documents, which the next one fetches
  again.
- A commit that fails loses its group from the cache, not from the run.
