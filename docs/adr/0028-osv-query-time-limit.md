# ADR-0028: An OSV query waits longer than other requests

- Status: Accepted (2026-12-05), amended the same day (a timed-out query fails alone, not on the circuit)
- Date: 2026-11-28

## Context

`general.timeout` (10 s) limited every request, OSV's `POST /v1/querybatch`
included. OSV takes longer than that for some source packages, so an Ubuntu
24.04 system with a kernel installed came out incomplete with the default
settings. The result was honest, but unusable.

## What was measured (2026-11-28, api.osv.dev, three rounds)

| `querybatch` request | queries | seconds |
| --- | --- | --- |
| Ubuntu 24.04 `linux`, installed version, 798 ids | 1 | 17.9 to 19.6 |
| every source package of that container | 94 | 17.7 to 20.4 |
| the same without `linux` | 93 | 0.8 |
| Ubuntu 22.04 `linux`, recent version | 1 | 10.9 to 17.0 |
| Ubuntu 26.04, Debian 12, Debian 13 `linux`, recent version | 1 | 4.4 to 5.6 |
| `linux` of Ubuntu 22.04, 24.04 and 26.04 together | 3 | 18.1 to 18.9 |
| installed packages of four images | 254 | 1.0 |
| 1000 queries without a kernel | 1000 | 2.4 |
| 1000 queries with five Ubuntu kernels | 1000 | 19.5 to 21.0 |
| later pages of a kernel answer | 1 | 3.1 to 4.9 |

`GET /v1/vulns/{id}` took at most 1.6 s (200 kernel advisories, eight at a
time, about 640 KB each).

A batch takes about as long as its slowest query. OSV documents that a query
returns what it has, with a page token, once it has worked 20 seconds.

## Options

1. Raise the default `general.timeout`. Every dead or silent endpoint, of every
   source, takes longer to give up on.
2. Scale the limit with the number of queries. One query alone is the slow case.
3. Send heavy packages in requests of their own. The request still takes as
   long, and the list of heavy names would age.
4. Give `querybatch` a limit of its own, and repeat less what got no answer.

## Decision

Option 4.

- One attempt of an OSV query waits `general.timeout` or 45 s, whichever is
  longer: more than twice OSV's own limit.
- Connecting is still limited by `general.timeout`, so an unreachable endpoint
  is given up on as fast as before.
- A query that connects and gets no answer in time is repeated at most once
  (`network.retries = 0`: not at all). It then fails alone: it does not count as
  a failed call on the circuit of queries. Amended on 2026-12-04 after a real
  Ubuntu run: one slow page late in the kernel's answer opened the circuit, and
  every query after it was refused, losing most of the kernel's coverage for
  latency the server could answer the next minute. A timeout on one query is not
  evidence the endpoint is down; connect failures still count as failures.
- OSV queries have a circuit of their own on their endpoint. Queries that fail
  for a reason other than a timeout never get another request refused, and the
  reverse.
- A batch that got no answer is not sent again query by query. Once that leaves
  an answer the cache and offline database cannot stand in for, no other query
  of the pass is sent. After any unanswered query, the coverage questions of the
  pass are answered from the cache alone, so the source stays incomplete where
  it holds nothing.
- The advisories named by the answers that did come are fetched.
- A 5xx, a 429 or a connection failure is retried as before.
- A request whose answer breaks off in the body is retried like one that got no
  answer (amended on 2026-12-27: on a cold Ubuntu run, the advisories lost were
  the ones whose time ran out in the body, which was never asked again). A
  webhook delivery is not: the answer says the server has the message.

The limit is not a setting. A shorter `general.timeout` does not shorten it:
`config init` writes `timeout = "10s"`, so honoring an explicit value would
leave those users incomplete.

Rejected: opening the endpoint's circuit at once on an unanswered query (the
first version of this decision). The advisories are asked for afterwards, from
the same endpoint, and were all refused: with `fail_on_incomplete = false` a run
that should have failed showed no finding and exited 0. Counting queries on the
circuit of the other requests keeps part of that: three unanswered queries would
still refuse the advisories.

## Consequences

Release binaries against local servers that leave chosen requests unanswered,
default settings unless said otherwise, 2026-11-28:

| endpoint | main | this decision |
| --- | --- | --- |
| silent to everything, two or more queries | 91.6 s | 90.2 s |
| the same, one query only | 61.1 s | 90.3 s |
| the same, `timeout = "120s"` | about 18 min (computed) | 240 s |
| does not complete the connection | 91.4 s | 30.5 s |
| silent, with a silent mirror | 91.4 s | 180.5 s |
| answers queries, no advisory | 30.8 s | 30.6 s |
| answers the first batch, then nothing | 91.8 s, no finding | 120.9 s, no finding |
| next page never answered (`timeout = "2s"`) | 6.6 s, 2 findings | 90.3 s, 2 findings |
| name question never answered (same) | 13.2 s, 2 findings | 90.3 s, 2 findings |
| both never answered (same) | 19.7 s, no finding | 90.2 s, 2 findings |

- With `timeout` below 45 s, a silent query takes about 90 s to give up on
  (45 s with `retries = 0`), longer than before below 10 s.
- A mirror waits for its own answer: the first version, and `main`, skipped it
  because every endpoint of a scheme shared one circuit.
- A single stalled request is recovered by one repetition, not two.
- An answer slower than 45 s is still lost unless `general.timeout` is raised.
