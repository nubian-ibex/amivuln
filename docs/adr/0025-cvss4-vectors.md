# ADR-0025: CVSS 4.0 vectors rate what nothing else rates

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

Some Debian and Ubuntu records state no rating of the distribution and only a CVSS 4.0 vector, so their findings read `unknown` and no `--fail-on` severity level can judge them. A version 3 score is a formula and is computed in `amivuln-sources`. A version 4 score comes from a lookup table of 270 entries and an interpolation over it.

## Options

1. The `cvss` crate of RustSec (3.0.0, Apache-2.0 OR MIT, no dependency of its own with `default-features = false, features = ["std", "v4"]`). It holds `unwrap` and `unreachable!` calls in its scoring code, and the binary aborts on panic.
2. Port the table and the interpolation. Several hundred lines of scoring code to maintain, with the risk of a wrong score.
3. Keep reporting `unknown`.

Which metrics to score is a second choice: the whole vector, as its publisher scores it, or the base metrics alone.

## Decision

Option 1, pinned to 3.0.0.

- Version 4 is read only when the advisory states no rating and has no CVSS 3 vector, and its rating ranks behind any other rating of the same CVE. No finding that had a rating changes.
- Only the base metrics are scored, as for version 3. The threat metric can only lower the score, and moves a rating by a whole level in vectors Debian publishes (9.0 to 6.6 with `E:U`).
- Only a base vector reaches the scoring code. There are 104976 of them and a test scores every one, so no input can reach a panic there. The parser is fed hostile text in the tests.

## Consequences

- One dependency more, which `cargo vet` must cover.
- A finding can read higher than the CVSS 4.0 score its publisher states, when that score includes the threat metric.
- Compared with the reference calculator of FIRST (commit `c5b0d40`) on 2026-11-28, the crate differs by 0.1 in 522 of the 104976 base scores, from how a score halfway between two decimals is rounded. No qualitative rating differs.
