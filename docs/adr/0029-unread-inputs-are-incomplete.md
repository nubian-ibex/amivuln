# ADR-0029: An input that was not checked makes the result incomplete

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

`cve` and `pending` dropped the list of inputs that could not be resolved, so
`--container nonexistent`, an empty `--packages-from` list or an unreadable
package database ended with exit 0 and "result: complete". `check` exited 3 but
still wrote `complete: true`. `restart` exited 0 with processes it could not
read, and `restart`, `cve`, `pending`, `mcp` and `tui` accepted options they
never read, answering about the host instead.

## Options

1. `complete` stays about sources; each command only names unresolved inputs.
2. `complete` is false whenever anything asked for was not checked, with exit
   codes taken from the documented table (2 for a source, 3 for an input).
3. As 2, but exit 2 for inputs as well. This changes the documented exit 3 of
   `check`.

## Decision

Option 2.

- `complete` is false when a required source failed or any input is unresolved,
  in `check`, `cve`, `pending`, `services` and the TUI. The `cve` and `pending`
  documents gain an optional `unresolved` array, the `restart` document an
  optional `complete`; both are additive in schema version 1.
- An unresolved input exits 3 in every command. The precedence is unchanged, so
  3 wins over 1: a run with findings and an unchecked input exits 3.
- A CVE is never `not_affected` while an input is unresolved; it is `unknown`.
- `services` keeps its documented rule: a running service no package owns is not
  fatal. The result is still incomplete. A lookup that broke, an input given by
  an option, and a run in which no service was checked do exit 3.
- `restart` exits 3 when it found nothing but could not inspect every process.
  When it found a process to restart it stays 1.
- A command given an input it does not read exits 64.

## Consequences

- Scripts that read exit 0 or `complete: true` from these cases now see 3 and
  `false`. In particular `restart` without root exits 3 unless something needs a
  restart, and `amivuln_run_complete` and the `incomplete` webhook now also fire
  for unresolved inputs.
- A CycloneDX SBOM with components that are not OS packages, or without a purl,
  was already exit 3 in `check`; `cve` and `pending` now do the same, and `cve`
  cannot answer `not_affected` for it.
- SARIF, CSV and OpenVEX have no completeness mark; only the exit code tells.
- With `hidepid` mounted, `restart` without root does not see other users'
  processes at all and cannot count them.
