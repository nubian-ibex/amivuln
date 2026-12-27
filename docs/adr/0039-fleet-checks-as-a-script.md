# ADR-0039: Fleet checks over SSH are a script, not a subcommand

- Status: Accepted (2026-12-27)
- Date: 2026-12-27

## Context

The roadmap asks for fleet checks: copy the static binary, run it, aggregate,
with no agent left behind. The command line of 1.x is a contract.

## Options

1. A `fleet` subcommand. The binary would start `ssh` and `scp`, need the
   user's agent and home in its cleaned environment, and own host names,
   quoting and a second report format for the life of 1.x.
2. An SSH library in the binary: a large new dependency and its own handling of
   keys and known hosts.
3. A POSIX shell script in `contrib/` over the user's `ssh`, `scp` and `jq`.

## Decision

Option 3, `contrib/fleet/amivuln-fleet`.

- Host names are limited to letters, digits and `.`, `_`, `@`, `-`, so none
  reads as an option or a path. Ports and keys belong in `ssh_config`.
- Arguments are quoted for the remote shell. `BatchMode` is on.
- Each host works in a `mktemp` directory of the login's home (`/tmp` is
  `noexec` on some systems), cache included, removed also on interrupt.
- The output of a host is accepted only as a single JSON object, and its
  standard error is stripped of control characters.
- A host with no report counts as incomplete, never as clean.
- The document names each host as the user typed it. It is made on the user's
  machine and sent nowhere, so the rule that no host-identifying data leaves a
  host towards a third party holds.

## Consequences

- No new contract and no new code in the binary.
- Hosts are checked one after another, each with a cold cache.
- A host that is not a supported distribution needs `--distro` or `--container`.
