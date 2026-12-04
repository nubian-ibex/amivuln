# Reference

## Commands

- `amivuln [OPTIONS] TARGET...` is a shortcut for `amivuln check`.
- `amivuln check [TARGET...] [--all]`
- `amivuln cve CVE-ID...`: is this host affected? Exit 1 when it is.
- `amivuln pending`: the updates that close the most risk, ranked.
- `amivuln services`: check the package behind every running systemd service.
- `amivuln restart`: processes that still run files an update replaced. Exit 1 when a restart is needed, 3 when none was found but not every process could be inspected (run it as root).
- `amivuln config show | init [--path FILE] | validate`
- `amivuln cache info | clear`
- `amivuln completions bash|zsh|fish|elvish|powershell`
- `amivuln db build|pull|verify|info`: the offline advisory database (see the user guide)
- `amivuln tui`: a full-screen view with filters (build with `--features tui`)
- `amivuln mcp`: a read-only Model Context Protocol server on stdio (see the user guide)
- `amivuln version [--json]`

## Options

- `-f, --format`: `summary`, `detail`, `json`, `sarif`, `markdown`, `csv`, `prometheus`, `cyclonedx` or `openvex`
- `[general] timeout = "10s"`: limit of each request and of connecting; an OSV query waits at least 45 s for its answer (see Resilient networks in the guide)
- `[network] retries = 2`: retry attempts per failing call; `cooldown = "30s"`: breaker pause; `min_interval`: optional per-host spacing
- `--output FILE`: write the result to FILE instead of stdout; the file is replaced atomically through a rename
- `--fail-on`: `none`, `low`, `medium`, `high`, `critical` or `kev`
- `--fail-on-epss SCORE`: exit 1 when an affected finding reaches this EPSS score
- `--strict`: unverified findings count for `--fail-on`
- `--offline`, `--no-cache`: network and cache behavior
- `--config FILE`: use this configuration file only
- `--color auto|always|never`: `NO_COLOR` is honored
- `--distro fedora:NN|arch|debian:NN|ubuntu:NN.NN|alpine:N.NN|opensuse:NN.N|opensuse:tumbleweed|gentoo|rhel:N[.M]|rocky:N|alma:N`: treat the host as this distribution
- `--baseline FILE`: a previous `-f json` report; only findings absent from it violate `--fail-on`
- `--pid PID`: check the executable of a running process (repeatable); a process that is gone, unreadable or whose executable was replaced on disk is reported as unresolved
- `--sbom FILE`: check the OS packages of a CycloneDX JSON SBOM (rpm, deb, apk and alpm purls); other components are listed as unresolved, one entry per purl type. A purl whose namespace or `distro` qualifier is another distribution or release than `--distro` (or the host) is an error, in a package list too (see The release a purl states in the guide)
- `--vex FILE`: an `OpenVEX` document; a `not_affected` statement overrides the verdict and shows the author and justification
- `--kernel`: also check the kernel that is running, whatever else is installed (see the guide)
- `--explain`: under each finding of the detail output, say in plain words why it is reported (templates over the run's own data; no model, nothing sent)
- `--mitigations`: also look up the mitigation Red Hat publishes for each affected CVE (sends the CVE ids to access.redhat.com)
- `--flatpak`: also check the components of the installed Flatpak runtimes (see the guide for what it costs and what it cannot tell)
- `--container ID`: check the packages of a podman or docker container (repeatable); Alpine, Debian, Ubuntu, Fedora, openSUSE, Gentoo, Rocky, AlmaLinux and Red Hat (UBI) images are read from an exported root file system and nothing runs inside; CentOS Stream is not supported (exit 64), and a Fedora-family container needs `rpm` on the host (exit 3 without it, Flatcar for example)
- `--packages-from FILE`: check the packages listed in FILE (one `name@version` or purl per line) instead of the installed ones; on Debian, Ubuntu, Alpine and openSUSE a `name@version` name is read as the source package's, and a purl line can name the source (see Package lists in the guide). A list, an SBOM or a package database that names no package is reported as unresolved (exit 3)
- `ignore_file` (configuration): accepted findings; expired entries are errors
- `-q, --quiet`: only errors

`AMIVULN_FORMAT`, `AMIVULN_FAIL_ON`, `AMIVULN_OFFLINE`, `AMIVULN_CONFIG` and
`AMIVULN_COLOR` set the corresponding options.

## Exit codes

- 0: finished, nothing at or above `--fail-on`
- 1: finished, findings at or above `--fail-on`
- 2: incomplete: a required source was unavailable or cannot answer completely, for example for a distribution release past its support
- 3: a target or another input could not be resolved or checked
||||||| 813e089
- 2: incomplete: a required source was unavailable
- 3: a target could not be resolved

- 3: a target could not be resolved
- 64: usage or configuration error
- 70: internal error

When several apply, the precedence is 70, 64, 2, 3, 1, 0. `restart` is the
exception: it exits 1 when it found a process to restart, whatever else it could
not inspect.

An input that could not be checked (a target, a container, an empty list, a
component of an SBOM, the package database, a process) always makes the result
incomplete: `complete` is `false`, the output names the input, and every command
exits 3, except that `services` does not fail for a running service no package
owns, as long as another one was checked. `fail_on_incomplete = false` silences
exit 2 only.

`cve` and `pending` take their inputs from `--packages-from`, `--sbom`,
`--container`, `--kernel` and `--flatpak`; `restart` reads only the processes of
the host, and `mcp` takes the inputs of each tool call. A command given an input
it does not read (`--package`, `--purl`, `--file`, `--pid`, and for `restart`
and `mcp` the others too, with `--distro` for `mcp`) is a usage error.

## JSON output (schema version 1)

```json
{
  "schema_version": 1,
  "tool": {"name": "amivuln", "version": "0.1.0"},
  "generated_at": "2026-11-08T12:00:00Z",
  "host": {"os_id": "fedora", "os_version": "44", "arch": "x86_64"},
  "complete": true,
  "sources": [{"id": "fedora-updateinfo", "status": "ok", "age_s": 0, "required": true}],
  "targets": [{
    "input": "nginx",
    "package": {"name": "nginx", "version": "1:1.26.2-1.fc44", "arch": "x86_64",
                "ecosystem": "fedora", "purl": "pkg:rpm/fedora/nginx@1.26.2-1.fc44?arch=x86_64&epoch=1",
                "provenance": "package_db"},
    "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0, "kev": 0, "epss_max": 0.02, "unverified": 0},
    "findings": [{"id": "CVE-2026-0001", "severity": "high",
                  "distro_status": {"state": "affected", "fixed_in": "1:1.26.3-1.fc44"},
                  "kev": null, "epss": {"score": 0.02, "percentile": 0.6, "date": "2026-11-07"}}],
    "unverified": []
  }],
  "unresolved": []
}
```

`summary.low` counts the affected findings of low and of unknown severity.
`summary.unknown` is present only when some are unknown, and says how many of
`low` they are. It is an additive field of schema version 1.

`distro_status.vendor_state` is present only when a vendor list of unfixed CVEs (Red Hat's, on RHEL) says why there is no fix: `Affected`, `Fix deferred`, `Will not fix` or `Out of support scope`. It is an additive field of schema version 1.

The JSON Schema is published at [schema/v1.json](schema/v1.json) and is checked against the real output in CI. Findings and unverified findings are separate arrays. The host block never
contains a host name, address or user. Adding optional fields does not change
`schema_version`; removing or retyping one does.

## Configuration file

```toml
schema_version = 1
[general]
offline = false
cache_ttl = "6h"
stale_max_age = "72h"
timeout = "10s"
exec_version_probe = false
[output]
format = "summary"
color = "auto"
[policy]
fail_on = "none"
fail_on_incomplete = true
strict = false
[sources.distro]
enabled = true
required = true
# url = "https://mirror.example/fedora/linux/updates"
[sources.kev]
enabled = true
[sources.epss]
enabled = true
```
