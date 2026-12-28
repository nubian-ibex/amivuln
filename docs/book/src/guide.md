# User guide

## Checking packages

```bash
amivuln nginx                 # installed package by name
amivuln /usr/sbin/nginx       # the package that owns this file
amivuln openssl@3.5.1-1       # a specific version, without reading the host
amivuln pkg:rpm/fedora/nginx@1.26.2-1.fc44?arch=x86_64   # a package URL
amivuln --all                 # every installed package
```

`--file PATH`, `--package NAME[@VERSION]` and `--purl PURL` are explicit forms
of the same targets and can be repeated. When a name is ambiguous (for
example several kernel versions installed) amivuln fails with exit code 3 and
tells you which selector to use. It never guesses.

## Reading the result

The summary prints, per package, the number of affected findings by
severity, how many are in the CISA KEV catalog, the highest EPSS score, and
the fixed version with the command you would run to apply it. amivuln never
runs that command.

Findings the distribution could not confirm are listed apart as *unverified*
and are not counted with the affected ones. `--strict` makes them count for
`--fail-on`.

The last lines list every source that was consulted, its status
(`ok`, `stale`, `failed`, `skipped`), its age, and whether the result is
complete. A required source that failed makes the result **incomplete**: the
output says so loudly and the exit code is 2, so an outage can never look like
a clean scan. An input that could not be checked (a package that does not
resolve, a container that cannot be exported, an empty list) is listed as
`unresolved`, makes the result incomplete too, and exits 3.

A distribution release past its support fails its source the same way, with the
release and the date in the detail, because newer security fixes may be missing
from the data. The findings are still listed. Upgrade the release; the dates are
in [Data sources](sources.md#releases-past-their-support). Turning
`sources.distro.required` or `policy.fail_on_incomplete` off accepts it, and
accepts a real outage too.

A distribution release past its support fails its source the same way, with the
release and the date in the detail, because newer security fixes may be missing
from the data. The findings are still listed. Upgrade the release; the dates are
in [Data sources](sources.md#releases-past-their-support). Turning
`sources.distro.required` or `policy.fail_on_incomplete` off accepts it, and
accepts a real outage too.

## Severity

The severity is the one the data states, the distribution's own first:
Ubuntu's priority, Debian's urgency for the source package, the rating a Rocky
Linux or AlmaLinux advisory opens with, Red Hat's classification, and the
textual severity of a language advisory. When a distribution advisory states no rating, its CVSS 3
vector is rated (the distribution's vector before NVD's).

An advisory with no CVSS 3 vector is rated from its CVSS 4.0 vector, when it
has one. Only the base metrics are read, as for version 3: an advisory whose
vector also says that no exploit is known (`E:U`) can read higher here than the
score published with it. Such a rating never replaces one that another
advisory of the same CVE gives, nor Ubuntu's priority described below.

An Ubuntu security notice (`USN-*`) states no priority, and OSV answers with it
alone when the CVE's own record has no entry for the release. For a CVE no
matched advisory rates, or rates only by a CVSS 4.0 vector, amivuln reads the
priority from that record (`UBUNTU-CVE-*`), one document per CVE, cached like
any advisory. A notice covers several releases and lists the CVEs of all of
them, so when the record lists Ubuntu packages but not this source package on
this release, the CVE is shown as unverified, not as affected (ADR-0042). A
record that cannot be
read makes the result incomplete, so offline use needs a cache or offline
database built by a version that reads it.

Some advisories carry neither, openSUSE's among them. Those findings are
`unknown` in the JSON. The text and Markdown summaries count them apart, as
`UNKNOWN`, when there is any. The JSON `summary.low` of a target and the one of
the webhook notification keep counting them, with `summary.unknown` saying how
many of those they are, and the host score weighs them as low. No `--fail-on`
severity level can judge them: the run says so on stderr (`-q` silences it).
Use `--fail-on kev` or `--fail-on-epss` where that matters.

## Use in CI

```bash
amivuln --all --fail-on high           # fail the job on HIGH or worse
amivuln --all --fail-on kev            # fail only on actively exploited CVEs
amivuln --all --fail-on-epss 0.5       # fail on high exploitation probability
amivuln --all -f json > amivuln.json   # keep a machine-readable record
```

To check a version for another distribution, for example a Fedora package in a
Debian-based runner, pass `--distro fedora:44` or `--distro arch` together
with `name@version`. Only the ecosystem, package name and version are sent over
the network.

## Offline and caching

Responses are cached in `$XDG_CACHE_HOME/amivuln/cache.sqlite` (default
`~/.cache/amivuln`). A response younger than `cache_ttl` (6 h) is used without
asking the network; when the network fails, one up to `stale_max_age` (72 h)
old is used and reported as `stale`. `--offline` never touches the network and
fails closed (exit 2) when the cache has nothing usable. `amivuln cache info`
and `amivuln cache clear` manage the cache; `--no-cache` skips the disk cache.

## Configuration

`amivuln config init` writes a commented default file; `amivuln config show`
prints the effective configuration and `amivuln config validate` checks it.
Unknown keys are rejected so typos do not pass silently.

## Language

The text a person reads (the summary and detail output, `pending`, `cve`,
`restart`, the `--help` text, and the errors and warnings about options, input
files and configuration values) follows the locale: the first of
`LC_ALL`, `LC_MESSAGES` and `LANG` that is set, as for any command line tool.
English and Brazilian Portuguese (`pt`) exist; anything else, including `C`,
is English. For one run: `LC_ALL=pt_BR.UTF-8 amivuln --all`.

The JSON, SARIF, CSV, Markdown, Prometheus, CycloneDX and OpenVEX output stay
in English whatever the locale, because other programs read them. Three things
are still English: the messages clap prints for a mistyped command line (an
unknown option, a missing value), the parser errors of the configuration file
(they quote the TOML parser), and the messages of the libraries the tool is
built from, which also quote the operating system. Option names, severity
names, `KEV` and `EPSS` are not translated.
The translation was written by the project's assistant and has not been
reviewed by a native speaker; a correction is a pull request on one text file
(see CONTRIBUTING).

## The running kernel

Several kernels are installed side by side on most hosts and one runs, so
`amivuln kernel-core` fails as ambiguous. `amivuln --kernel` checks the package
that owns the image of the kernel that is running (the release in
`/proc/sys/kernel/osrelease`), whatever else is installed:

```text
$ amivuln --kernel
kernel-core 7.2.15-200.fc44 (Fedora 44)  <- --kernel 7.2.15-200.fc44.x86_64
  CRITICAL 0   HIGH 0   MEDIUM 1   LOW 0   KEV 0
  Fixed in: 7.3.3-200.fc44  (dnf upgrade kernel-core)
```

On Gentoo, where genkernel and hand-built kernels leave an image in `/boot` that
no package records, the package that installed the source tree of that release is
checked instead (`/lib/modules/RELEASE/build` or `source`, then
`/usr/src/linux-RELEASE`). The GLSAs cover no kernel, so the answer there names
the package and is incomplete (exit 2, ADR-0031); a kernel no package installed
is unresolved (exit 3).

It is judged by the distribution's data like any package: an upstream version
is never matched against the kernel's own CVE records, because a distribution
kernel carries fixes the version number does not show. `--all` still judges
every installed kernel, and says which one runs: the package that owns the
running kernel's image is marked `[running kernel]` in the text output, has
`package.running_kernel: true` in the JSON (present only on that package, an
additive field of schema version 1) and the property `amivuln:running_kernel`
in the CycloneDX component. When the running kernel cannot be identified,
nothing is marked. Live patches (kpatch, livepatch) are not known to amivuln:
it reports what the package version says. See ADR-0015.

## Explaining a finding

`amivuln --explain -f detail` adds, under each finding, the sentences that say
why it is reported:

```text
CVE-2026-111253  UNKNOWN  fix: 5.4.7.0-1.fc44  EPSS 0.00
      why: dnf5 5.4.6.0-1.fc44 is older than 5.4.7.0-1.fc44, the build that fixes this CVE in the distribution's data. Installing 5.4.7.0-1.fc44 or later closes it.
      why: FIRST EPSS puts the chance it is exploited in the next 30 days at 0%, above 3% of scored CVEs.
```

It is off by default, applies to the detail output only (the machine formats are
identical with and without it), and follows the language of the locale.

No language model writes it. Each sentence is a template filled from a field the
run already holds (the installed version, the fixed version, the state the
distribution's data gave, how the package was identified, CISA KEV, EPSS, a
vendor mitigation), so the same finding always gives the same text and every
sentence can be traced to its source. Nothing is sent anywhere. What it does not
do: it does not reason about whether the vulnerable code is reachable on this
host, and it does not summarise the CVE (the description is not stored). A
version banner match and a file-embedded package say so, because they are weaker
evidence.

## Mitigations

`amivuln --mitigations` also shows, for each CVE that still affects the host,
what Red Hat says can be done while the fix is not installed: disable a module,
change a setting, run a script. It is Red Hat's own text, read from its public
security data (`access.redhat.com/hydra/rest/securitydata/cve/<id>.json`), and
shown as such:

```text
CVE-2024-6387  HIGH  fix: 1:9.6p1-3.fc40.3
      mitigation (Red Hat, not checked on this host): ... set LoginGraceTime to 0 ...
```

It is **off by default** because it sends the id of every open CVE to
`access.redhat.com`; `--mitigations` turns it on for one run, and
`[sources.mitigations] enabled = true` for every run. Naming only `url` in that
table does not turn it on. Answers are kept for a week.

- The text is written for Red Hat's own products. amivuln does not check that it
  applies to this host or that the setting is in effect, and the line says so.
- Red Hat fills the field for most CVEs to say there is nothing to do ("Mitigation
  for this issue is either not available or ... criteria"). That is the absence
  of a mitigation and is left out: on a Debian container 30 of 94 CVEs had a
  real one.
- It appears as the `mitigation` object of a finding in the JSON (only when
  present), as `workaround` in the CycloneDX document and in the detail output.
- A lookup that fails is named in the `redhat-cve` source (and with
  `required = true` the result is incomplete); it is never read as "no
  mitigation exists". At most 400 CVEs are looked up per run.
## Flatpak runtimes

`amivuln --flatpak` also checks the components of the installed Flatpak
runtimes (the system installation and the user's; `FLATPAK_SYSTEM_DIR` and
`FLATPAK_USER_DIR` are honored). Nothing is run: each runtime's
`manifest.json` is read. The runtimes built on freedesktop-sdk (Platform,
Sdk, GNOME, KDE) list every component with its upstream version, and an `x-cpe`
block with the NVD product name, the CVEs the build already patched
(`patches`) and the ones its maintainers decided do not apply (`ignored`).

There is no distribution fix status for these components, so the CVEs come
from the NVD, asked for each component's upstream version, and the builder's
statements decide the rest the way a distribution's data does: a patched CVE is
settled and a ignored one is "not affected", neither is a finding. What is left
names no fixed version, because the fix is a newer runtime (`flatpak update`).
A component is named `runtime/branch/component`.

Know what this does not tell you:

- A CVE the build patched but did not list in `patches` shows up as open. The
  zlib in the 25.08 runtime is listed for CVE-2026-22184, which is in a tool
  (`untgz`) the runtime does not build, and the manifest does not say so.
- The NVD is slow and rate limited: 5 requests in 30 seconds without an API key
  and 50 with one. An installation has hundreds of distinct components, so a
  first run takes an hour or more without a key and several minutes with one
  (`[sources.nvd] api_key_file`). Answers are kept for a day and used for a
  week when the NVD cannot be reached, so later runs are quick.
- A component the NVD could not answer for (a failed request, a rate limit, a
  cut list) is named in the source's detail, the source is `failed`, and with
  `required = true` the result is incomplete (exit 2). It is never read as
  "no CVEs".
- Runtimes without a `manifest.json` (extensions for locales, GL drivers and
  codecs) are counted in one `unresolved` entry. The applications themselves
  are not read: they bundle their own libraries and carry no such manifest.

## SBOM and VEX

`amivuln --all -f cyclonedx` writes a CycloneDX 1.6 document: every installed
package is a component, with its purl and how it was identified
(`amivuln:provenance`), and every finding is a vulnerability with its analysis.
`amivuln --all -f openvex` writes an OpenVEX 0.2.0 document with one statement
per package and CVE. Both are for `check`; `pending`, `cve` and `restart` refuse
them.

The state comes from the distribution's own data:

- affected, with the version that fixes it when one is published: `exploitable`
  in CycloneDX, `affected` in OpenVEX;
- fixed at or before the installed version, which includes fixes a distribution
  backported: `resolved` and `fixed`;
- declared not affected, by the distribution or by a VEX file you passed with
  `--vex`: `not_affected` in both, with the reason;
- not verifiable (no distribution statement, or versions that cannot be
  compared): `in_triage` and `under_investigation`.

Which of these appear depends on what the source lists. Fedora's `updateinfo`
and the Arch Security Tracker list what they fixed, so fixed CVEs show up
there. OSV is asked about the installed version, so on Debian, Ubuntu, Alpine
and Red Hat hosts the documents list the open issues, not the ones already
closed.

The statements are this tool's assessment of this host, not an attestation
by the distribution. A run that was incomplete is marked
`amivuln:complete = false` in the CycloneDX metadata, and a package amivuln
could not resolve is counted in `amivuln:unresolved`; the exit code is 2 for a
failed source and 3 for an unresolved input. SARIF, CSV and OpenVEX carry no
such mark: read the exit code. The output is deterministic: components and statements are sorted by
purl, and nothing random (no serial number) is added. The tests validate both
documents against the official schemas.

## Prometheus and the node_exporter textfile collector

`amivuln --all -f prometheus` writes text metrics: `amivuln_findings{severity,kev}`,
`amivuln_unverified_findings`, `amivuln_source_up{source}`,
`amivuln_source_age_seconds{source}`, `amivuln_run_complete` and
`amivuln_last_run_timestamp_seconds`. Labels come from fixed vocabularies, so
no package name, hostname or path reaches the metrics store. Write the output
to a `.prom` file in the textfile directory through a temporary file and a
rename so the collector never reads a partial file.

## Running on a timer

`contrib/systemd/amivuln.service` and `amivuln.timer` scan the host every six
hours and write `amivuln.prom` for the textfile collector, through `--output`
so the file is replaced atomically. The service runs as a dynamic user with no
capabilities, a read-only file system and a system call filter;
`systemd-analyze security amivuln.service` reports an exposure of 1.2.

```bash
sudo install -m 0644 contrib/systemd/amivuln.{service,timer} /etc/systemd/system/
sudo systemctl enable --now amivuln.timer
```

Adjust `ExecStart` and `ReadWritePaths` when the textfile directory differs.
Exit codes 1 (policy), 2 (incomplete) and 3 (unresolved) still write a valid
file, so the unit only fails on a usage or internal error. Alert on
`amivuln_run_complete == 0`: it covers both a failed source and an input that
could not be checked.

## Behind a proxy or a corporate CA

Set the `[network]` table in the configuration file:

```toml
[network]
proxy = "http://proxy.corp.example:3128"   # default: HTTPS_PROXY and NO_PROXY
ca_file = "/etc/pki/ca-trust/source/anchors/corp.pem"
user_agent_suffix = "team-sre"
```

`ca_file` adds trusted roots to the built-in ones (PEM, at most 1 MiB).
`user_agent_suffix` is appended to the `User-Agent` and is the only
host-specific text that can leave the machine, only when you set it. To use an
internal mirror instead, set `sources.<name>.url`.

A proxy or source URL may carry credentials. amivuln sends them to that server
and hides them, with any query, wherever it shows the URL, `config show`
included; of a webhook it shows the host alone. A secret written in the path of
a proxy or source URL is not recognized as one, so keep it out of there.

## For AI agents: the MCP server

`amivuln mcp` speaks the Model Context Protocol over stdio (newline-delimited
JSON-RPC 2.0, protocol revisions 2025-06-18, 2025-03-26 and 2024-11-05). Register
it in a client such as:

```json
{ "mcpServers": { "amivuln": { "command": "amivuln", "args": ["mcp"] } } }
```

The tools are read-only and each one runs a fixed command line with `-f json`;
the result is the same versioned report the command line prints.

- `check_target`: `targets` (1 to 20 package names, `name@version` or `pkg:` URLs) and an optional `distro`.
- `check_cve`: `id` such as `CVE-2024-6387`; scans every installed package.
- `pending_updates`, `needs_restart` and `list_services`: no arguments.

There is no shell, no file path input and no way to pass options: a target that
starts with `-` or holds control characters is refused. The server updates the
local cache like any other run; pass `--offline` or `--no-cache` to
`amivuln mcp` to restrict that. Always read `complete`, `sources` and
`unresolved` in a result before treating an empty list as clean. The server
takes `--config`, `--offline` and `--no-cache`; an input such as `--container`
or `--distro` given to it is refused, because no tool would read it.

## Checking an SBOM

`amivuln --sbom bom.cdx.json --distro fedora:44 --fail-on high` reads a
CycloneDX JSON document (any 1.x), checks every component whose purl is an
`rpm`, `deb`, `apk` or `alpm` package and leaves the host alone. A purl whose
namespace disagrees with `--distro` is an error, and so is one whose `distro`
qualifier names another release (see [The release a purl
states](#the-release-a-purl-states)). Components that are not OS
packages (npm, PyPI, Maven and so on) are not dropped silently: they appear as
`unresolved` entries, one per purl type with a count, the result is incomplete
and the run exits with 3. `cve` then answers `unknown`, never `not affected`.
To gate only on OS packages, filter the SBOM first, for example with
`jq '.components |= map(select(.purl // "" | startswith("pkg:rpm/")))'`.

Several distributions file advisories under the **source** package, so the
source matters: `libssl3` is built from `openssl`. amivuln reads it from the
purl's `upstream` qualifier (as Syft writes it) or from the
`aquasecurity:trivy:SrcName` property (Trivy). On Debian and Ubuntu the
source's version counts too, since it may differ from the binary's: write it as
`upstream=name@version`. Without a source, on Debian, Ubuntu,
Alpine and openSUSE, a name OSV holds no advisory under makes the result
incomplete (exit 2), because it may be a binary's name; on Rocky Linux every
package without a source does, and so does a subpackage whose source is named
without its release (write `upstream` as the source rpm's file name). The same
applies to `name@version`, which cannot name a source: give the source
package's name there, write the package
as a purl (see [Package lists](#package-lists)), or check an SBOM or the
container itself. A package that never had an advisory, given without its
source, is reported the same way (ADR-0019).

On RHEL, Rocky Linux and AlmaLinux, a package of a module stream (a version
with `.module`) also needs its stream, because Red Hat lists the unfixed CVEs by
stream and, for RHEL, the stream decides which fixes apply. A host, a container
and an SBOM from Syft or Trivy carry it, as does the `modularitylabel` qualifier
of a purl; `name@version` cannot, so such a package makes the result incomplete
(exit 2, ADR-0020, ADR-0023).

## Package lists

`amivuln --packages-from list.txt --distro D` checks a list exported from
another host. Each line is a `name@version` or a purl; blank lines and lines
that start with `#` are ignored. A purl line also states the source package and
the module stream, so the result matches reading the host itself. On Debian,
or on Ubuntu with `pkg:deb/ubuntu`:

```bash
dpkg-query -W -f 'pkg:deb/debian/${Package}@${Version}?upstream=${source:Package}@${source:Version} ${db:Status-Status}\n' |
    sed -n 's/ installed$//p' > list.txt
```

On Rocky Linux, with `pkg:rpm/almalinux` or `pkg:rpm/redhat` on the others:

```bash
rpm -qa --qf 'pkg:rpm/rocky/%{NAME}@%{VERSION}-%{RELEASE}?epoch=%{EPOCHNUM}&upstream=%{SOURCERPM}&modularitylabel=%{MODULARITYLABEL}\n' > list.txt
```

### The release a purl states

Syft and Trivy write the release of the scanned system on every purl
(`distro=debian-12.0`, `distro=redhat-9.6`, `distro=3.20.10`). amivuln compares
it with the release the package would be judged as, which is `--distro` or,
without it, the host's:

- Another distribution or release is refused, for a list or an SBOM as a whole
  (exit 64) and for a purl given as a target as unresolved (exit 3). The major
  release is compared on Debian, Fedora, RHEL, Rocky Linux and AlmaLinux, with
  the minor too on RHEL 10 and later when `--distro` names one; major and minor
  on Ubuntu, Alpine and openSUSE Leap. Arch Linux, Gentoo and openSUSE
  Tumbleweed are rolling. Codenames (`bookworm`, `jammy`) are read.
- A value that names no release to compare with (`distro=debian`, which Syft
  writes on Debian testing and unstable, `forky/sid`, `fedora-rawhide`) is
  judged as asked and listed as an `unresolved` entry (exit 3), because nothing
  confirms the release.
- A purl without the qualifier states nothing, and is judged as asked. So are
  `name@version` lines and the documents amivuln itself writes: pass the
  `--distro` of the system they come from.

## Resilient networks

Sources can have mirrors. A source that fails on its primary endpoint is asked
again on each mirror in `fallback`, in the order written, before it counts as
failed. Every failing call is retried with exponential backoff and jitter
(`retries`, default 2, at most 10); a `Retry-After` the server sends is honored
inside the retry budget. An endpoint that fails repeatedly trips a per-endpoint
circuit breaker and is skipped until the cooldown ends (`cooldown`, 30 s by
default), when a single request tries it again, so a dead mirror does not stall
the scan. A slow host can be slowed down deliberately with `min_interval`, which
spaces requests to the same host (for example `"100ms"`).

`[general] timeout` (default `10s`) limits each request, and how long
connecting takes. The OSV query (`/v1/querybatch`) waits at least 45 s for its
answer, because OSV works up to about 20 s on one source package: Ubuntu's
`linux` takes about that long. A longer `timeout` applies to the query too; a
shorter one does not shorten that wait. A query that gets no answer in time is
repeated once at most (not at all with `retries = 0`), and the questions that
check how complete the answers are get asked of the cache alone. The advisories
named by the answers that did come are still fetched. Where an answer is
missing, the cache or the offline database stands in, and without them the
source is incomplete. OSV queries have a circuit breaker of their own, so
failing queries never keep an advisory from being fetched. With the defaults, an
endpoint that connects and stays silent is given up on after about 90 s, and one
that does not connect after about 30 s.

The fallback order is: primary endpoint, then mirrors, then the cache, then
the installed offline database (see the offline database section), then failure. `sources` in
every output says which of them answered, their age, and whether the result is
complete.

## Webhook notifications

A `[notify]` section sends a compact summary after a `check` run: host facts,
completeness, score, totals, finding ids. It is opt-in and carries nothing
beyond what the JSON report already states.

```toml
[notify]
webhook = "https://ntfy.sh/example-topic"   # any endpoint that accepts a POST
bearer_file = "/etc/amivuln/notify-token"   # optional; sent as Authorization: Bearer
on = "violation"                            # violation (default) | incomplete | always
```

A failed delivery prints a warning and never changes the exit code: the policy
decision was made from the scan, not from the notification.


## The offline database

`amivuln db` moves advisory data between hosts that may reach the network and
hosts that may not. The archive is a `tar.zst` holding the SQLite cache and a
manifest with a SHA-256 of the database; `--key` and `--sig` add a minisign
signature over the manifest.

```bash
amivuln --all -f json            # warm the cache (needs the network once)
amivuln db build --archive db.tar.zst
amivuln db verify db.tar.zst --key amivuln.pub --sig db.tar.zst.minisig
amivuln db pull db.tar.zst       # verify and install for this user
amivuln db info db.tar.zst
```

`db pull` installs under `$XDG_DATA_HOME/amivuln/offline` and refuses an
archive older than the installed one (anti-rollback); `--force` overrides.
Once installed, a run with `--offline` answers from it and reports those
sources as `stale`, so an air-gapped host produces the same report shapes with
exit codes that still respect `--fail-on`. `amivuln db verify` exits 65 when
an archive is tampered; a regressive `db pull` also exits 65.

Neither the cache keys nor the database hold the credentials or the query of a
source URL. Versions up to 1.3.1 wrote them there: build such a database again
with a newer version, and replace the secrets of any that was handed on.
`amivuln cache clear` removes them from the cache.

Signing is deliberately not built in: generate the project key with the
`minisign` tool and sign outside amivuln
(`minisign -S -s key.sec -m manifest.json -x db.tar.zst.minisig`), so the
secret key never runs through this binary.

## Image-based hosts

On MicroOS, and on Fedora started by `ostree` (CoreOS, Silverblue and the other
atomic editions), a package cannot be updated on its own, so the text output
shows `transactional-update dup` or `rpm-ostree upgrade` instead. It does so
only when the host itself is read, never for a container, an SBOM or a list.

## Files no package owns

A path target that the package manager does not know (a binary copied into a
container, vendored software) is identified by its own systemd
`.note.package` when it has one. The package, version and packaging system
come from the file, and the report marks the package with the provenance
`embedded_note`. A note for another packaging system than the host's (a `deb`
note on an RPM host) is refused as unresolved instead of guessed, and the file
is never executed.

## Go and Rust programs nothing owns

**Known defect:** this does not work with the binaries Go and cargo-auditable
write today; the file is reported as unresolved (`bench/README.md`,
2026-12-28). What follows is the intended behaviour.

When a path target is not owned by a package and has no package note, amivuln
reads the Go modules (build information) or Rust crates (cargo-auditable data)
the program declares and asks OSV about each exact version. Findings show the
lowest fixed version above the installed one, and `update_hint` says the program
has to be rebuilt, because no package manager can update a statically linked
dependency. Files that a package owns are deliberately not expanded this way:
a distribution backports fixes into vendored code without changing versions, so
the module versions of an owned binary would produce false positives.

The OSV endpoint for this pass is `[sources.osv]` (required by default: a
failed pass leaves those modules unjudged, which must not look clean).
Textual severity comes from the advisory when it states one (GitHub advisories
do; RUSTSEC entries do not and report `unknown`).

## The project minisign key

`contrib/offline-db/amivuln.pub` is the project minisign public key. It is
also what the nightly workflow uses to verify the database before it is
published on the release. The project's private key lives only in the
repository secrets (`MINISIGN_SECRET_KEY` plus `MINISIGN_PASSWORD`) and never
on a developer machine, so a compromised mirror cannot fake freshness or
replay an old database past the anti-rollback timestamp.


## Scanning a container

`amivuln --container ID` checks the packages installed inside a container.
The runtime (podman, then docker) is invoked only to export the rootfs,
which never executes anything inside the container. CentOS Stream
(`ID=centos`) is not a supported image and is refused (exit 64). The container's own
`os-release` decides the ecosystem, so the host distribution never leaks
into the answer: a Fedora image is judged by the advisories of its own
release, also on a Fedora host of another one. The packages are judged by the
matching source (OSV
for Debian, Ubuntu, Rocky, `AlmaLinux`, Red Hat Enterprise Linux (UBI included). The rpm database of a
Fedora-family container is read by amivuln itself when it is sqlite (Fedora 36 and
later, RHEL 9 and later and their rebuilds: ADR-0037) or Berkeley DB (RHEL 8 and
its rebuilds: ADR-0038), so a host without `rpm` (Flatcar, for example) can scan
it. Another format (`ndb`, which openSUSE uses) is read only by `rpm`, and such
a container is left unresolved (exit 3) on a host without it: run amivuln from a
host that has it, or scan the container from inside another container of the
same family. A host that is not a supported
distribution (Flatcar) needs no `--distro` when the inputs are containers alone:
each says what it is, and the first stands for the host in the report. Findings
are labeled with the container id, for example `web:nginx`.

```bash
amivuln --container web --container db --fail-on high
```

Alpine containers are judged by OSV (`Alpine:v3.20` for release 3.20). The
installed database names each subpackage's origin, and OSV keys Alpine
advisories by origin, so `libcrypto3` is asked about as `openssl`. Edge and
alpha images have no OSV release and are refused. Versions follow the
`apk` ordering (`1.0_rc1` before `1.0`, `-r1` after `-r0`).

## Version banners in binaries

When nothing else identifies a binary (no package owner, no package note,
no Go or Rust metadata), amivuln scans for the version banners a curated set
of C products prints: OpenSSL, curl, zlib, SQLite, nginx and others. A hit
becomes a target with the upstream version as printed, marked
`string_heuristic` in every format.

This is a **low-confidence** signal: the distribution may have backported
fixes without changing the embedded banner. The verdict is real, but the
user should verify it against the distribution's changelog.

### The sandboxed version probe

With `exec_version_probe = true` in `[general]`, amivuln also runs
`<file> --version` for files nothing else identifies and reads the banners
from what it prints. This is the only place amivuln executes a target, so it
is off by default and runs in a sandbox that is applied before `exec`:

- no file-system writes (Landlock), and reads limited to the system library
  directories and the target's own directory;
- no sockets and no access to other processes (seccomp);
- `no_new_privs`, a drop to `nobody` when started as root, 2 s of CPU time,
  no file growth, no core dumps, 64 open files;
- 2 s of wall-clock time and 64 KiB of output per stream.

When the kernel cannot enforce the sandbox (no Landlock, or an architecture
other than x86_64 and aarch64) the run reports an error for that file. It
never runs the target unconfined. The seccomp filter is a deny list, not an
allow list: targets are arbitrary binaries whose startup syscalls cannot be
listed, and Landlock already removes the file-system side.

## NVD fallback for unowned products

The string heuristic targets (products with no distro data) are also checked
against the NVD 2.0 API by CPE name. The CPE mapping table is curated
(`nginx` maps to `f5:nginx`, `curl` to `haxx:curl`); a product the table does
not cover is skipped. The source is optional (`sources.nvd.required = false`
by default), so a failure does not make the result incomplete. The optional
API key raises the rate limit from 5 to 50 requests per 30 seconds. It is sent
to `services.nvd.nist.gov` alone: when `url` names another address, a mirror
included, the key is not sent, and a `--flatpak` run says so.

```toml
[sources.nvd]
enabled = true
required = false
# api_key_file = "/etc/amivuln/nvd-api-key"
```

NVD findings carry the CVSS severity from the most recent metric version
available, and the verdict is `affected` with no fix version: NVD is a CVE
catalogue, not a distribution fix source.
