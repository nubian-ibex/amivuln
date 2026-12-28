# ADR-0046: A flaw a rebase brought in is unverified

- Status: Accepted (2026-12-28)
- Date: 2026-12-28
- Related: ADR-0014, ADR-0042

## Context

RHEL 9 rebased OpenSSL from 3.0 to 3.2 and then 3.5. The errata of a rebased
package list the CVEs fixed in it, including those of code that 3.0.7 or 3.2.2
do not have, and "installed is older than the fix" marks the old package as
affected. On the OpenSSL targets of the benchmark (Rocky Linux 9.3,
AlmaLinux 9.5) this was most of the false positives: 98 with a fix in 3.2.2 or
3.5.x.

## Options

1. Keep them affected: it is what the distribution's errata say, and what
   other scanners report.
2. Drop them.
3. Report them as unverified, judged by the list of affected tags of the
   CVE's record in OSV. Measured and rejected: the lists of several OpenSSL
   records leave out 3.0.x, which the project states as affected, and nine
   real CVEs of Rocky Linux 9.3 moved to unverified.
4. Report them as unverified, judged by the CVE record the project wrote
   (`cveawg.mitre.org`).

## Decision

Option 4, for Rocky Linux, AlmaLinux and RHEL, only when all of these hold:

- the fix is in another upstream version than the installed one;
- every product the record names has the source package's name as vendor and
  product (in practice OpenSSL and curl);
- its default is "unaffected", every bound can be compared, and no range
  covers the installed version;
- no VEX statement speaks of the CVE.

This narrows the rule that the distribution's patch status overrides upstream
version comparison: the errata state a fixed build, not that every older one
has the flaw. A fix backported within the same upstream version is never
touched.

## Consequences

- On the two OpenSSL targets false positives go from 34 to 2 and from 73 to
  8, and no true positive moves.
- Unverified findings do not fail `--fail-on` without `--strict`.
- A record that states its ranges wrong moves a real CVE to unverified. It is
  still shown.
- CVE ids go to `cveawg.mitre.org`; `[sources.upstream_range]` turns it off.
- One request per rebased CVE, cached. A request that fails leaves the finding
  affected.
