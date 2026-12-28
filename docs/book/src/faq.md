# False positive FAQ

**amivuln reports an Alpine CVE with no fix that looks wrong.** Its
`vendor_state` says it comes from upstream data: Alpine has not judged it, so a
backport that `secdb` does not list still shows. Use `--vex` to record your own
judgement.

**amivuln reports a CVE my distribution already fixed.** Distribution status
overrides version comparison, so this should not happen. Open a
*false positive* issue with the output of `amivuln PACKAGE -f json` and the
link to the advisory or changelog that shows the fix.

**amivuln reports nothing but I know of a CVE.** On Fedora, Red Hat, Rocky and
AlmaLinux, amivuln only sees fixes that were published. A CVE with no update
yet is not in the data, so a result there is a lower bound. Open a *false
negative* issue if the data does have the record.

**The result says INCOMPLETE.** A required source was unreachable and there
was no cached copy within `stale_max_age`. Retry, check the network, or use a
mirror with `sources.distro.url`. The exit code is 2 on purpose. The detail of
the source says when the cause is the data itself: AlmaLinux 10 is always
incomplete, because its advisories leave binary packages out (see
[Data sources](sources.md#supported-distributions)).

**The result says a release is past its support.** Its distributor no longer
publishes security data for it, so the findings are a lower bound and the result
is incomplete (exit 2), also for a container or a package list of that release.
Upgrade to a supported release. Extended support (Debian ELTS, Ubuntu Pro, Red
Hat ELS) is not read, so a system that has it reads the same way. If the date is
wrong, for example because Fedora moved it, update amivuln or open an issue.

**On Gentoo every full scan is INCOMPLETE.** The detail of the `glsa` source
names the installed kernel packages: no GLSA has covered a kernel since 2004, so
nothing can be said about them. The findings of the other packages are as usual.
Follow the kernel's own security releases for them.

**Why is a package "unverified"?** The distribution has no statement about it.
It is listed apart and does not fail a build unless you pass `--strict`.

**Why does a module package have so many unverified CVEs?** Advisories are
published per module stream, and only the fixes of the installed stream judge a
package. A CVE whose matched fixes are all of other streams is unverified, often
because the installed build already is the fix of its own stream, which the data
cannot show. See [Supported distributions](sources.md#supported-distributions).

**My `updates` repository is disabled.** amivuln looks at Fedora's published
`updates` data regardless of your local repository configuration, so it can
report an update that your system cannot see yet.
