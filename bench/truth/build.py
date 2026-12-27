# SPDX-FileCopyrightText: 2026 amivuln contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Builds a ground-truth file from upstream advisories and a distro source package.

Neither input is a distribution security tracker, OVAL or errata feed, which is
what the measured tools read.

usage: python3 -I build.py curl|openssl|glibc VERSION UPSTREAM SOURCE_DIR OVERRIDES BUILD

  VERSION     upstream version of the installed package, for example 7.88.1
  UPSTREAM    curl: https://curl.se/docs/vuln.json
              openssl: the secjson directory of github.com/openssl/release-metadata
              glibc: the advisories directory of the glibc repository
  SOURCE_DIR  the unpacked distro source package of the installed version:
              debian/ (patches and changelog), the files of a source RPM, or an
              Alpine aports package directory (only its *.patch files are read, so
              not the APKBUILD secfixes that Alpine's security database comes from)
  OVERRIDES   TSV of "build<TAB>CVE<TAB>class<TAB>reason" decided by hand,
              for example code that is not in this build (other platform, other
              TLS or SSH backend, disabled)
  BUILD       the build to select in OVERRIDES, for example debian-curl

Prints one line per CVE upstream has published for the package:
CVE, class, evidence. Classes:
  fixed       the source package names the CVE in a patch or changelog
  not-built   the code is not in this build (from OVERRIDES)
  out         the upstream version is outside the range upstream publishes
  affected    everything else
"""

import json
import pathlib
import re
import sys


def version(text):
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def curl(path, base):
    for entry in json.loads(pathlib.Path(path).read_text()):
        hit = False
        for affected in entry["affected"]:
            for span in affected["ranges"]:
                if span["type"] != "SEMVER":
                    continue
                start = None
                for event in span["events"] + [{}]:
                    if "introduced" in event:
                        start = event["introduced"]
                        continue
                    if start is None:
                        continue
                    if "fixed" in event:
                        below = version(base) < version(event["fixed"])
                    else:
                        last = event.get("last_affected") or entry[
                            "database_specific"
                        ].get("last_affected")
                        below = version(base) <= version(last)
                    hit = hit or (version(start) <= version(base) and below)
                    start = None
        for alias in entry["aliases"]:
            yield alias, hit


def openssl(path, base):
    for file in sorted(pathlib.Path(path).glob("CVE-*.json")):
        record = json.loads(file.read_text()).get("containers", {}).get("cna")
        if not record:
            continue
        hit = False
        for affected in record["affected"]:
            for span in affected.get("versions", []):
                end = span.get("lessThan")
                # Letter releases (1.0.2zj) never cover a 3.x build.
                if span.get("status") == "affected" and end:
                    hit = hit or version(span["version"]) <= version(base) < version(end)
        yield file.stem, hit


def glibc(path, base):
    mine = version(base)
    for file in sorted(pathlib.Path(path).glob("GLIBC-SA-*")):
        text = file.read_text()
        introduced = [
            version(v) for v in re.findall(r"Vulnerable-Commit: \S+ \((\S+?)\)", text)
        ]
        # A fix tagged without a "-N" commit count is in that release.
        released = [
            version(v) for v in re.findall(r"Fix-Commit: \S+ \((\d+\.\d+)\)", text)
        ]
        hit = (not introduced or min(v[:2] for v in introduced) <= mine[:2]) and not (
            released and min(released) <= mine
        )
        for cve in re.findall(r"CVE-Id: (CVE-\d+-\d+)", text):
            yield cve, hit


def evidence(source):
    """CVE ids the source package names, with the first file naming each."""
    root = pathlib.Path(source)
    files = [
        *root.glob("debian/changelog"),
        *root.glob("debian/patches/**/*"),
        *root.glob("*.spec"),
        *root.glob("*.patch"),
    ]
    found = {}
    for file in sorted(f for f in files if f.is_file()):
        name = str(file.relative_to(root))
        for cve in re.findall(r"CVE-\d{4}-\d+", name + "\n" + file.read_text(errors="replace")):
            found.setdefault(cve, name)
    return found


def main():
    package, base, upstream, source, overrides, build = sys.argv[1:]
    fixed = evidence(source)
    decided = {}
    for line in pathlib.Path(overrides).read_text().splitlines():
        if line and not line.startswith("#"):
            where, cve, klass, reason = line.split("\t")
            if where == build:
                decided[cve] = (klass, reason)
    rows = {}
    for cve, in_range in {"curl": curl, "openssl": openssl, "glibc": glibc}[package](
        upstream, base
    ):
        if cve in fixed:
            rows[cve] = ("fixed", fixed[cve])
        elif cve in decided:
            rows[cve] = decided[cve]
        elif not in_range:
            rows[cve] = ("out", "upstream range")
        else:
            rows[cve] = ("affected", "upstream range, no patch named")
    print(f"# {build}: {package} {base}. Built by bench/truth/build.py.")
    print("# Columns: CVE, class, evidence.")
    for cve in sorted(rows, key=lambda c: tuple(map(int, c.split("-")[1:]))):
        print(cve, *rows[cve], sep="\t")


if __name__ == "__main__":
    main()
