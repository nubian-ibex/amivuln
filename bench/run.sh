#!/bin/sh
# SPDX-FileCopyrightText: 2026 amivuln contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# One-target benchmark: scans one container image with amivuln, Grype, Trivy
# and cve-bin-tool, keeps the CVE ids reported for the packages of one source
# package, times each tool and scores the ids against a ground-truth file.
#
# usage: bench/run.sh IMAGE TRUTH_FILE OUT_DIR [PKGS] [PRODUCTS]
#   IMAGE       a container image, for example docker.io/library/debian:12.0
#   TRUTH_FILE  TSV: CVE, class, ... (see bench/truth). Classes starting with
#               "affected" are the positives, "not-built" is neither, every
#               other class is a negative
#   PKGS        comma-separated binary packages of the target source package
#               (default: libc6,libc-bin)
#   PRODUCTS    comma-separated cve-bin-tool products of the same code
#               (default: glibc)
# Needs podman, jq, GNU date and whichever tools are installed. A tool that is
# missing or cannot run is reported, never scored as zero. Set RUNS to change
# the number of timed runs (default 5, after one warm-up run). Set CVE_BIN_TOOL
# to a command that takes cve-bin-tool's arguments, for example a wrapper that
# runs it in a container with OUT_DIR mounted at the same path.
set -eu

if [ "$#" -lt 3 ]; then
    echo "usage: $0 IMAGE TRUTH_FILE OUT_DIR [PKGS]" >&2
    exit 64
fi
image=$1
truth=$2
out=$3
pkgs=${4:-libc6,libc-bin}
products=${5:-glibc}
cve_bin_tool=${CVE_BIN_TOOL:-cve-bin-tool}
runs=${RUNS:-5}
mkdir -p "$out"
out=$(cd "$out" && pwd)
rm -f "$out"/*.ids
pkgs_json=$(printf '%s' "$pkgs" | jq -R 'split(",")')

# The truth: positives, neutral ids and every listed id.
grep -v '^#' "$truth" | awk -F'\t' '$2 ~ /^affected/ {print $1}' | sort -u >"$out/truth.pos"
grep -v '^#' "$truth" | awk -F'\t' '$2 == "not-built" {print $1}' | sort -u >"$out/truth.neutral"
grep -v '^#' "$truth" | cut -f1 | sort -u >"$out/truth.all"

cid=$(podman create -q "$image" true)
trap 'podman rm -f "$cid" >/dev/null 2>&1 || true' EXIT
# An earlier export can hold read-only directories.
[ ! -d "$out/rootfs" ] || chmod -R u+rwX "$out/rootfs"
rm -rf "${out:?}/rootfs" && mkdir -p "$out/rootfs"
podman export "$cid" | tar -x -C "$out/rootfs" --exclude=dev 2>/dev/null || true

now_ms() { echo $(($(date +%s%N) / 1000000)); }

# timed NAME CMD...: one warm-up run, then $runs timed runs; the last run's
# stdout is kept in OUT/NAME.json and the median is written to times.txt.
timed() {
    name=$1
    shift
    if ! "$@" >"$out/$name.json" 2>"$out/$name.err"; then
        echo "$name could not run (see $out/$name.err)" >>"$out/times.txt"
        return 1
    fi
    : >"$out/$name.ms"
    i=0
    while [ "$i" -lt "$runs" ]; do
        start=$(now_ms)
        "$@" >"$out/$name.json" 2>>"$out/$name.err" || true
        echo $(($(now_ms) - start)) >>"$out/$name.ms"
        i=$((i + 1))
    done
    echo "$name median_ms=$(sort -n "$out/$name.ms" | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')" >>"$out/times.txt"
}

: >"$out/times.txt"

if command -v amivuln >/dev/null 2>&1; then
    if timed amivuln amivuln --container "$cid" --format json; then
        jq -r --argjson pkgs "$pkgs_json" \
            '.targets[] | select(.package.name as $n | $pkgs | index($n)) | .findings[].id' \
            "$out/amivuln.json" | sort -u >"$out/amivuln.ids"
    fi
else
    echo "amivuln skipped: not installed" >>"$out/times.txt"
fi
if command -v grype >/dev/null 2>&1; then
    if timed grype grype "dir:$out/rootfs" -o json; then
        jq -r --argjson pkgs "$pkgs_json" \
            '.matches[] | select(.artifact.name as $n | $pkgs | index($n)) | .vulnerability.id, (.relatedVulnerabilities[]?.id)' \
            "$out/grype.json" | grep -E '^CVE-' | sort -u >"$out/grype.ids"
    fi
else
    echo "grype skipped: not installed" >>"$out/times.txt"
fi
if command -v trivy >/dev/null 2>&1; then
    if timed trivy trivy rootfs --scanners vuln --format json --quiet "$out/rootfs"; then
        jq -r --argjson pkgs "$pkgs_json" \
            '.Results[]?.Vulnerabilities[]? | select(.PkgName as $n | $pkgs | index($n)) | .VulnerabilityID' \
            "$out/trivy.json" | grep -E '^CVE-' | sort -u >"$out/trivy.ids"
    fi
else
    echo "trivy skipped: not installed" >>"$out/times.txt"
fi
if command -v "$cve_bin_tool" >/dev/null 2>&1; then
    # cve-bin-tool reads the files, not the package database. It exits with the
    # number of products that have CVEs, so the report decides success.
    rm -f "$out/cve-bin-tool.json"
    start=$(now_ms)
    "$cve_bin_tool" --offline -f json -o "$out/cve-bin-tool.json" "$out/rootfs" >"$out/cve-bin-tool.err" 2>&1 || true
    ms=$(($(now_ms) - start))
    if [ -s "$out/cve-bin-tool.json" ]; then
        echo "cve-bin-tool once_ms=$ms" >>"$out/times.txt"
        jq -r --arg products "$products" \
            '.[] | select(.product as $p | $products | split(",") | index($p)) | .cve_number' \
            "$out/cve-bin-tool.json" | grep -E '^CVE-' | sort -u >"$out/cve-bin-tool.ids"
    else
        echo "cve-bin-tool could not run (see $out/cve-bin-tool.err)" >>"$out/times.txt"
    fi
else
    echo "cve-bin-tool skipped: not installed" >>"$out/times.txt"
fi

# tp: reported positive. fp: reported negative. fn: positive not reported.
# neutral: reported, not in this build. unlisted: reported, not in the truth.
for ids in "$out"/*.ids; do
    [ -e "$ids" ] || continue
    tool=$(basename "$ids" .ids)
    tp=$(comm -12 "$ids" "$out/truth.pos" | wc -l)
    fn=$(comm -13 "$ids" "$out/truth.pos" | wc -l)
    neutral=$(comm -12 "$ids" "$out/truth.neutral" | wc -l)
    unlisted=$(comm -23 "$ids" "$out/truth.all" | wc -l)
    reported=$(wc -l <"$ids")
    fp=$((reported - tp - neutral - unlisted))
    echo "$tool reported=$reported tp=$tp fp=$fp fn=$fn neutral=$neutral unlisted=$unlisted"
done >"$out/summary.txt"

cat "$out/times.txt" "$out/summary.txt"
