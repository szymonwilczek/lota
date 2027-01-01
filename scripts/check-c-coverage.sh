#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Szymon Wilczek
#
# Coverage ratchet for the host C code. Runs make COVERAGE=1 lota-bench
# test-unit in a build directory of its own and fails if the line coverage
# of a directory is below its floor in .github/c-coverage-baseline, or if
# a tracked .c file in one was not measured. A line counts as covered when
# any process the tests ran executed it and reached exit() or exec(),
# where gcov writes its counters. The BPF object is not measured.
#
# Usage: scripts/check-c-coverage.sh [BASELINE]
# Requires: gcov of the compiler in use (GCOV), python3, what
# make test-unit requires

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASELINE="$(realpath -m -- "${1:-$ROOT/.github/c-coverage-baseline}")"
cd "$ROOT"
OUT=build/coverage

if [[ ! -f "$BASELINE" ]]; then
    echo "baseline file not found: $BASELINE" >&2
    exit 2
fi

# counters add up over runs, so start from none
rm -rf "$OUT"
make -j"$(nproc)" BUILD_DIR="$OUT" COVERAGE=1 lota-bench test-unit

python3 - "$BASELINE" "$OUT" "${GCOV:-gcov}" <<'PY'
import collections
import json
import os
import pathlib
import subprocess
import sys

baseline, out, gcov = sys.argv[1:]

floors = {}
for line in open(baseline, encoding="utf-8"):
    if line.strip() and not line.startswith("#"):
        name, floor = line.split()
        floors[name] = float(floor)
if not floors:
    sys.exit(f"no floors in {baseline}")

# a source compiled into several programs has a .gcno for each
notes = sorted(str(p) for p in pathlib.Path(out).rglob("*.gcno"))
if not notes:
    sys.exit(f"no .gcno under {out}")
run = subprocess.run([gcov, "--json-format", "--stdout", *notes],
                     stdout=subprocess.PIPE, text=True, check=True)

lines = collections.defaultdict(dict)
for doc in run.stdout.splitlines():
    if not doc.startswith("{"):
        continue
    for src in json.loads(doc)["files"]:
        path = os.path.relpath(src["file"])
        name = next((n for n in floors if path.startswith(n + "/")), None)
        if name is None:
            continue
        for ln in src["lines"]:
            key = (path, ln["line_number"])
            lines[name][key] = lines[name].get(key, False) or ln["count"] > 0

failed = False
hit = total = 0
for name, floor in floors.items():
    found = lines[name].values()
    tracked = subprocess.run(["git", "ls-files", "--", f"{name}/*.c"],
                             stdout=subprocess.PIPE, text=True, check=True)
    missing = set(tracked.stdout.splitlines()) - {p for p, _ in lines[name]}
    for path in sorted(missing):
        print(f"MISSING: {path} was not measured", file=sys.stderr)
        failed = True
    if not found:
        print(f"MISSING: {name} reported no coverage", file=sys.stderr)
        failed = True
        continue
    hit += sum(found)
    total += len(found)
    pct = 100 * sum(found) / len(found)
    counts = f"{sum(found)}/{len(found)} lines"
    if pct < floor:
        print(f"REGRESSION: {name} {pct:.1f}% < floor {floor:g}% ({counts})",
              file=sys.stderr)
        failed = True
    else:
        print(f"ok: {name} {pct:.1f}% >= {floor:g}% ({counts})")
if total:
    print(f"total: {100 * hit / total:.1f}% ({hit}/{total} lines)")
sys.exit(failed)
PY
