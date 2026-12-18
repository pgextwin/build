#!/usr/bin/env python3
"""Read-only EDB phase timing from timestamped GitHub Actions job logs."""

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAJORS = tuple(sorted(row["major"] for row in json.loads(
    (ROOT / "metadata/postgresql.json").read_text(encoding="utf-8")
)["postgresql"]))
MARKERS = {
    "download_start": r"Downloading postgresql{major} 64 bit",
    "download_end": r"Download of postgresql-{major}\.[^\r\n]* completed\.",
    "verify_end": r"Hashes match\.",
    "install_start": r"Installing postgresql{major}\.\.\.",
    "install_end": r"postgresql{major} has been installed\.",
}
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(.*)$")
ATTEMPT = re.compile(r"Installing postgresql(\d+) version .*\(attempt (\d+)/(\d+)\)")
ACTIONS_RUN = re.compile(r"##\[group\]Run\b")
BUFFERED_WRAPPER = re.compile(r"\binstall-postgresql\.ps1\b", re.I)


def analyze_lines(lines, major: int) -> dict:
    if major not in MAJORS:
        raise ValueError(f"PostgreSQL major must be one of {MAJORS}")
    patterns = {key: re.compile(pattern.format(major=major)) for key, pattern in MARKERS.items()}
    matches = {key: [] for key in MARKERS}
    attempts = 0
    selected = False
    initial_attempt = True
    step_buffers_output = False
    buffered = False

    for line_number, line in enumerate(lines):
        match = STAMP.match(line.removeprefix('\ufeff'))
        if not match:
            continue
        try:
            stamp = datetime.fromisoformat(match.group(1).replace("Z", "+00:00"))
        except ValueError:
            continue
        message = match.group(2)
        if ACTIONS_RUN.search(message):
            # A new run step ends attribution to the previous installer attempt.
            selected = False
            step_buffers_output = bool(BUFFERED_WRAPPER.search(message))
            continue
        attempt = ATTEMPT.search(message)
        if attempt:
            selected = int(attempt.group(1)) == major
            if selected:
                attempts += 1
                initial_attempt = initial_attempt and int(attempt.group(2)) == 1
                buffered = buffered or step_buffers_output
            continue
        if not selected:
            continue
        for key, pattern in patterns.items():
            # The hash line is generic, so only attribute it within the target phase.
            if key == "verify_end" and (not matches["download_end"] or matches["install_end"]):
                continue
            # Two markers already make this boundary ambiguous.
            if len(matches[key]) < 2 and pattern.search(message):
                matches[key].append((stamp, line_number))

    def boundary(key):
        markers = matches[key]
        return markers[0] if len(markers) == 1 else None

    def precedes(a, b):
        return a[0] <= b[0] and a[1] < b[1]

    def elapsed(start, end):
        a, b = boundary(start), boundary(end)
        if a is None or b is None or not precedes(a, b):
            return None
        return round((b[0] - a[0]).total_seconds(), 3)

    durations = {
        "download_seconds": elapsed("download_start", "download_end"),
        "verification_seconds": elapsed("download_end", "verify_end"),
        "installer_seconds": elapsed("install_start", "install_end"),
        "total_phase_seconds": None,
    }
    verify_end, install_start = boundary("verify_end"), boundary("install_start")
    if verify_end is not None and install_start is not None and not precedes(verify_end, install_start):
        # A contradictory shared ordering invalidates both phases, not only their total.
        durations["verification_seconds"] = durations["installer_seconds"] = None
    boundaries = [boundary(key) for key in MARKERS]
    if all(mark is not None for mark in boundaries) and all(
        precedes(a, b) for a, b in zip(boundaries, boundaries[1:])
    ):
        durations["total_phase_seconds"] = elapsed("download_start", "install_end")
    if buffered or attempts != 1 or not initial_attempt:
        durations = dict.fromkeys(durations)
    return {
        "postgresql_major": major,
        "attempts": attempts,
        "phases": {key: ("UNKNOWN" if value is None else value) for key, value in durations.items()},
        "timing_status": (
            "buffered-output" if buffered else
            "attempt-ambiguous" if attempts != 1 or not initial_attempt else
            "incomplete" if None in durations.values() else "measured"
        ),
    }


def analyze(log: str, major: int) -> dict:
    return analyze_lines(log.splitlines(), major)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("log", help="timestamped job log, or - to read stdin")
    parser.add_argument("--major", type=int, required=True, choices=MAJORS)
    args = parser.parse_args()
    if args.log == "-":
        result = analyze_lines(sys.stdin, args.major)
    else:
        with open(args.log, encoding="utf-8-sig", errors="replace") as handle:
            result = analyze_lines(handle, args.major)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
