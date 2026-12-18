#!/usr/bin/env python3
"""Offline EDB timing parser regression tests."""
import importlib.util
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts/report-edb-install-timing.py"
spec = importlib.util.spec_from_file_location("edb_timing", p)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixture(pg, download=4, verify=5, install=130, retry=False):
    from datetime import datetime, timedelta, timezone
    t = datetime(2026, 10, 15, tzinfo=timezone.utc)
    def line(sec, msg):
        return (t + timedelta(seconds=sec)).isoformat(timespec="milliseconds").replace("+00:00", "Z") + " " + msg
    lines = [line(0, f"Installing postgresql{pg} version {pg}.0.1 (attempt 1/3)."),
             line(10, f"Downloading postgresql{pg} 64 bit"),
             line(10 + download, f"Download of postgresql-{pg}.11-4-windows-x64.exe (391 MB) completed."),
             line(10 + download + verify, "Hashes match."),
             line(11 + download + verify, f"Installing postgresql{pg}..."),
             line(11 + download + verify + install, f"postgresql{pg} has been installed.")]
    if retry:
        lines.insert(1, line(1, f"Installing postgresql{pg} version {pg}.0.1 (attempt 2/3)."))
    return "\n".join(lines)


assert 19 in mod.MAJORS
for major in mod.MAJORS:
    result = mod.analyze(fixture(major), major)
    assert result["attempts"] == 1, result
    assert result["phases"]["download_seconds"] == 4, result
    assert result["phases"]["verification_seconds"] == 5, result
    assert result["phases"]["installer_seconds"] == 130, result
    assert result["phases"]["total_phase_seconds"] == 140, result

assert mod.analyze(fixture(17, download=644), 17)["phases"]["download_seconds"] == 644
assert all(v == "UNKNOWN" for v in mod.analyze(fixture(17, retry=True), 17)["phases"].values())
assert all(v == "UNKNOWN" for v in mod.analyze("", 17)["phases"].values())
assert mod.analyze(fixture(17).replace("Hashes match.", "Hash missing"), 17)["phases"]["verification_seconds"] == "UNKNOWN"
assert mod.analyze(fixture(17).replace("Downloading postgresql17 64 bit", "Downloading postgresql17 64 bit\n2026-10-15T00:00:00Z Downloading postgresql17 64 bit"), 17)["phases"]["download_seconds"] == "UNKNOWN"
assert mod.analyze(fixture(17).replace("2026-10-15T00:00:10.000Z", "2026-10-15T00:00:30.000Z"), 17)["phases"]["download_seconds"] == "UNKNOWN"
assert mod.analyze("not-a-timestamp Downloading postgresql17 64 bit", 17)["phases"]["download_seconds"] == "UNKNOWN"
# The current Actions step emits captured Chocolatey output after the attempt finishes.
wrapper = '2026-10-15T00:00:00Z ##[group]Run & ".pgextwin-build/scripts/install-postgresql.ps1"'
buffered = mod.analyze(wrapper + "\n" + fixture(19), 19)
assert buffered["timing_status"] == "buffered-output"
assert all(v == "UNKNOWN" for v in buffered["phases"].values())
assert mod.analyze(fixture(19), 19)["timing_status"] == "measured"
# A complete target run stays measurable alongside a different PG's attempt and generic hash line.
mixed = mod.analyze(fixture(19) + "\n" + fixture(18), 19)
assert mixed == mod.analyze(fixture(19), 19)
extra_hash = fixture(19).replace("00:00:10.000Z Downloading", "00:00:01.000Z Hashes match.\n2026-10-15T00:00:10.000Z Downloading")
assert mod.analyze(extra_hash, 19) == mod.analyze(fixture(19), 19)
retry_only = mod.analyze(fixture(19).replace("attempt 1/3", "attempt 2/3"), 19)
assert retry_only["timing_status"] == "attempt-ambiguous"
assert all(v == "UNKNOWN" for v in retry_only["phases"].values())
misordered = mod.analyze(fixture(19).replace("00:00:19.000Z Hashes match.", "00:00:21.000Z Hashes match."), 19)
assert misordered["phases"]["total_phase_seconds"] == "UNKNOWN"
assert misordered["phases"]["verification_seconds"] == misordered["phases"]["installer_seconds"] == "UNKNOWN"
assert misordered["phases"]["download_seconds"] == 4
# Reversing log lines is invalid even when their embedded timestamps remain increasing.
lines = fixture(19).splitlines()
lines[1], lines[2] = lines[2], lines[1]
wrong_lines = mod.analyze("\n".join(lines), 19)
assert wrong_lines["phases"]["download_seconds"] == wrong_lines["phases"]["total_phase_seconds"] == "UNKNOWN"
lines = fixture(19).splitlines()
lines[3], lines[4] = lines[4], lines[3]
wrong_lines = mod.analyze("\n".join(lines), 19)
assert all(wrong_lines["phases"][key] == "UNKNOWN" for key in
           ("verification_seconds", "installer_seconds", "total_phase_seconds"))
assert mod.analyze(fixture(19).replace("Hashes match.", "No hash"), 19)["timing_status"] == "incomplete"
# Run both documented command-line entry points using identical offline input.
with TemporaryDirectory() as directory:
    source = Path(directory) / "job.log"
    source.write_text(fixture(19), encoding="utf-8-sig")
    file_output = subprocess.check_output([sys.executable, p, source, "--major", "19"], text=True)
    stdin_output = subprocess.check_output([sys.executable, p, "-", "--major", "19"], input="\ufeff" + fixture(19), text=True)
    assert json.loads(file_output) == json.loads(stdin_output) == mod.analyze(fixture(19), 19)
print("PASS: configured PG majors, buffered output, retries, mixed attempts, marker order, file and stdin")
