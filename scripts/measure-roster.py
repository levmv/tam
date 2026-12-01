"""Run separate publisher/receiver probes and print a reproducible raw report.

Run from the repository root: python3 scripts/measure-roster.py > report.txt
Only predictable test fixtures are written under the ignored _local directory.
"""

import hashlib
import os
from pathlib import Path
import platform
import shlex
import subprocess
import tempfile
import time


def run(command, env=None, launcher=None, expected_result=None):
    print("$ " + shlex.join(map(str, command)), flush=True)
    if launcher is not None:
        command = [launcher] + list(command)
    process = subprocess.run(list(map(str, command)), env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
    print(process.stdout, end="", flush=True)
    if process.returncode:
        raise SystemExit(process.returncode)
    results = [line.split()[0] for line in process.stdout.splitlines()
               if line.startswith("result=")]
    expected = [] if expected_result is None else ["result=" + expected_result]
    if results != expected:
        raise SystemExit(f"unexpected measurement outcome: expected {expected}, got {results}")


def main():
    print("Roster binary publisher / file-backed receiver", flush=True)
    print("UTC=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), flush=True)
    print("platform=" + platform.platform(), flush=True)
    print("python=" + platform.python_version(), flush=True)
    run(["go", "version"])
    run(["cc", "--version"])
    run(["git", "rev-parse", "HEAD"])
    for name in ["memory.max", "memory.high", "cpu.max"]:
        path = Path("/sys/fs/cgroup") / name
        print(f"cgroup_{name}={path.read_text().strip() if path.exists() else 'unavailable'}", flush=True)
    print("publisher_env GOMAXPROCS=2 GOMEMLIMIT=off", flush=True)
    print("receiver_env GOMAXPROCS=2 GOMEMLIMIT=48MiB", flush=True)
    print("RSS is process memory; cgroup file cache and the full daemon are not measured.", flush=True)
    print("allocated_bytes is cumulative allocation per phase; heap_bytes is live/uncollected heap at phase end.", flush=True)
    print("process_peak_rss_kib is the maximum observed VmHWM; external_peak_rss_kib is wait4 ru_maxrss.", flush=True)
    files = subprocess.check_output(["rg", "--files", "internal", "tools/measure_roster",
                                     "tools/vectors_roster_payload.py", "scripts/measure-roster.py",
                                     "tools/measure_exec.c", "go.mod", "go.sum"], text=True).splitlines()
    for name in sorted(files):
        print("source_sha256=" + hashlib.sha256(Path(name).read_bytes()).hexdigest() + " " + name, flush=True)

    Path("_local").mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="roster-measure-", dir="_local"))
    binary = (root / "measure-roster").resolve()
    launcher = (root / "measure-exec").resolve()
    run(["go", "build", "-o", binary, "./tools/measure_roster"])
    run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", launcher, "tools/measure_exec.c"])
    publisher_env = dict(os.environ, GOMAXPROCS="2", GOMEMLIMIT="off")
    receiver_env = dict(os.environ, GOMAXPROCS="2", GOMEMLIMIT="48MiB")
    scenarios = ["broad", "intervals", "fanout", "distinct", "endpoints", "max-labels", "dense"]
    cases = [(n, s) for n in [2, 32, 40, 64, 254] for s in scenarios]
    cases += [(2, "rule-limit"), (2, "unique-rules"), (65, "distinct"), (66, "distinct")]
    for nodes, scenario in cases:
        print(f"\ncase nodes={nodes} scenario={scenario}", flush=True)
        directory = root / f"{nodes}-{scenario}"
        rejected = scenario == "distinct" and nodes >= 32
        run([binary, "-mode", "publish", "-nodes", nodes, "-scenario", scenario,
             "-fixtures", directory], publisher_env, launcher=launcher,
            expected_result="budget_rejection" if rejected else None)
        documents = [(directory / f"document-{i}").exists() for i in range(3)]
        if rejected:
            if any(documents):
                raise SystemExit("rejected configuration left a published document")
            print("receiver_skipped=publisher_rejected_configuration", flush=True)
        else:
            if not all(documents):
                raise SystemExit("publisher did not produce all prepared documents")
            run([binary, "-mode", "receive", "-fixtures", directory], receiver_env, launcher=launcher)

    print("\ncase signed_container_with_oversized_own_view", flush=True)
    directory = root / "oversized-own"
    run([binary, "-mode", "prepare-rejection", "-fixtures", directory], publisher_env)
    run([binary, "-mode", "receive", "-fixtures", directory], receiver_env, launcher=launcher,
        expected_result="own_budget_rejection")


if __name__ == "__main__":
    main()
