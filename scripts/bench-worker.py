#!/usr/bin/env python3
"""Measure the real download/queue/analysis/post path against a local hopper.

Unlike --data-dir runs, inputs arrive over HTTP so download-buffer retention
is included. Sampling and timing must use separate runs. No production hopper
or LLM credentials are inherited. Fetch=all may contact package registries.
"""

import argparse
import hashlib
import json
import os
import platform
import re
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from bench_host_memory import read_memory_state


def stop(process):
    if process is None:
        return
    # Include helper processes, even if the parent already exited.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def cgroup_sample(group):
    stats = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
    events = dict(line.split() for line in (group / "memory.events").read_text().splitlines())
    cpu = dict(line.split() for line in (group / "cpu.stat").read_text().splitlines())
    return {"current_bytes": int((group / "memory.current").read_text()),
            "peak_bytes": int((group / "memory.peak").read_text()),
            **{name + "_bytes": int(stats.get(name, 0)) for name in ("anon", "shmem", "file", "kernel")},
            "events": {name: int(value) for name, value in events.items()},
            "cpu": {name: int(value) for name, value in cpu.items()}}


def host_load():
    fields = Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    return {"cpu_ticks": [int(value) for value in fields],
            "ticks_per_second": os.sysconf("SC_CLK_TCK"),
            **read_memory_state()}


def mac_memory_state(pid):
    # ps RSS is sampled rather than a lifetime high-water mark on macOS.
    result = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                            capture_output=True, text=True, check=False)
    if not result.stdout.strip():
        raise FileNotFoundError(f"worker {pid} exited")
    rss = int(result.stdout)
    pressure = int(subprocess.check_output(
        ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"], text=True))
    pages = subprocess.check_output(["vm_stat"], text=True)
    page_size_match = re.search(r"page size of (\d+) bytes", pages)
    if page_size_match is None:
        raise RuntimeError("vm_stat did not report a page size")
    page_size = int(page_size_match[1])
    counters = {key.lower(): int(value) for key, value in re.findall(r"^([\w ]+):\s*(\d+)\.", pages, re.M)}
    return rss, {"pressure_level": pressure, "page_size": page_size,
                 **{key: counters[key] for key in ("swapins", "swapouts", "compressions")}}



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/release/postdoc"))
    parser.add_argument("--hopper", type=Path, default=Path("target/release/postdoc-bench-hopper"))
    parser.add_argument("--workers", type=int,
                        help="override concurrent slots; default: worker host autotuning")
    parser.add_argument("--fetch", default="none", choices=["none", "all"])
    parser.add_argument("--timeout", type=float, default=3600)
    parser.add_argument("--max-rss-gb", type=int, default=0,
                        help="worker admission setting; use the same value for both runs")
    parser.add_argument("--allocator-config", default="",
                        help="jemalloc options for allocator tuning experiments")
    parser.add_argument("--heap", action="store_true")
    parser.add_argument("--measure-cgroup", action="store_true",
                        help="measure a dedicated enclosing cgroup, including helpers, tmpfs, and file cache")
    parser.add_argument("--scratch-root", type=Path,
                        help="create and clean private scratch under this directory (e.g. /tmp); default: output/scratch")
    parser.add_argument("--rss-guard-gib", type=float,
                        help="abort the replay when sampled worker RSS exceeds this many GiB")
    args = parser.parse_args()
    macos = platform.system() == "Darwin"
    if args.measure_cgroup and platform.system() != "Linux":
        parser.error("--measure-cgroup requires Linux")
    if args.rss_guard_gib is not None and not 0 < args.rss_guard_gib < float("inf"):
        parser.error("--rss-guard-gib must be finite and positive")
    if not args.dataset.is_dir() or (args.workers is not None and args.workers < 1):
        parser.error("dataset must be a directory and workers must be positive")
    for path in (args.binary, args.hopper):
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"not executable: {path}")
    group = None
    if args.measure_cgroup:
        membership = next(line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
                          if line.startswith("0::"))
        group = Path("/sys/fs/cgroup") / membership.lstrip("/")
        members = {int(pid) for pid in (group / "cgroup.procs").read_text().split()}
        if members != {os.getpid()}:
            parser.error("--measure-cgroup requires a dedicated cgroup containing only this harness at startup")
    output = args.output.resolve()
    if output == args.dataset.resolve() or args.dataset.resolve() in output.parents:
        parser.error("output must be outside the input dataset")
    files = sorted(p for p in args.dataset.rglob("*") if p.is_file() and not p.is_symlink())
    # The mock serves the entire manifest. Keep comparisons on the same
    # eligible inputs instead of silently dropping jobs to meet a claim cap.
    claim_mb = os.environ.get("SCAN_MAX_CLAIM_MB", "").strip()
    if claim_mb:
        if not claim_mb.isdecimal() or int(claim_mb) == 0:
            parser.error("SCAN_MAX_CLAIM_MB must be a positive integer")
        limit = int(claim_mb) * 1024**2
        if any(path.stat().st_size > limit for path in files):
            parser.error("dataset exceeds SCAN_MAX_CLAIM_MB for at least one file")
    output.mkdir(parents=True, exist_ok=False)
    manifest = []
    for path in files:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
        manifest.append({"path": str(path.relative_to(args.dataset)), "bytes": path.stat().st_size, "sha256": digest.hexdigest()})
    if not manifest:
        parser.error("dataset has no regular files")
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    env = os.environ.copy()
    for name in ("SCAN_HOPPER", "SCAN_TOKEN_FILE", "SCAN_LLM", "SCAN_INTERPRET", "SCAN_HEAP_PROFILE_DIR", "HOPPER_TOKEN_FILE", "HOPPER_TOKEN"):
        env.pop(name, None)
    env.update(SCAN_NO_ANALYSIS_CACHE="1", SCAN_NO_UPDATE_CHECK="1",
               SCAN_FOLLOW=args.fetch, SCAN_ANALYSIS_TIMEOUT="0",
               SCAN_HEARTBEAT_SECS="5", HOPPER_TOKEN="local-benchmark")
    allocator_prefix = args.allocator_config.rstrip(",")
    if allocator_prefix:
        allocator_prefix += ","
    env["_RJEM_MALLOC_CONF"] = allocator_prefix + "prof:false"
    if args.heap:
        (output / "heap").mkdir()
        env["_RJEM_MALLOC_CONF"] = allocator_prefix + f"prof:true,prof_active:true,lg_prof_sample:21,lg_prof_interval:34,prof_final:true,prof_prefix:{output}/heap/jeprof"
    # Default to disk-backed scratch for heap-only comparisons. A dedicated
    # cgroup replay can opt into /tmp to include tmpfs charges as in production.
    # Both A/B runs must use the same scratch filesystem.
    scratch_cleanup = (tempfile.TemporaryDirectory(prefix="postdoc-bench-", dir=args.scratch_root)
                       if args.scratch_root else None)
    scratch = Path(scratch_cleanup.name).resolve() if scratch_cleanup else output / "scratch"
    if scratch_cleanup is None:
        scratch.mkdir()
    env.update(TMPDIR=str(scratch), TMP=str(scratch), TEMP=str(scratch))
    (output / "config.json").write_text(json.dumps({
        "binary": str(args.binary.resolve()), "workers": args.workers,
        "max_rss_gb": args.max_rss_gb,
        "rss_guard_gib": args.rss_guard_gib,
        "allocator_config": args.allocator_config,
        "fetch": args.fetch, "heap_sampling": args.heap, "scratch": str(scratch),
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "models_dir": env.get("SCAN_MODELS_DIR"), "traits_dir": env.get("CLEAVE_TRAITS_DIR"),
        "cache_dir": env.get("XDG_CACHE_HOME"), "cgroup": str(group) if group else None,
        "host_memory_guard": env.get("POSTDOC_BENCH_HOST_GUARD"),
        "tuning_env": {name: env[name] for name in (
            "SCAN_CLEAVE_CONCURRENCY", "SCAN_STAGED_BUFFER_MB",
            "SCAN_ARCHIVE_ESTIMATE_MULTIPLIER",
            "SCAN_ADMISSION_CGROUP", "SCAN_HOST_FLOOR_MB", "SCAN_MAX_CLAIM_MB",
            "SCAN_SMALL_LANE", "SCAN_SMALL_JOB_MB",
            "SCAN_TAILS", "SCAN_PREFETCH_DEPTH", "SCAN_SJF", "SCAN_SJF_MAX_WAIT_SECS",
            "SCAN_SPOOL_DIR", "SCAN_SPOOL_ROOT", "SCAN_SPOOL_THRESHOLD_MB",
            "SCAN_SPOOL_BUDGET_GB",
            "CLEAVE_MEMBER_WINDOW_MB", "CLEAVE_MEMBER_WINDOW_COUNT",
            "CLEAVE_REGEX_SCRATCH_MB", "CLEAVE_HEAVY_MEMBER_PARALLEL",
            "CLEAVE_SOURCE_LEAF_THREADS", "CLEAVE_NATIVE_MEMBER_THREADS",
            "CLEAVE_SOURCE_FLIGHT_WAIT",
            "CLEAVE_PIPELINE_MEMBER_WINDOWS", "CLEAVE_RAYON_THREADS",
            "CLEAVE_INNER_PARALLEL_OWNERS", "RAYON_NUM_THREADS",
        ) if name in env},
    }, indent=2) + "\n")
    hopper = worker = None
    started = time.monotonic()
    peak_kib = peak_mappings = 0
    group_start = cgroup_sample(group) if group else None
    group_peak = {}
    mac_start = mac_final = None
    mac_max_pressure = 0
    try:
        with (output / "hopper.log").open("w") as log, (output / "hopper.err").open("w") as err:
            hopper = subprocess.Popen([str(args.hopper.resolve()), "--dataset", str(args.dataset.resolve()),
                "--port", "0", "--order", "mixed", "--summary", str(output / "hopper-summary.json"),
                "--dump", str(output / "completed.txt"), "--dump-bodies", str(output / "responses")],
                stdout=log, stderr=err, env=env, start_new_session=True)
            port = None
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and hopper.poll() is None:
                for line in (output / "hopper.log").read_text().splitlines():
                    if line.startswith("PORT="):
                        port = int(line[5:])
                if port:
                    break
                time.sleep(.1)
            if not port:
                raise RuntimeError("mock hopper failed to start; see hopper.err")
            command = [str(args.binary.resolve()), "worker", "--url", f"http://127.0.0.1:{port}",
                "--nice", "0", "--no-update", "--max-rss-gb", str(args.max_rss_gb)]
            if args.workers is not None:
                command.extend(["--workers", str(args.workers)])
            started = time.monotonic()
            peak_kib = 0
            peak_mappings = 0
            last_mapping_check = -10.0
            with (output / "worker.log").open("w") as worker_log, (output / "memory.jsonl").open("w") as memory:
                worker = subprocess.Popen(command, stdout=worker_log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
                while worker.poll() is None:
                    elapsed = time.monotonic() - started
                    if hopper.poll() is not None:
                        raise RuntimeError("mock hopper exited early; see hopper.err")
                    if "dataset exceeds max_bytes" in (output / "hopper.err").read_text():
                        raise RuntimeError("dataset exceeds the worker claim limit; see hopper.err")
                    if elapsed > args.timeout:
                        raise TimeoutError(f"benchmark exceeded {args.timeout}s")
                    try:
                        progress = json.loads((output / "hopper-summary.json").read_text())
                        if progress["done"] == len(manifest):
                            stop(worker)
                            break
                    except (FileNotFoundError, json.JSONDecodeError):
                        pass  # The hopper rewrites the summary after each result.
                    try:
                        if macos:
                            rss, mac_final = mac_memory_state(worker.pid)
                            mac_start = mac_start or mac_final
                            mac_max_pressure = max(mac_max_pressure, mac_final["pressure_level"])
                            peak_kib = max(peak_kib, rss)
                        else:
                            status = dict(line.split(":", 1) for line in Path(f"/proc/{worker.pid}/status").read_text().splitlines())
                            rss = int(status.get("VmRSS", "0 kB").split()[0])
                            peak_kib = max(peak_kib, int(status.get("VmHWM", "0 kB").split()[0]))
                        sample = {"elapsed_s": elapsed, "rss_kib": rss, "peak_kib": peak_kib}
<<<<<<< HEAD
                        if macos:
                            sample["host"] = mac_final
=======
                        sample["swap_kib"] = int(status.get("VmSwap", "0 kB").split()[0])
>>>>>>> 3df848c (perf experiments)
                        if group:
                            sample["cgroup"] = cgroup_sample(group)
                            sample["host"] = host_load()
                            for name in ("anon", "shmem", "file", "kernel"):
                                key = name + "_bytes"
                                group_peak[key] = max(group_peak.get(key, 0), sample["cgroup"][key])
                        if not macos and elapsed - last_mapping_check >= 10:
                            with Path(f"/proc/{worker.pid}/maps").open() as mappings:
                                count = sum(1 for _ in mappings)
                            sample["mappings"] = count
                            peak_mappings = max(peak_mappings, count)
                            last_mapping_check = elapsed
                        memory.write(json.dumps(sample) + "\n")
                        memory.flush()
                        reason = None
                        if mac_max_pressure >= 4:
                            reason = "macOS reported critical memory pressure"
                        elif args.rss_guard_gib is not None and rss > args.rss_guard_gib * 1024**2:
                            reason = f"worker RSS exceeded the {args.rss_guard_gib:g} GiB benchmark guard"
                        if reason:
                            try:
                                os.killpg(worker.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            raise RuntimeError(reason)
                    except FileNotFoundError:
                        pass
                    time.sleep(.5 if macos else .2)
            worker_wall_s = time.monotonic() - started
            # Freeze measurements before parsing the saved reports for parity.
            # Validation can allocate a large JSON graph and is not worker work.
            group_final = cgroup_sample(group) if group else None
            if worker.returncode:
                raise RuntimeError(f"worker exited {worker.returncode}; see worker.log")
            if group_final and any(
                group_final["events"][name] != group_start["events"][name]
                for name in ("oom", "oom_kill", "oom_group_kill")
            ):
                raise RuntimeError("memory cgroup reported OOM events; inspect memory.jsonl")
            summary = json.loads((output / "hopper-summary.json").read_text())
            if summary["done"] != len(manifest):
                raise RuntimeError(f"incomplete run: {summary['done']} of {len(manifest)}")
            with (output / "fingerprint.json").open("w") as fp:
                subprocess.run([sys.executable, str(Path(__file__).with_name("detect-fingerprint.py")), str(output / "responses")], stdout=fp, check=True)
            with (output / "fingerprint-content.json").open("w") as fp:
                subprocess.run([sys.executable, str(Path(__file__).with_name("detect-fingerprint.py")),
                                str(output / "responses"), "--content"], stdout=fp, check=True)
            fingerprint = json.loads((output / "fingerprint.json").read_text())
            # The hopper counts error posts as completions, including a broken
            # download route that can drain the entire corpus in milliseconds.
            for entry in fingerprint:
                if str(entry.get("error", "")).startswith("download failed:"):
                    raise RuntimeError(f"invalid benchmark: {entry['error']}")
            summary.update(process_wall_s=worker_wall_s,
                           harness_wall_s=time.monotonic() - started,
                           peak_rss_mib=peak_kib / 1024,
                           peak_sampled_mappings=peak_mappings, heap_sampling=args.heap,
                           analysis_errors=sum("error" in entry for entry in fingerprint))
            if group:
                summary["cgroup"] = {"start": group_start, "final": group_final,
                                     "sampled_peak_by_type": group_peak}
            if mac_start:
                summary["macos_memory"] = {
                    "start": mac_start, "final": mac_final, "peak_pressure_level": mac_max_pressure,
                }
            (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
            print(json.dumps(summary, indent=2))
    except BaseException as error:
        failure = {"outcome": "failed", "error_type": type(error).__name__,
                   "error": str(error), "process_wall_s": time.monotonic() - started,
                   "peak_rss_mib": peak_kib / 1024, "peak_sampled_mappings": peak_mappings,
                   "heap_sampling": args.heap, "expected_jobs": len(manifest)}
        if group:
            failure["cgroup"] = {"start": group_start, "final": cgroup_sample(group),
                                 "sampled_peak_by_type": group_peak}
        progress = output / "hopper-summary.json"
        if progress.exists():
            try:
                failure["progress"] = json.loads(progress.read_text())
            except (OSError, ValueError):
                pass
        (output / "failure.json").write_text(json.dumps(failure, indent=2) + "\n")
        raise
    finally:
        stop(worker)
        stop(hopper)
        if scratch_cleanup:
            scratch_cleanup.cleanup()


if __name__ == "__main__":
    # Turn termination into unwinding so finally cleans up both process groups.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
