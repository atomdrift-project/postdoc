#!/usr/bin/env python3
"""Measure the HTTP server's request latency, throughput, and peak memory.

Every distinct file in a dataset is uploaded to /v1/analyze?full=1&reanalyze=1 by
a client per analysis slot, with analysis-result caches off. An upload refused
for capacity is sent again once the rest are answered, no more at a time than
the whale lane holds. No hopper, LLM, or metrics receiver is contacted.
Fetch=all follows what a sample references: it may contact package registries
and any URL the dataset names. Sampling and timing must use separate runs.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import time

from bench_host_memory import mac_host_state

MIB = 1024**2
# The mock hopper's classes, so worker and server latencies read side by side.
SIZE_CLASSES = (("small", MIB), ("medium", 32 * MIB), ("large", float("inf")))


def stop(process):
    if process is None:
        return
    # Include helper processes, even if the parent already exited.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def process_usage(table, root):
    """One process's RSS, its RSS with its descendants, and its CPU seconds.

    `table` is the output of `ps -axo pid=,ppid=,rss=,time=`. Helpers run in
    process groups of their own, so the tree follows parents. Pages shared
    between processes are counted in each.
    """
    rss, cpu, children = {}, {}, {}
    for line in table.splitlines():
        pid, parent, kib, spent = line.split()
        rss[int(pid)], cpu[int(pid)] = int(kib), spent
        children.setdefault(int(parent), []).append(int(pid))
    if root not in rss:
        raise ProcessLookupError(f"process {root} exited")
    total, pending = 0, [root]
    while pending:
        pid = pending.pop()
        total += rss[pid]
        pending.extend(children.get(pid, ()))
    # macOS prints minutes:seconds, Linux [days-]hours:minutes:seconds.
    days, _, clock = cpu[root].rpartition("-")
    seconds = 0.0
    for field in clock.split(":"):
        seconds = seconds * 60 + float(field)
    return rss[root], total, seconds + int(days or 0) * 86400


def refusal(status, last):
    """Name a response that carried no result, by its error code or how it ended."""
    error = last.get("error")
    if isinstance(error, dict) and error.get("code"):
        return error["code"]
    if last.get("decision"):
        return last.get("reason") or last["decision"]
    return "truncated" if status == 200 else f"http_{status}"


def latency_summary(rows):
    """Nearest-rank latency percentiles in milliseconds, by upload size class."""
    def summarize(name, values):
        values = sorted(values)
        if not values:
            return {"class": name, "count": 0}
        ranks = {f"p{p}_ms": values[max(1, -(-len(values) * p // 100)) - 1] for p in (50, 95, 99)}
        return {"class": name, "count": len(values), "mean_ms": sum(values) // len(values),
                **ranks, "max_ms": values[-1]}

    classes = {name: [] for name, _ in SIZE_CLASSES}
    for row in rows:
        name = next(name for name, bound in SIZE_CLASSES if row["bytes"] < bound)
        classes[name].append(row["latency_ms"])
    return [summarize(name, values) for name, values in classes.items()] + [
        summarize("all", [row["latency_ms"] for row in rows])]


def upload(port, token, root, row, responses, timeout, origin):
    """POST one file, save the body, and report how the request ended.

    Latency runs from before the connection opens to the last byte of the
    answer, so it includes the upload and any wait for an analysis slot.
    """
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout, blocksize=MIB)
    started = time.monotonic()
    status, outcome = 0, None
    try:
        with (root / row["path"]).open("rb") as body:
            connection.request("POST", "/v1/analyze?full=1&reanalyze=1", body=body, headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/octet-stream",
                "Content-Length": str(row["bytes"]), "X-Filename": Path(row["path"]).name})
        response = connection.getresponse()
        status = response.status
        last = {}
        with (responses / (row["sha256"] + ".json")).open("wb") as saved:
            for line in response:
                saved.write(line)
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(message, dict):
                    continue
                # Progress frames come first; the version 8 header starts the
                # result, and every line after it belongs to it.
                if message.get("v") == 8 and "scan" in message:
                    shutil.copyfileobj(response, saved, MIB)
                    outcome = "analyzed"
                    break
                last = message
        outcome = outcome or refusal(status, last)
    except (OSError, http.client.HTTPException) as error:
        status, outcome = 0, f"transport: {error!r}"
    finally:
        connection.close()
    return {**row, "status": status, "outcome": outcome, "attempts": row.get("attempts", 0) + 1,
            "start_s": round(started - origin, 3),
            "latency_ms": round((time.monotonic() - started) * 1000)}


def get(port, route, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", route, headers={"Authorization": "Bearer " + token} if token else {})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{route}: HTTP {response.status}")
        return response.read()
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/release/postdoc"))
    parser.add_argument("--workers", type=int,
                        help="override analysis slots; default: server host autotuning")
    parser.add_argument("--clients", type=int,
                        help="concurrent uploads; default: one per server slot")
    parser.add_argument("--port", type=int, default=49997)
    parser.add_argument("--fetch", default="none", choices=["none", "all"])
    parser.add_argument("--timeout", type=float, default=3600)
    parser.add_argument("--max-rss-gb", type=int, default=0,
                        help="server admission setting; use the same value for both runs")
    parser.add_argument("--allocator-config", default="",
                        help="jemalloc options for allocator tuning experiments")
    parser.add_argument("--heap", action="store_true")
    args = parser.parse_args()
    macos = platform.system() == "Darwin"
    if not args.dataset.is_dir() or any(n is not None and n < 1 for n in (args.workers, args.clients)):
        parser.error("dataset must be a directory and worker/client counts must be positive")
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error(f"not executable: {args.binary}")
    output = args.output.resolve()
    root = args.dataset.resolve()
    if output == root or root in output.parents:
        parser.error("output must be outside the input dataset")
    manifest, jobs, seen = [], [], set()
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        if not path.name.isascii():
            parser.error(f"X-Filename must be ASCII: {path}")
        with path.open("rb") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
        row = {"path": str(path.relative_to(root)), "bytes": path.stat().st_size, "sha256": sha}
        manifest.append(row)
        # Uploads of the same bytes share one analysis, so a duplicate would
        # report another request's work as its own latency.
        if sha not in seen:
            seen.add(sha)
            jobs.append(row)
    if not jobs:
        parser.error("dataset has no regular files")
    output.mkdir(parents=True, exist_ok=False)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    responses, failures, scratch = output / "responses", output / "failures", output / "scratch"
    for directory in (responses, failures, scratch):
        directory.mkdir()
    token = secrets.token_hex(32)
    token_file = output / "token"
    token_file.touch(mode=0o600)
    token_file.write_text(token + "\n")
    env = os.environ.copy()
    for name in ("SCAN_HOPPER", "SCAN_HOPPER_REPLICA", "SCAN_IDLE_WORKER_SLOTS", "SCAN_TOKEN_FILE",
                 "SCAN_LLM", "SCAN_INTERPRET", "SCAN_HEAP_PROFILE_DIR", "HOPPER_TOKEN_FILE", "HOPPER_TOKEN"):
        env.pop(name, None)
    # The server pushes metrics to the fleet's receiver unless told not to.
    env.update(SCAN_NO_ANALYSIS_CACHE="1", SCAN_NO_UPDATE_CHECK="1", SCAN_FOLLOW=args.fetch,
               OTEL_METRICS_EXPORTER="none",
               TMPDIR=str(scratch), TMP=str(scratch), TEMP=str(scratch))
    allocator = args.allocator_config.rstrip(",") + "," if args.allocator_config else ""
    env["_RJEM_MALLOC_CONF"] = allocator + "prof:false"
    if args.heap:
        (output / "heap").mkdir()
        env["_RJEM_MALLOC_CONF"] = allocator + f"prof:true,prof_active:true,prof_final:true,lg_prof_interval:30,prof_prefix:{output}/heap/jeprof"
    with args.binary.open("rb") as stream:
        binary_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    (output / "config.json").write_text(json.dumps({
        "binary": str(args.binary.resolve()), "binary_sha256": binary_sha,
        "workers": args.workers, "clients": args.clients, "max_rss_gb": args.max_rss_gb,
        "fetch": args.fetch, "heap_sampling": args.heap, "allocator_config": args.allocator_config,
        "host": {"platform": platform.platform(), "logical_cpus": os.cpu_count()},
        "env": {name: value for name, value in sorted(env.items())
                if name.startswith(("SCAN_", "CLEAVE_", "POSTDOC_", "RAYON_", "XDG_CACHE", "_RJEM_"))
                and "TOKEN" not in name},
    }, indent=2) + "\n")
    command = [str(args.binary.resolve()), "serve", "--bind", f"127.0.0.1:{args.port}",
               "--token-file", str(token_file), "--max-rss-gb", str(args.max_rss_gb),
               "--analysis-timeout", "0", "--no-update", "--mode", "slow"]
    if args.workers is not None:
        command.extend(["--workers", str(args.workers)])
    server = executor = None
    rows = []
    rss_kib = peak_kib = peak_tree_kib = 0
    cpu_s = 0.0
    mac_start = mac_final = None
    mac_pressure = 0
    launched = time.monotonic()
    try:
        with (output / "server.log").open("w") as log:
            server = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env,
                                      start_new_session=True)
        # The listener binds before the models load; health answers once they have.
        while True:
            if server.poll() is not None:
                raise RuntimeError(f"server exited {server.returncode} during startup; see server.log")
            if time.monotonic() - launched > 300:
                raise TimeoutError("server did not become healthy")
            try:
                get(args.port, "/_/health")
                break
            except (OSError, http.client.HTTPException, RuntimeError):
                time.sleep(.1)
        ready_s = time.monotonic() - launched
        stats = json.loads(get(args.port, "/_/stats", token))
        (output / "stats-before.json").write_text(json.dumps(stats, indent=2) + "\n")
        clients = args.clients or stats["slots"]
        # A server loads its rules on the first analysis and keeps them. Pay
        # that before the clock starts, on the smallest input, rather than
        # charge it to whichever requests happen to arrive first.
        warmup = upload(args.port, token, root, min(jobs, key=lambda row: row["bytes"]),
                        responses, args.timeout, time.monotonic())
        origin = time.monotonic()
        with (output / "memory.jsonl").open("w") as memory:
            def sample():
                """Record the server's memory, or raise once the run cannot go on."""
                nonlocal rss_kib, cpu_s, peak_kib, peak_tree_kib, mac_start, mac_final, mac_pressure
                elapsed = time.monotonic() - origin
                if server.poll() is not None:
                    raise RuntimeError(f"server exited {server.returncode}; see server.log")
                if elapsed > args.timeout:
                    raise TimeoutError(f"benchmark exceeded {args.timeout}s")
                table = subprocess.run(["ps", "-axo", "pid=,ppid=,rss=,time="],
                                       capture_output=True, text=True, check=True).stdout
                rss_kib, tree, cpu_s = process_usage(table, server.pid)
                peak_kib, peak_tree_kib = max(peak_kib, rss_kib), max(peak_tree_kib, tree)
                record = {"elapsed_s": round(elapsed, 3), "rss_kib": rss_kib, "tree_rss_kib": tree,
                          "cpu_s": cpu_s}
                if macos:
                    mac_final = mac_host_state()
                    mac_start = mac_start or mac_final
                    mac_pressure = max(mac_pressure, mac_final["pressure_level"])
                    record["host"] = mac_final
                memory.write(json.dumps(record) + "\n")
                memory.flush()
                if mac_pressure >= 4:
                    raise RuntimeError("macOS reported critical memory pressure")

            def answers(batch, width):
                """Upload a batch `width` at a time, sampling until every one is answered."""
                nonlocal executor
                executor = ThreadPoolExecutor(max_workers=width)
                futures = [executor.submit(upload, args.port, token, root, row, responses,
                                           args.timeout, origin) for row in batch]
                while wait(futures, timeout=.5).not_done:
                    sample()
                executor.shutdown()
                return [future.result() for future in futures]

            rows = answers(jobs, clients)
            # A big analysis takes a whale slot or is refused at once, for a
            # router to place on another host. This host is the whole fleet,
            # so what it refused is sent again, no more at a time than it holds.
            refused = [row for row in rows if row["outcome"] == "at_capacity"]
            again = {row["sha256"]: row for row in answers(refused, stats["whale_slots"]["max"])}
            rows = [again.get(row["sha256"], row) for row in rows]
            # Retained memory, once response bodies and request state have dropped.
            time.sleep(1)
            sample()
        (output / "requests.json").write_text(json.dumps(rows, indent=2) + "\n")
        (output / "stats-after.json").write_bytes(get(args.port, "/_/stats", token))
        stop(server)
        server = None
        # The kernel's high-water mark for the largest process the harness
        # reaped: the server, unless a helper of its own grew larger. Read
        # before the fingerprint children below can raise it.
        kernel_peak_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / (MIB if macos else 1024)
        unanswered = [row for row in rows if row["status"] == 0 or row["status"] >= 429
                      or row["outcome"] in ("truncated", "at_capacity")]
        if unanswered:
            raise RuntimeError(f"{len(unanswered)} of {len(rows)} requests went unanswered; see requests.json")
        # A refusal is an outcome, not a result: keep it out of the fingerprints.
        analyzed = [row for row in rows if row["outcome"] == "analyzed"]
        for row in rows:
            if row["outcome"] != "analyzed":
                (responses / (row["sha256"] + ".json")).rename(failures / (row["sha256"] + ".json"))
        fingerprint = [sys.executable, str(Path(__file__).with_name("detect-fingerprint.py")), str(responses)]
        for name, extra in (("fingerprint.json", []), ("fingerprint-content.json", ["--content"])):
            with (output / name).open("w") as target:
                subprocess.run(fingerprint + extra, stdout=target, check=True)
        wall_s = max(row["start_s"] + row["latency_ms"] / 1000 for row in rows)
        outcomes = {}
        for row in rows:
            outcomes[row["outcome"]] = outcomes.get(row["outcome"], 0) + 1
        summary = {
            "files": len(manifest), "jobs": len(jobs), "outcomes": outcomes, "deferred": len(refused),
            "slots": stats["slots"], "clients": clients, "ready_s": round(ready_s, 3),
            "warmup": {name: warmup[name] for name in ("path", "outcome", "latency_ms")},
            "wall_s": round(wall_s, 3),
            "throughput_jps": round(len(analyzed) / wall_s, 3),
            "throughput_mib_s": round(sum(row["bytes"] for row in analyzed) / MIB / wall_s, 3),
            "latency": latency_summary(analyzed),
            "peak_rss_mib": round(kernel_peak_mib, 1),
            "sampled_peak_rss_mib": round(peak_kib / 1024, 1),
            "sampled_peak_tree_rss_mib": round(peak_tree_kib / 1024, 1),
            "rss_after_mib": round(rss_kib / 1024, 1),
            "cpu_s": round(cpu_s, 1),
            "heap_sampling": args.heap,
        }
        if mac_start:
            summary["macos_memory"] = {"start": mac_start, "final": mac_final,
                                       "peak_pressure_level": mac_pressure}
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
    except BaseException as error:
        (output / "failure.json").write_text(json.dumps({
            "outcome": "failed", "error_type": type(error).__name__, "error": str(error),
            "wall_s": time.monotonic() - launched, "jobs": len(jobs), "answered": len(rows),
            "sampled_peak_rss_mib": peak_kib / 1024,
            "sampled_peak_tree_rss_mib": peak_tree_kib / 1024, "heap_sampling": args.heap,
        }, indent=2) + "\n")
        raise
    finally:
        stop(server)
        if executor:
            executor.shutdown(wait=True, cancel_futures=True)


if __name__ == "__main__":
    # Turn termination into unwinding so finally stops the server's process group.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
