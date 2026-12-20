#!/usr/bin/env python3
"""Emit deterministic level decisions for server-response parity checks."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys


def v8_fingerprint(path, header, lines, content):
    """Version 8 consists of a scan header, file records and report records."""
    count = header["files"]
    if type(count) is not int or count < 1:
        raise ValueError(f"{path}: invalid file count")
    files = []
    reports = []
    digest = hashlib.sha256()
    if content:
        # Only the timestamp and duration vary with the benchmark run.
        for key in ("at", "ms"):
            header["scan"].pop(key, None)
        digest.update(json.dumps(header, sort_keys=True).encode())
    lines_read = 0
    for lines_read, line in enumerate(lines, start=1):
        record = json.loads(line)
        if lines_read <= count:
            files.append({"id": record["sha256"], "type": record.get("type"),
                          "verdict": record.get("verdict")})
            if content and lines_read == 1 and "prob" in (record.get("ml") or {}):
                files[0]["prob"] = record["ml"]["prob"]
            if record.get("report"):
                reports.append(record["report"])
        else:
            report_index = lines_read - count - 1
            actual = hashlib.sha256(line.rstrip("\n").encode()).hexdigest()
            if report_index >= len(reports) or actual != reports[report_index]:
                raise ValueError(f"{path}: unexpected or corrupt report {report_index}")
        if content:
            digest.update(line.encode())
    if lines_read != count + len(reports):
        raise ValueError(f"{path}: incomplete file or report records")
    result = {"file": path.stem, "files": files}
    if content:
        result["content_sha256"] = digest.hexdigest()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("response_dir", type=pathlib.Path)
    parser.add_argument("--content", action="store_true",
                        help="also hash complete raw findings and ML output, excluding scan timestamps and elapsed times")
    args = parser.parse_args()
    response_dir = args.response_dir
    fingerprint = []
    for path in sorted(response_dir.glob("*.json")):
        with path.open(encoding="utf-8") as stream:
            first = stream.readline()
            try:
                header = json.loads(first)
            except json.JSONDecodeError:
                header = None  # Pretty-printed JSON spans several lines.
            # A slow server upload can emit progress before the v8 header.
            while isinstance(header, dict) and header.get("state") == "analyzing":
                first = stream.readline()
                if not first:
                    raise ValueError(f"{path}: stream ended without a terminal result")
                header = json.loads(first)
            if isinstance(header, dict) and header.get("v") == 8 and "scan" in header:
                fingerprint.append(v8_fingerprint(path, header, stream, args.content))
                continue
            text = first + stream.read()
        try:
            response = json.loads(text)
        except json.JSONDecodeError:
            # v1 switches long requests to NDJSON progress plus a final result.
            messages = [json.loads(line) for line in text.split("\n") if line.strip()]
            if not messages or messages[-1].get("state") == "analyzing":
                raise ValueError(f"{path}: stream ended without a terminal result")
            response = messages[-1]
        ml = response.get("ml")
        if not isinstance(ml, dict):
            # Worker result dumps carry an `error` instead of `ml` when the
            # analysis failed; that outcome is part of the fingerprint.
            error = response.get("error")
            if error is None:
                raise ValueError(f"{path}: response has no ml object")
            fingerprint.append(
                {"file": path.name.removesuffix(".json"), "error": error}
            )
            continue
        content = {}
        if args.content:
            raw = response.get("raw")
            if not isinstance(raw, dict):
                raise ValueError(f"{path}: --content requires a raw report")
            for name, value in (("raw", raw), ("ml", {k: v for k, v in ml.items() if k != "analyzed_at"})):
                encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
                content[name + "_sha256"] = hashlib.sha256(encoded).hexdigest()
        fingerprint.append(
            {
                "file": path.name.removesuffix(".json"),
                **content,
                "lvl": ml.get("lvl"),
                "files": [
                    {
                        "id": member.get("id"),
                        "type": member.get("type"),
                        # Missing means the member was not evaluated. Preserve
                        # that distinction from a manual-threshold null.
                        **({"lvl": member["lvl"]} if "lvl" in member else {}),
                    }
                    for member in ml.get("files", [])
                ],
            }
        )

    json.dump(fingerprint, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
