#!/usr/bin/env python3
"""Check the server benchmark's summaries and PURL/file helpers without starting a server."""

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.parse

spec = importlib.util.spec_from_file_location("bench_server", Path(__file__).with_name("bench-server.py"))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)

MIB = 1024**2


class LatencyTests(unittest.TestCase):
    def test_percentiles_use_nearest_rank(self):
        rows = [{"bytes": 1, "latency_ms": ms} for ms in range(1, 101)]
        small = bench.latency_summary(rows)[0]
        self.assertEqual(small, {"class": "small", "count": 100, "mean_ms": 50,
                                 "p50_ms": 50, "p95_ms": 95, "p99_ms": 99, "max_ms": 100})

    def test_one_sample_is_every_percentile(self):
        row = bench.latency_summary([{"bytes": 1, "latency_ms": 7}])[-1]
        self.assertEqual((row["p50_ms"], row["p99_ms"], row["max_ms"]), (7, 7, 7))

    def test_classes_split_at_the_mock_hoppers_bounds(self):
        rows = [{"bytes": size, "latency_ms": 1}
                for size in (0, MIB - 1, MIB, 32 * MIB - 1, 32 * MIB, 1 << 40)]
        counts = {row["class"]: row["count"] for row in bench.latency_summary(rows)}
        self.assertEqual(counts, {"small": 2, "medium": 2, "large": 2, "all": 6})

    def test_empty_class_reports_no_latency(self):
        self.assertEqual(bench.latency_summary([])[-1], {"class": "all", "count": 0})

    def test_missing_bytes_still_counts_in_all(self):
        summary = {row["class"]: row["count"] for row in bench.latency_summary([{"latency_ms": 42}])}
        self.assertEqual(summary, {"small": 0, "medium": 0, "large": 0, "all": 1})


class RefusalTests(unittest.TestCase):
    def test_error_code_names_the_refusal(self):
        body = {"error": {"code": "invalid_artifact", "message": "corrupt"}}
        self.assertEqual(bench.refusal(422, body), "invalid_artifact")

    def test_late_refusal_keeps_its_code(self):
        frame = {"state": "refused", "elapsed_ms": 9, "error": {"code": "at_capacity"}}
        self.assertEqual(bench.refusal(200, frame), "at_capacity")

    def test_streamed_failure_is_its_reason_or_decision(self):
        self.assertEqual(bench.refusal(200, {"decision": "unavailable", "reason": "too_large"}), "too_large")
        self.assertEqual(bench.refusal(200, {"decision": "unavailable"}), "unavailable")

    def test_stream_without_an_answer_is_truncated(self):
        self.assertEqual(bench.refusal(200, {"state": "analyzing", "elapsed_ms": 1002}), "truncated")
        self.assertEqual(bench.refusal(200, {}), "truncated")

    def test_string_errors_fall_back_to_the_status(self):
        self.assertEqual(bench.refusal(401, {"error": "unauthorized"}), "http_401")


class ProcessUsageTests(unittest.TestCase):
    TABLE = ("    1     0   10   0:00.01\n  100     1  500   2:03.50\n  101   100   40   0:01.00\n"
             "  102   101    2   0:00.00\n  200     1  900 1-02:03:04\n")

    def test_tree_follows_parents_not_process_groups(self):
        self.assertEqual(bench.process_usage(self.TABLE, 100), (500, 542, 123.5))

    def test_linux_cpu_time_counts_days_and_hours(self):
        self.assertEqual(bench.process_usage(self.TABLE, 200), (900, 900, 86400 + 2 * 3600 + 3 * 60 + 4))

    def test_missing_process_is_an_error(self):
        with self.assertRaises(ProcessLookupError):
            bench.process_usage(self.TABLE, 999)


class DatasetTests(unittest.TestCase):
    def test_loads_and_deduplicates_purl_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            purls = Path(tmp) / "purls.txt"
            purls.write_text(
                "# comment\n\n"
                "  pkg:cargo/liquidrust@0.3.0  \n"
                "pkg:npm/%40contentful/f36-notification@6.37.3\n"
                "pkg:cargo/liquidrust@0.3.0\n",
                encoding="utf-8",
            )
            kind, manifest, jobs = bench.load_dataset(purls)
        self.assertEqual(kind, "purls")
        self.assertEqual(len(manifest), 3)
        self.assertEqual([row["purl"] for row in jobs], [
            "pkg:cargo/liquidrust@0.3.0",
            "pkg:npm/%40contentful/f36-notification@6.37.3",
        ])
        self.assertEqual(len(jobs[0]["id"]), 64)

    def test_rejects_malformed_purl_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.txt"
            bad.write_text("not-a-purl\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bench.load_dataset(bad)

    def test_rejects_empty_purl_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.txt"
            empty.write_text("# only comments\n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bench.load_dataset(empty)

    def test_default_bench_purls_file_is_valid(self):
        purls = Path(__file__).with_name("bench-purls.txt")
        kind, manifest, jobs = bench.load_dataset(purls)
        self.assertEqual(kind, "purls")
        self.assertEqual(len(manifest), 18)
        self.assertEqual(len(jobs), 18)


class PurlHttpTests(unittest.TestCase):
    def test_purl_route_preserves_percent_encoded_scope(self):
        purl = "pkg:npm/%40contentful/f36-notification@6.37.3"
        route = bench.purl_analyze_route(purl)
        parsed = urllib.parse.urlsplit(route)
        params = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
        self.assertEqual(parsed.path, "/v1/analyze")
        self.assertEqual(params, {"purl": [purl], "full": ["1"], "reanalyze": ["1"]})

    def test_read_response_extracts_v8_size_and_sha256(self):
        class FakeResponse(io.BytesIO):
            status = 200

        body = (
            b'{"state":"analyzing","elapsed_ms":1000,"phase":"purl:fetch"}\n'
            b'{"v":8,"scan":{"engine":"3.3.0"},"files":1}\n'
            b'{"sha256":"' + b"a" * 64 + b'","size":123456,"type":"crate"}\n'
        )
        saved = io.BytesIO()
        outcome, extra = bench.read_response(FakeResponse(body), saved)
        self.assertEqual(outcome, "analyzed")
        self.assertEqual(extra, {"bytes": 123456, "sha256": "a" * 64})
        self.assertEqual(saved.getvalue(), body)

    def test_read_response_marks_header_without_file_record_truncated(self):
        class FakeResponse(io.BytesIO):
            status = 200

        body = b'{"v":8,"scan":{"engine":"3.3.0"},"files":1}\n'
        saved = io.BytesIO()
        outcome, extra = bench.read_response(FakeResponse(body), saved)
        self.assertEqual(outcome, "truncated")
        self.assertEqual(extra, {})

    def test_upload_sends_purl_query_and_records_v8_metadata(self):
        seen = {}
        root_sha = "b" * 64
        payload = (
            b'{"state":"analyzing","elapsed_ms":1000,"phase":"purl:fetch"}\n'
            b'{"v":8,"scan":{"engine":"3.3.0"},"files":1}\n'
            + json.dumps({"sha256": root_sha, "size": 2048, "type": "npm"}).encode()
            + b"\n"
        )

        class FakeResponse(io.BytesIO):
            status = 200

        class FakeConnection:
            def __init__(self, host, port, timeout=None, blocksize=None):
                seen["host"] = host
                seen["port"] = port

            def request(self, method, url, body=None, headers=None):
                seen["method"] = method
                seen["url"] = url
                seen["body"] = body
                seen["headers"] = headers or {}

            def getresponse(self):
                return FakeResponse(payload)

            def close(self):
                seen["closed"] = True

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.http.client, "HTTPConnection", FakeConnection):
            responses = Path(tmp) / "responses"
            responses.mkdir()
            purl = "pkg:npm/%40contentful/f36-notification@6.37.3"
            row = {"purl": purl, "id": "c" * 64}
            result = bench.upload(49997, "secret-token", Path(tmp), row, responses, 5, 0.0)
            self.assertEqual(result["status"], 200)
            self.assertEqual(result["outcome"], "analyzed")
            self.assertEqual(result["bytes"], 2048)
            self.assertEqual(result["sha256"], root_sha)
            self.assertEqual(result["purl"], purl)
            self.assertEqual((responses / ("c" * 64 + ".json")).read_bytes(), payload)
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(seen["url"]).query)
            self.assertEqual(seen["method"], "POST")
            self.assertEqual(params, {"purl": [purl], "full": ["1"], "reanalyze": ["1"]})
            self.assertIsNone(seen["body"])
            self.assertEqual(seen["headers"]["Authorization"], "Bearer secret-token")
            self.assertEqual(seen["headers"]["Content-Length"], "0")
            self.assertTrue(seen["closed"])

    def test_warmup_synthetic_uploads_local_payload_outside_responses(self):
        seen = {}
        payload = (
            b'{"v":8,"scan":{"engine":"3.3.0"},"files":1}\n'
            b'{"sha256":"' + b"d" * 64 + b'","size":1,"type":"text"}\n'
        )

        class FakeResponse(io.BytesIO):
            status = 200

        class FakeConnection:
            def __init__(self, *_args, **_kwargs):
                pass

            def request(self, method, url, body=None, headers=None):
                seen["method"] = method
                seen["url"] = url
                seen["body"] = body
                seen["headers"] = headers or {}

            def getresponse(self):
                return FakeResponse(payload)

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.http.client, "HTTPConnection", FakeConnection):
            dest = Path(tmp) / "warmup.json"
            result = bench.warmup_synthetic(49997, "secret-token", dest, 5)
            self.assertEqual(result["path"], "warmup.txt")
            self.assertEqual(result["status"], 200)
            self.assertEqual(result["outcome"], "analyzed")
            self.assertEqual(seen["url"], "/v1/analyze?full=1&reanalyze=1")
            self.assertEqual(seen["body"], b"\n")
            self.assertEqual(seen["headers"]["X-Filename"], "warmup.txt")
            self.assertEqual(dest.read_bytes(), payload)


class ServerLogParseTests(unittest.TestCase):
    def test_parses_phases_and_drift_timings_with_ansi(self):
        log = (
            '\x1b[2m2026-12-30T15:00:00Z\x1b[0m INFO postdoc::server::analyze: <-- 200 OK id=5 '
            'key=purl:pkg:npm/framotion@0.12.0 elapsed_ms=1200 '
            'phases=pre=0 purl:fetch=12 cleave:analyze=400 classify:report=700 fetch+graft=650 '
            'drift:wait=3 drift:compare=25 drift:opinion=40 classification=benign\n'
            'INFO postdoc::server::drift: drift comparison complete '
            'purl=pkg:npm/framotion@0.12.0 sha256=aaa baseline=pkg:npm/framotion@0.11.0 '
            'baseline_sha256=bbb baseline_bytes=50000 mode="inline" source="upstream" '
            'parallel_cleave=true resolve_ms=80 fetch_ms=120 analyze_ms=350 '
            'compare_ms=25 opinion_ms=40 total_ms=615\n'
            'INFO postdoc::server::drift: drift deferred to background; returning primary result '
            'purl=pkg:cargo/ffzip-rs@0.2.0 sha256=ccc waited_ms=250 reason="prep_in_flight"\n'
            'INFO postdoc::server::drift: drift skipped: no distinct predecessor '
            'purl=pkg:cargo/koris-client@0.1.0 resolve_ms=90\n'
        )
        phases, drift = bench.parse_server_log(log)
        self.assertEqual(phases["purl:fetch"], 12)
        self.assertEqual(phases["cleave:analyze"], 400)
        self.assertEqual(phases["drift:compare"], 25)
        self.assertEqual(drift["inline"], 1)
        self.assertEqual(drift["background_completed"], 0)
        self.assertEqual(drift["deferred"], 1)
        self.assertEqual(drift["skipped_no_predecessor"], 1)
        self.assertEqual(drift["sum_ms"], {
            "resolve_ms": 80, "fetch_ms": 120, "analyze_ms": 350,
            "compare_ms": 25, "opinion_ms": 40, "total_ms": 615,
        })
        self.assertEqual(drift["comparisons"][0]["baseline"], "pkg:npm/framotion@0.11.0")


if __name__ == "__main__":
    unittest.main()
