#!/usr/bin/env python3
"""Check the server benchmark's summaries without starting a server."""

import importlib.util
from pathlib import Path
import unittest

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


if __name__ == "__main__":
    unittest.main()
