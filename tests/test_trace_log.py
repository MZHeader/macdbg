import json
from pathlib import Path
import tempfile
import unittest

from macdbg.core.trace_log import TraceLog


class TraceLogTests(unittest.TestCase):
    def test_uncertainty_survives_eviction_and_resets_with_the_trace(self):
        with tempfile.TemporaryDirectory() as directory:
            log = TraceLog(lambda: directory, capacity=1)
            peers = [{'tid': 3, 'pc': '0x1000'}, {'tid': 4, 'pc': '0x2000'}]
            log.append('FILE', 'write', unconfirmed_threads=peers)
            log.append('FILE', 'write')
            replay = log.snapshot()
            self.assertEqual(replay['total'], 2)
            self.assertEqual(replay['unconfirmed_peers'], 2)
            self.assertEqual([row['n'] for row in replay['hits']], [2])
            first = json.loads(Path(replay['path']).read_text().splitlines()[0])
            self.assertEqual(first['unconfirmed_threads'], peers)
            log.reset()
            self.assertEqual(log.snapshot()['unconfirmed_peers'], 0)

    def test_large_payloads_bound_live_bytes_without_losing_disk_export(self):
        with tempfile.TemporaryDirectory() as directory:
            log = TraceLog(lambda: directory, capacity=2000, capacity_bytes=2000)
            for n in range(10):
                log.append("NET", "POST /", payload={"text": "x" * 800})
            replay = log.snapshot()
            self.assertLess(len(replay["hits"]), 3)
            self.assertEqual(replay["hits"][-1]["n"], 10)
            self.assertLessEqual(log.live_bytes, 2000)
            self.assertEqual(len(Path(replay["path"]).read_text().splitlines()), 10)
            log.reset()
            self.assertEqual(log.live_bytes, 0)

    def test_live_window_is_bounded_and_full_export_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            log = TraceLog(lambda: directory, capacity=3)
            for n in range(10):
                log.append("FILE", "open({})".format(n), pid=7, tid=9, caller="0x1234")
            replay = log.snapshot()
            self.assertEqual([row["n"] for row in replay["hits"]], [8, 9, 10])
            self.assertEqual(replay["first_available"], 8)
            rows = [json.loads(line) for line in Path(replay["path"]).read_text().splitlines()]
            self.assertEqual(len(rows), 10)
            self.assertEqual(rows[0]["caller"], "0x1234")
            self.assertTrue(rows[0]["timestamp"])
            self.assertEqual(Path(replay["path"]).stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(log.snapshot(since=9)["hits"]), 1)
            log.reset()
            self.assertEqual(log.snapshot()["hits"], [])
            self.assertTrue(Path(replay["path"]).is_file())
            self.assertNotEqual(log.epoch, replay["epoch"])
