"""3.14.0 FR-010: config.json of the wrong shape never crashes NetMon, and saving is atomic."""
import json
import os
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401  (stubs hardware before netmon is used)
import netmon
import netstore  # noqa: E402


class ConfigHardeningTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.json")
        self.p = mock.patch.object(netstore, "CONFIG_PATH", self.path)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def write(self, obj):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def test_wrong_types_fall_back_to_defaults(self):
        self.write({"poll_seconds": "abc", "notify_internet": "yes", "mesh_nodes": {"x": 1},
                    "lang": 5, "theme": "dark", "family": "Sara"})
        c = netstore.load_config()
        self.assertEqual(c["poll_seconds"], netstore.DEFAULT_CONFIG["poll_seconds"])
        self.assertIs(c["notify_internet"], netstore.DEFAULT_CONFIG["notify_internet"])
        self.assertEqual(c["mesh_nodes"], [])
        self.assertEqual(c["lang"], "en")
        self.assertEqual(c["family"], [])
        self.assertEqual(c["theme"], "dark")          # a good value next to bad ones is kept

    def test_bool_is_not_a_number(self):
        self.write({"poll_seconds": True})
        self.assertEqual(netstore.load_config()["poll_seconds"], netstore.DEFAULT_CONFIG["poll_seconds"])

    def test_poll_seconds_clamped(self):
        self.write({"poll_seconds": 1})
        self.assertEqual(netstore.load_config()["poll_seconds"], 20)
        self.write({"poll_seconds": 99999})
        self.assertEqual(netstore.load_config()["poll_seconds"], 600)

    def test_not_an_object(self):
        self.write([1, 2, 3])
        self.assertEqual(netstore.load_config()["poll_seconds"], netstore.DEFAULT_CONFIG["poll_seconds"])

    def test_damaged_file(self):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write('{"poll_seconds": 6')
        self.assertEqual(netstore.load_config(), dict(netstore.DEFAULT_CONFIG))

    def test_save_is_atomic_and_round_trips(self):
        c = dict(netstore.DEFAULT_CONFIG, lang="ar", family=[{"id": "f1", "name": "Sara"}])
        netstore.save_config(c)
        self.assertFalse(os.path.exists(self.path + ".tmp"))
        back = netstore.load_config()
        self.assertEqual(back["lang"], "ar")
        self.assertEqual(back["family"], [{"id": "f1", "name": "Sara"}])

    def test_failed_save_keeps_old_file(self):
        self.write({"theme": "light"})
        with mock.patch.object(netmon.json, "dump", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                netstore.save_config(dict(netstore.DEFAULT_CONFIG))
        self.assertEqual(netstore.load_config()["theme"], "light")


class LiveLoopSurvivesTest(unittest.TestCase):
    def test_live_loop_restarts_after_an_error(self):
        mon = mock.Mock()
        calls = []

        def run():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("database is locked")
            mon.stop.is_set.return_value = True
        mon.stop.is_set.return_value = False
        mon._live_run.side_effect = run
        with mock.patch.object(netmon, "log"):
            netmon.Monitor.live_loop(mon)
        self.assertEqual(len(calls), 2)
        mon.stop.wait.assert_called_with(10)


if __name__ == "__main__":
    unittest.main()
