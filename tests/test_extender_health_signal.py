"""Extender health (3.7.0), user story 4: signal / link quality only where the router reports it."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

A = support.DEFAULT_MESH_NODES[0]["mac"]          # 34-60-F9-5E-71-0A
RADIO = "32-60-F9-5E-71-0A"                       # one of its radios, as the router lists it


def mon_a():
    n = [dict(x) for x in support.DEFAULT_MESH_NODES]
    n[0]["ip"] = "192.168.0.201"
    return support.make_monitor(n)


class SignalTest(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(netmon.signal_band(-50), "good")
        self.assertEqual(netmon.signal_band(-60), "good")
        self.assertEqual(netmon.signal_band(-65), "fair")
        self.assertEqual(netmon.signal_band(-70), "fair")
        self.assertEqual(netmon.signal_band(-75), "weak")
        self.assertIsNone(netmon.signal_band(None))

    def test_reported_signal_shown_and_stored(self):
        for dbm, band in ((-58, "good"), (-65, "fair"), (-75, "weak")):
            mon = mon_a()
            support.run_health(mon, {A: True}, signals={A: dbm})
            h = mon.ext_health[netmon.norm_mac(A)]
            self.assertEqual(h["signal"], dbm)
            self.assertEqual(netmon.mesh_health(mon.db, mon, 24)["nodes"][0]["live"]["band"], band)
            self.assertEqual(mon.db.q("SELECT signal FROM mesh_checks")[0]["signal"], dbm)
            support.close_monitor(mon)

    def test_not_reported(self):
        mon = mon_a()
        support.run_health(mon, {A: True})
        live = netmon.mesh_health(mon.db, mon, 24)["nodes"][0]["live"]
        self.assertIsNone(live["signal"])
        self.assertIsNone(live["band"])
        self.assertIsNone(mon.db.q("SELECT signal FROM mesh_checks")[0]["signal"])
        support.close_monitor(mon)

    def test_driver_signal_matched_by_radio_mac(self):
        class R:
            mesh_signal = {RADIO: -61, "AA-BB-CC-DD-EE-FF": -40}
        mon = mon_a()
        sig = mon._mesh_signals(R())
        self.assertEqual(sig.get(netmon.norm_mac(A)), -61)
        self.assertEqual(len(sig), 1)
        self.assertEqual(mon._mesh_signals(object()), {})
        self.assertEqual(mon._mesh_signals(None), {})
        support.close_monitor(mon)


if __name__ == "__main__":
    unittest.main()
