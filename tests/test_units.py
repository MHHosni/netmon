"""Pure helpers: mesh_match, norm_mac, redact (support for R3/logging), lan_ip (R1), is_private_host (R4)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
NODE = "34-60-F9-5E-71-0A"


class NormMacTest(unittest.TestCase):
    def test_formats_are_normalised(self):
        for raw in ("aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff"):
            self.assertEqual(netmon.norm_mac(raw), "AA-BB-CC-DD-EE-FF", raw)

    def test_empty_and_bad_length(self):
        self.assertEqual(netmon.norm_mac(""), "")
        self.assertEqual(netmon.norm_mac(None), "")
        self.assertEqual(netmon.norm_mac("ab:cd"), "AB:CD")   # not 12 hex digits: returned upper-cased, unchanged


class MeshMatchTest(unittest.TestCase):
    """mesh_match is deliberately loose; it only decides whether an extender is online (R3)."""

    def test_exact_mac(self):
        self.assertTrue(netmon.mesh_match(NODE, NODE))
        self.assertTrue(netmon.mesh_match(NODE, "34:60:f9:5e:71:0a"))

    def test_same_last_four_bytes(self):
        self.assertTrue(netmon.mesh_match(NODE, "32-70-F9-5E-71-0A"))
        self.assertTrue(netmon.mesh_match(NODE, "32-60-F9-5E-71-0A"))

    def test_private_mac_with_same_last_three_bytes(self):
        self.assertTrue(netmon.mesh_match(NODE, "06-AA-BB-5E-71-0A"))       # locally administered
        self.assertFalse(netmon.mesh_match(NODE, "04-AA-BB-5E-71-0A"))      # globally unique: not a match

    def test_admin_bit_variant(self):
        self.assertTrue(netmon.mesh_match("D8-07-B6-33-4C-6B", "DA-07-B6-33-4C-6A"))

    def test_unrelated_and_invalid(self):
        self.assertFalse(netmon.mesh_match(NODE, "7C-E9-13-3D-11-A1"))
        self.assertFalse(netmon.mesh_match(NODE, "DA-11-22-33-44-55"))
        self.assertFalse(netmon.mesh_match(NODE, "zz"))
        self.assertFalse(netmon.mesh_match(NODE, ""))
        self.assertFalse(netmon.mesh_match("", NODE))


class RedactTest(unittest.TestCase):
    def test_mac_keeps_first_two_and_last_byte(self):
        self.assertEqual(netmon.redact("dev 34-60-F9-5E-71-0A here"), "dev 34-60-xx-xx-xx-0A here")
        self.assertEqual(netmon.redact("34:60:f9:5e:71:0a"), "34-60-xx-xx-xx-0a")

    def test_several_macs_and_plain_text(self):
        out = netmon.redact("A 7C-E9-13-3D-11-A1 B DA-11-22-33-44-55")
        self.assertEqual(out, "A 7C-E9-xx-xx-xx-A1 B DA-11-xx-xx-xx-55")
        self.assertEqual(netmon.redact("no mac 192.168.0.1"), "no mac 192.168.0.1")
        self.assertEqual(netmon.redact(42), "42")


def lan_ip(value):
    fn = getattr(netmon, "lan_ip", None)
    if fn is None:
        raise AssertionError("netmon.lan_ip() is missing")
    return fn(value)


class LanIpTest(unittest.TestCase):
    """R1 validation helper: a private IPv4 literal usable as a LAN host address."""

    def test_private_ipv4_accepted(self):
        for ip in ("192.168.0.50", "10.1.2.3", "172.16.0.9"):
            self.assertEqual(str(lan_ip(ip)), ip, ip)

    def test_refused(self):
        for bad in ("8.8.8.8", "1.1.1.1", "127.0.0.1", "169.254.10.20", "192.168.0.255", "0.0.0.0",
                    "255.255.255.255", "224.0.0.1", "localhost", "extender.local", "192.168.0", "192.168.0.300",
                    "", None, "http://192.168.0.50", "192.168.0.50/24", "fe80::1",
                    "192.0.2.10", "198.51.100.7", "203.0.113.9", "100.64.0.1", "192.0.0.8"):
            self.assertFalse(lan_ip(bad), f"{bad!r} must be refused")


class IsPrivateHostTest(unittest.TestCase):
    """R4: the router address must be a private IPv4 literal with nothing embedded."""

    def test_accepted(self):
        for url in ("http://192.168.0.1", "http://192.168.0.1/", "https://192.168.1.1", "http://10.0.0.1",
                    "http://172.16.5.4"):
            self.assertTrue(netmon.is_private_host(url), url)

    def test_public_loopback_linklocal_refused(self):
        for url in ("http://8.8.8.8", "http://1.1.1.1", "http://127.0.0.1", "http://169.254.1.1",
                    "http://192.0.2.1", "http://203.0.113.1"):
            self.assertFalse(netmon.is_private_host(url), url)

    def test_hostnames_refused(self):
        # "localhost" resolves to a loopback address offline; any hostname must be refused anyway
        self.assertFalse(netmon.is_private_host("http://localhost"))

    def test_embedded_parts_refused(self):
        for url in ("http://user:pass@192.168.0.1", "http://admin@192.168.0.1", "http://192.168.0.1/admin",
                    "http://192.168.0.1/?x=1", "http://192.168.0.1#frag", "ftp://192.168.0.1", "192.168.0.1", ""):
            self.assertFalse(netmon.is_private_host(url), url)


if __name__ == "__main__":
    unittest.main()
