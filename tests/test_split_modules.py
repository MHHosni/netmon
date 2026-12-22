"""Spec 018 (3.14.3): netmon.py split into netstore, netprobe and webapi, without weakening test safety.

The key risk of a split: tests replace names such as netmon.KEYRING_SERVICE or netmon.arp_table so they can never
reach real secrets or hardware. After a move, assigning netmon.<name> no longer reaches the code that uses it.
These tests prove every safety stub sits in the module that really uses the name, and that no test still targets
a name netmon.py no longer has.
"""
import ast
import glob
import os
import unittest

import support  # noqa: F401  (stubs hardware before netmon is used)
import netmon

KIT = support.CODE_DIR
TESTS = os.path.dirname(os.path.abspath(__file__))
NEW_MODULES = ("netstore", "netprobe", "webapi")


def src(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


def top_names(path):
    """Names a module defines or imports at top level."""
    tree = ast.parse(src(path))
    out = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                for x in ast.walk(t):
                    if isinstance(x, ast.Name):
                        out.add(x.id)
        elif isinstance(n, ast.Import):
            out.update((a.asname or a.name).split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            out.update(a.asname or a.name for a in n.names)
    return out


# (module, name): the stubs that keep tests away from real secrets and hardware (FR-002).
SAFETY_HOOKS = [
    ("netstore", "KEYRING_SERVICE"),
    ("netprobe", "GATEWAY_FINDER"),
    ("netprobe", "arp_table"),
    ("netprobe", "lan_sweep"),
    ("netprobe", "port_open"),
    ("netprobe", "PING_RUNNER"),
    ("netprobe", "WIFI_RUNNER"),
    ("netprobe", "local_ip_towards"),
    ("netprobe", "probe_extender"),
]


class SplitModules(unittest.TestCase):
    def test_new_modules_exist_and_import(self):
        for m in NEW_MODULES:
            self.assertTrue(os.path.isfile(os.path.join(KIT, m + ".py")), m)
            __import__(m)

    def test_new_modules_never_import_netmon(self):                  # FR-005
        for m in NEW_MODULES:
            tree = ast.parse(src(m + ".py"))
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    self.assertNotIn("netmon", [a.name for a in n.names], m)
                elif isinstance(n, ast.ImportFrom):
                    self.assertNotEqual(n.module, "netmon", m)

    def test_netmon_is_smaller(self):
        # 3.15.0 added ~400 lines of features (traffic, timeline, router guard, open ports, extender export);
        # the next split candidate is the views (summary, analytics, family, map).
        self.assertLess(len(src("netmon.py").splitlines()), 3600)


class SafetyStubsInEffect(unittest.TestCase):
    def test_keyring_service_is_the_test_one(self):                   # FR-002
        import netstore
        self.assertEqual(netstore.KEYRING_SERVICE, "netmon-selftest")

    def test_hardware_stubs_are_in_the_owning_module(self):           # FR-002
        import netprobe
        self.assertEqual(netprobe.arp_table(), {})
        self.assertIsNone(netprobe.lan_sweep("192.168.0.10"))
        self.assertIs(netprobe.PING_RUNNER, support._fake_ping_runner)
        self.assertIs(netprobe.WIFI_RUNNER, support._fake_wifi_runner)
        self.assertIs(netprobe.port_open, support._fake_port_open)
        self.assertIs(netprobe.probe_extender, support._fake_probe_extender)
        self.assertEqual(netprobe.local_ip_towards("192.168.0.1"), support.DEMO_PC_IP)
        support.GATEWAY_ANSWER[0] = "192.168.77.1"
        try:
            self.assertEqual(netprobe.GATEWAY_FINDER(), "192.168.77.1")
        finally:
            support.GATEWAY_ANSWER[0] = None

    def test_netmon_keeps_no_stale_copy_of_a_hook(self):              # FR-004
        names = top_names("netmon.py")
        for mod, name in SAFETY_HOOKS:
            self.assertNotIn(name, names, f"netmon.py must use {mod}.{name}, not its own copy")


class NoStaleTestTargets(unittest.TestCase):
    def test_tests_only_replace_names_netmon_has(self):               # FR-003
        own = top_names("netmon.py")
        bad = []
        for path in glob.glob(os.path.join(TESTS, "*.py")):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for n in ast.walk(tree):
                # netmon.X = ...
                if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                                and t.value.id == "netmon" and t.attr not in own):
                            bad.append(f"{os.path.basename(path)}:{n.lineno} netmon.{t.attr} =")
                # patch.object(netmon, "X") / mock.patch("netmon.X")
                if isinstance(n, ast.Call) and n.args:
                    f = n.func
                    fname = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                    if fname == "object" and len(n.args) >= 2:
                        a0, a1 = n.args[0], n.args[1]
                        if (isinstance(a0, ast.Name) and a0.id == "netmon" and isinstance(a1, ast.Constant)
                                and isinstance(a1.value, str) and a1.value not in own):
                            bad.append(f"{os.path.basename(path)}:{n.lineno} patch.object(netmon, {a1.value!r})")
                    elif fname == "patch" and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                        target = n.args[0].value
                        if target.startswith("netmon.") and target.split(".")[1] not in own:
                            bad.append(f"{os.path.basename(path)}:{n.lineno} patch({target!r})")
        self.assertEqual(bad, [], "tests still replace names that moved out of netmon.py")


class Packaging(unittest.TestCase):
    def test_selftest_manifest_and_claude_md_list_new_modules(self):  # FR-006
        pyw, manifest = src("NetMon.pyw"), src("MANIFEST.sha256")
        # CLAUDE.md stays in the build kit only (not in the public repository)
        claude = src("CLAUDE.md") if os.path.isfile(os.path.join(KIT, "CLAUDE.md")) else None
        for m in NEW_MODULES:
            self.assertIn(f'"{m}"', pyw, f"{m} missing from SELFTEST_MODULES")
            self.assertRegex(manifest, rf"\*{m}\.py\b|\s{m}\.py\b")
            if claude is not None:
                self.assertIn(f"{m}.py", claude)
        if claude is not None:
            self.assertIn("netstore.KEYRING_SERVICE", claude)


if __name__ == "__main__":
    unittest.main()
