import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

script = Path(__file__).resolve().parents[1] / "check_gateway_routes.py"
spec = importlib.util.spec_from_file_location("gateway_routes", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sample = dict(tv_if="br-tv", wg_if="wg-tv", tv_ip="192.0.2.10", test_ip="198.51.100.10",
              peer_ip="2001:db8::100")


class RouteChecks(unittest.TestCase):
    def test_selected(self):
        calls = []
        def query(args):
            calls.append(args)
            return [{"ifname": "br-tv"}, {"linkinfo": {"info_kind": "wireguard"}},
                    {"dev": "wg-tv"}, {"dev": "wan"}][len(calls)-1]
        r = mod.inspect(mod.parse(dict(sample, tv_mark=10, peer_mark=11)), query, lambda v: "on")
        self.assertEqual(calls[2], ["-4","route","get",sample["test_ip"],"from",sample["tv_ip"],
                                    "iif","br-tv","mark","10"])
        self.assertEqual(calls[3], ["-6","route","get",sample["peer_ip"],"mark","11"])
        self.assertEqual(r["test_route_lookup"], "selected_vpn_interface")
        self.assertEqual(r["peer_endpoint_lookup"], "outside_vpn_interface")
        self.assertTrue(all(r[k] == "not_tested" for k in ("actual_tv_traffic","vpn_down_blocking","dns_and_other_ip_family")))
        for value in sample.values():
            self.assertNotIn(value, json.dumps(r))

    def test_unknown(self):
        r = mod.inspect(mod.parse(sample), lambda a: {}, lambda v: "unknown")
        self.assertEqual(r["test_route_lookup"], "unknown")
        self.assertEqual(r["vpn_device_kind"], "unknown")

    def test_wrong_interface(self):
        r = mod.inspect(mod.parse(sample), lambda a: {"dev": "wan"}, lambda v: "off")
        self.assertEqual(r["test_route_lookup"], "other_interface")

    def test_bad_inputs(self):
        for change in ({"tv_if":"../../x"},{"wg_if":"br-tv"},{"test_ip":"2001:db8::3"},
                       {"peer_ip":"fe80::1%lo"},{"tv_mark":True},{"profile":"private"},
                       {"wg_if":"-anything"},{"tv_ip":42}):
            with self.subTest(change=change), self.assertRaises((ValueError,TypeError)):
                mod.parse(dict(sample, **change))

    def test_no_accidental_secret_output(self):
        p = subprocess.run([sys.executable,str(script)],input=b'{"privateKey":"SYNTHETIC_SECRET"}',
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout.strip(), b'{"result":"invalid_input"}')
        self.assertEqual(p.stderr, b'')


if __name__ == "__main__":
    unittest.main()
