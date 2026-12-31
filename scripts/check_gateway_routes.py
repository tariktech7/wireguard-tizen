#!/usr/bin/env python3
"""Read-only Linux route preflight, not a tunnel/TV/kill-switch verifier.
Input: one small JSON object on stdin. Never supply a WireGuard profile or keys.
See scripts/GATEWAY-PREFLIGHT.md. Output contains fixed labels only.
"""
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

ALLOWED = {"tv_if", "wg_if", "tv_ip", "test_ip", "peer_ip", "tv_mark", "peer_mark"}


def parse(data):
    if not isinstance(data, dict) or set(data) - ALLOWED:
        raise ValueError()
    clean = {}
    for key in ("tv_if", "wg_if"):
        name = data[key]
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name):
            raise ValueError()
        clean[key] = name
    if clean["tv_if"] == clean["wg_if"]:
        raise ValueError()
    for key in ("tv_ip", "test_ip", "peer_ip"):
        value = data[key]
        if not isinstance(value, str) or "%" in value:
            raise ValueError()
        address = ipaddress.ip_address(value)
        if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
            raise ValueError()
        clean[key] = address
    if clean["tv_ip"].version != clean["test_ip"].version:
        raise ValueError()
    for key in ("tv_mark", "peer_mark"):
        if key in data:
            value = data[key]
            if type(value) is not int or not 0 <= value <= 0xffffffff:
                raise ValueError()
            clean[key] = value
    return clean


def ip_query(args):
    # All arguments validated, no shell. Suppress iproute2 errors (may contain addresses).
    try:
        p = subprocess.run(["ip", "-j", *args], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=3, check=True)
        rows = json.loads(p.stdout)
        return rows[0] if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def forwarding(version):
    name = "/proc/sys/net/ipv4/ip_forward" if version == 4 else "/proc/sys/net/ipv6/conf/all/forwarding"
    try:
        return {"0": "off", "1": "on"}.get(Path(name).read_text().strip(), "unknown")
    except OSError:
        return "unknown"


def inspect(c, query=ip_query, read_forwarding=forwarding):
    tv, wg = c["tv_if"], c["wg_if"]
    family = c["test_ip"].version
    ingress = query(["link", "show", "dev", tv])
    tun = query(["-d", "link", "show", "dev", wg])
    info = tun.get("linkinfo") or {}
    kind = info.get("info_kind") if isinstance(info, dict) else None
    packet = [f"-{family}", "route", "get", str(c["test_ip"]), "from", str(c["tv_ip"]), "iif", tv]
    endpoint = [f"-{c['peer_ip'].version}", "route", "get", str(c["peer_ip"])]
    if "tv_mark" in c:
        packet += ["mark", str(c["tv_mark"])]
    if "peer_mark" in c:
        endpoint += ["mark", str(c["peer_mark"])]
    egress = query(packet).get("dev")
    outer = query(endpoint).get("dev")
    return {
        "tv_ingress_exists": "yes" if ingress.get("ifname") == tv else "unknown",
        "vpn_device_kind": "wireguard" if kind == "wireguard" else "other" if kind else "unknown",
        "ip_forwarding_for_test_family": read_forwarding(family),
        "test_route_lookup": "selected_vpn_interface" if egress == wg else "other_interface" if egress else "unknown",
        "peer_endpoint_lookup": "via_vpn_interface" if outer == wg else "outside_vpn_interface" if outer else "unknown",
        "vpn_down_blocking": "not_tested",
        "dns_and_other_ip_family": "not_tested",
        "actual_tv_traffic": "not_tested",
    }


def main():
    try:
        if len(sys.argv) != 1:
            raise ValueError()
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError()
        print(json.dumps(inspect(parse(json.loads(raw))), sort_keys=True))
    except (ValueError, KeyError, TypeError, RecursionError):
        print('{"result":"invalid_input"}')
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
