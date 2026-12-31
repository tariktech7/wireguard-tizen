#!/usr/bin/env bash
# Offline synthetic integration lab, not a TV test and not gateway configuration.
# Disposable Linux VM/container with CAP_SYS_ADMIN + CAP_NET_ADMIN, kernel wireguard,
# iproute2, wireguard-tools, nftables, util-linux and Python 3 required.
set -euo pipefail
probe(){
  local ok=true x
  for x in ip wg nft unshare mount sysctl python3 bash; do
    command -v "$x" >/dev/null || { echo "missing: $x"; ok=false; }
  done
  python3 - <<'PY' || ok=false
import re
s=open('/proc/self/status').read(); caps=int(re.search(r'^CapEff:\s*(\w+)',s,re.M)[1],16)
if caps & (1<<12|1<<21) != (1<<12|1<<21):
    print("requires effective CAP_NET_ADMIN and CAP_SYS_ADMIN in a disposable Linux VM")
    raise SystemExit(1)
PY
  "$ok"
}
probe || exit 77
[[ "${1:-}" != --preflight ]] || { echo "Tools and capabilities found (kernel feature support not yet tested)."; exit 0; }
# Host never gets a veth, route, firewall rule or wg peer. No physical NIC is moved.
unshare --mount --net --propagation private bash -seu <<'LAB'
set -o pipefail
umask 077
mount -t tmpfs -o mode=755,size=16m tmpfs /run
mkdir -p /run/netns /run/lab
work=/run/lab
cd "$work"
sv=""
clean(){ if [[ -n "$sv" ]]; then kill "$sv" 2>/dev/null || :; wait "$sv" 2>/dev/null || :; fi; for n in client gw home; do ip netns del "$n" 2>/dev/null || :; done; }
trap clean EXIT
for n in client gw home; do ip netns add "$n"; ip -n "$n" link set lo up; done
mkpair(){ ip link add "$1" type veth peer name "$2"; ip link set "$1" netns "$3"; ip link set "$2" netns "$4"; ip -n "$3" link set "$1" up; ip -n "$4" link set "$2" up; }
mkpair lan tv gw client
mkpair wan upstream gw home
g(){ ip netns exec gw "$@"; }
h(){ ip netns exec home "$@"; }
c(){ ip netns exec client "$@"; }
for n in client gw home; do ip netns exec "$n" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0; done
ip -n client addr add 192.0.2.2/30 dev tv
ip -n gw addr add 192.0.2.1/30 dev lan
ip -n client -6 addr add 2001:db8:1::2/64 dev tv nodad
ip -n gw -6 addr add 2001:db8:1::1/64 dev lan nodad
ip -n client route add default via 192.0.2.1
ip -n client -6 route add default via 2001:db8:1::1
ip -n gw addr add 198.51.100.2/30 dev wan
ip -n home addr add 198.51.100.1/30 dev upstream
ip -n gw -6 addr add 2001:db8:2::2/64 dev wan nodad
ip -n home -6 addr add 2001:db8:2::1/64 dev upstream nodad
# The identical synthetic origin is reachable via BOTH WAN and WG paths.
ip -n home addr add 203.0.113.80/32 dev lo
ip -n home -6 addr add 2001:db8:3::80/128 dev lo nodad
ip -n gw route add default via 198.51.100.1 metric 500
ip -n gw -6 route add default via 2001:db8:2::1 metric 500
# No NAT: route back to the TV segment. Explicit route is moved in each phase.
ip -n home route add 192.0.2.0/30 via 198.51.100.2
ip -n home -6 route add 2001:db8:1::/64 via 2001:db8:2::2
g sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for n in gw home; do ip -n "$n" link add wg0 type wireguard; wg genkey > "$n.key"; wg pubkey < "$n.key" > "$n.pub"; done
g wg set wg0 listen-port 51111 private-key "$work/gw.key" peer "$(cat home.pub)" allowed-ips 0.0.0.0/0,::/0 endpoint '[2001:db8:2::1]:51112'
h wg set wg0 listen-port 51112 private-key "$work/home.key" peer "$(cat gw.pub)" allowed-ips 192.0.2.0/30,2001:db8:1::/64
for n in gw home; do ip -n "$n" link set wg0 up; done
cat > net.py <<'PY'
import os, socket as s, socketserver as ss, struct, sys, threading
V4,V6="203.0.113.80","2001:db8:3::80"
N=1024**2
# Synthetic A DNS record and uncached 1 MiB stream on both address families.
q=bytes.fromhex("cafe01000001000000000000")+b"\x05probe\x04test\x00\x00\x01\x00\x01"
res=bytes.fromhex("cafe81800001000100000000")+q[12:]+bytes.fromhex("c00c00010001000000000004")+s.inet_aton(V4)
class Stream(ss.BaseRequestHandler):
    def handle(self):
        if self.request.recv(1)==b"!": self.request.sendall(b"x"*N)
class DNS(ss.BaseRequestHandler):
    def handle(self):
        data, sock=self.request
        if data==q: sock.sendto(res,self.client_address)
def server():
    sv=[]
    for fam,ip in [(s.AF_INET,V4),(s.AF_INET6,V6)]:
        for cls,H,port in [(ss.ThreadingTCPServer,Stream,10980),(ss.UDPServer,DNS,1053)]:
            srv=type("Server",(cls,),{"address_family":fam,"allow_reuse_address":True})((ip,port),H)
            sv.append(srv); threading.Thread(target=srv.serve_forever,daemon=True).start()
    open("ready","w").close()
    threading.Event().wait()
def client(ip,proto):
    fam=s.AF_INET6 if ":" in ip else s.AF_INET
    with s.socket(fam,s.SOCK_DGRAM if proto=="dns" else s.SOCK_STREAM) as a:
        a.settimeout(2)
        if proto=="dns":
            a.connect((ip,1053)); a.send(q)
            if a.recv(1024)!=res: raise RuntimeError("DNS response incorrect")
        else:
            a.connect((ip,10980)); a.sendall(b"!"); got=0
            while b:=a.recv(65536):
                if b.strip(b"x"): raise RuntimeError("corrupt payload")
                got+=len(b)
            if got!=N: raise RuntimeError("wrong transfer size")
if sys.argv[1]=="serve": server()
else: client(V4 if sys.argv[1]=="4" else V6,sys.argv[2])
PY
ip netns exec home python3 -B net.py serve & sv=$!
for i in {1..100}; do test -e ready && break; kill -0 "$sv"; sleep .05; done
test -e ready || { echo 'server did not start'; exit 1; }
tests_ok(){ for fam in 4 6; do for proto in data dns; do c python3 -B net.py "$fam" "$proto"; done; done; }
# Count only TV->WAN forwarding drops, with no synthetic traffic other than the test.
dropped(){
  g nft -j list chain inet tvgate forward | python3 -c 'import json,sys
rules = [item["rule"] for item in json.load(sys.stdin)["nftables"] if "rule" in item]
rule, = [r for r in rules if r.get("comment") == "tv_wan_drop"]
print(next(e["counter"]["packets"] for e in rule["expr"] if "counter" in e))'
}
tests_fail(){
  local fam proto before after
  for fam in 4 6; do
    for proto in data dns; do
      # Don't mistake an unavailable origin for a successful fail-closed check.
      h python3 -B net.py "$fam" "$proto"
      before=$(dropped); test -n "$before"
      if c python3 -B net.py "$fam" "$proto" >/dev/null 2>&1; then
        echo "LEAK: IPv$fam $proto"; return 1
      fi
      after=$(dropped)
      test "$after" -gt "$before" || { echo "No firewall deny evidence: IPv$fam $proto"; return 1; }
    done
  done
}
rx(){ g wg show wg0 transfer | awk '{sum += $2} END{print sum+0}'; }
# Control: bare forwarding works; same destination and identical byte payload, zero WG RX.
start=$(rx); tests_ok; test "$(rx)" -eq "$start"
echo "PASS direct baseline: both DNS/streams succeed, WG RX unchanged."
# Gate forwarding strictly by TV->tunnel; no established WAN rule. Probe both families.
g nft -f - <<'NFT'
table inet tvgate {
 chain forward {
  type filter hook forward priority 0; policy drop;
  iifname "lan" oifname "wg0" accept
  iifname "wg0" oifname "lan" ct state established,related accept
  iifname "lan" oifname "wan" counter drop comment "tv_wan_drop"
 }
}
NFT
ip -n gw route add default dev wg0 metric 10
ip -n gw -6 route add default dev wg0 metric 10
ip -n home route replace 192.0.2.0/30 dev wg0
ip -n home -6 route replace 2001:db8:1::/64 dev wg0
start=$(rx); tests_ok; diff=$(( $(rx) - start )); test "$diff" -ge 2097152
echo "PASS full tunnel: two 1 MiB client streams and DNS over IPv4/IPv6; peer RX delta=$diff."
# Simulate a tunnel lost while a usable WAN remains, including a working return path.
ip -n gw route del default dev wg0 metric 10
ip -n gw -6 route del default dev wg0 metric 10
ip -n home route replace 192.0.2.0/30 via 198.51.100.2
ip -n home -6 route replace 2001:db8:1::/64 via 2001:db8:2::2
ip -n gw link set wg0 down
tests_fail
test "$(dropped)" -ge 4
echo "PASS tunnel down: both new DNS queries and both new client streams fail; WAN denied."
LAB
