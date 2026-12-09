"""Network of a cell (A, B2): own network namespace `cell-N` (ip netns), closed = lo only;
open/allow = veth pair vcNh (VM side) / vcNc (cell side), NAT to the uplink, and one own nftables
table `inet cell_N` (never touches other tables, never flushes the ruleset):
  - nothing from the cell to the VM itself (input chain drop), no IPv6 at all;
  - forward only to the uplink; DNS only to 10.0.2.3; drop 10.0.2.2 (= server loopback via slirp),
    RFC1918, CGNAT, loopback, link-local, multicast, reserved;
  - allow: only the IPv4 addresses resolved from the `allow HOST` lines at cell start (+ DNS).
B1 uses the host network (no namespace)."""
import ipaddress
import os
import socket

from cellcommon import DNS, CellError, run

DROP_V4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
           "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
           "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]
SUBNET = ipaddress.IPv4Network("10.88.0.0/16")  # one /30 per cell: index = N mod 16384


def names(n):
    return f"cell-{n}", f"vc{n}h", f"vc{n}c"


def addrs(n):
    base = int(SUBNET.network_address) + (n % 16384) * 4
    return str(ipaddress.IPv4Address(base + 1)), str(ipaddress.IPv4Address(base + 2))


def uplink():
    out = run(["ip", "-4", "route", "show", "default"]).stdout.split()
    if "dev" not in out:
        raise CellError("no IPv4 default route in the VM")
    return out[out.index("dev") + 1]


def _blocked(ip):
    a = ipaddress.IPv4Address(ip)
    return any(a in ipaddress.IPv4Network(p) for p in DROP_V4)


def resolve_allow(hosts):
    """IPv4 addresses of the allow hosts, resolved once now; private/reserved ones are dropped."""
    ips = set()
    for h in hosts:
        try:
            ips.add(str(ipaddress.IPv4Address(h)))
            continue
        except ValueError:
            pass
        try:
            for *_, sa in socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_STREAM):
                ips.add(sa[0])
        except socket.gaierror as e:
            raise CellError(f"allow {h}: cannot resolve: {e}") from None
    return sorted((ip for ip in ips if not _blocked(ip)), key=lambda s: ipaddress.IPv4Address(s))


def nft_rules(n, up, cip, mode, ips):
    _, h, _ = names(n)
    drop = ", ".join(DROP_V4)
    if mode == "allow":
        elems = f" elements = {{ {', '.join(ips)} }};" if ips else ""
        allow_set = f"set allowed {{ type ipv4_addr;{elems} }}"
        out_rules = f'iifname "{h}" ip daddr @allowed accept\n    iifname "{h}" drop'
    else:
        allow_set = ""
        out_rules = f'iifname "{h}" accept'
    return f"""table inet cell_{n} {{
  {allow_set}
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname "{h}" drop
  }}
  chain output {{
    type filter hook output priority -10; policy accept;
    oifname "{h}" ct state established,related accept
    oifname "{h}" drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    iifname "{h}" meta nfproto ipv6 drop
    oifname "{h}" meta nfproto ipv6 drop
    iifname "{h}" ip saddr != {cip} drop
    iifname "{h}" oifname "{up}" ip daddr {DNS} udp dport 53 accept
    iifname "{h}" oifname "{up}" ip daddr {DNS} tcp dport 53 accept
    iifname "{h}" ip daddr {{ {drop} }} drop
    iifname "{h}" oifname != "{up}" drop
    {out_rules}
    oifname "{h}" ct state established,related accept
    oifname "{h}" drop
  }}
  chain postrouting {{
    type nat hook postrouting priority 100; policy accept;
    oifname "{up}" ip saddr {cip} masquerade
  }}
}}
"""


def _sysctl_in_ns(ns, key, value):
    run(["ip", "netns", "exec", ns, "sysctl", "-q", "-w", f"{key}={value}"])


def setup(rec):
    """Create the namespace (and for open/allow the veth, NAT and the nft table).
    Returns the list of allowed IPs (allow mode) or []."""
    n = rec["cell"]
    mode = rec["network"]
    ns, h, c = names(n)
    run(["ip", "netns", "add", ns])
    run(["ip", "-n", ns, "link", "set", "lo", "up"])
    if mode == "closed":
        return []
    with open("/proc/sys/net/ipv4/ip_forward") as f:
        if f.read().strip() != "1":
            with open("/proc/sys/net/ipv4/ip_forward", "w") as w:
                w.write("1")
    up = uplink()
    hip, cip = addrs(n)
    ips = resolve_allow(rec["description"]["allow"]) if mode == "allow" else []
    run(["ip", "link", "add", h, "type", "veth", "peer", "name", c, "netns", ns])
    run(["sysctl", "-q", "-w", f"net.ipv6.conf.{h}.disable_ipv6=1"])
    run(["ip", "addr", "add", f"{hip}/30", "dev", h])
    run(["ip", "link", "set", h, "up"])
    _sysctl_in_ns(ns, f"net.ipv6.conf.{c}.disable_ipv6", 1)
    run(["ip", "-n", ns, "addr", "add", f"{cip}/30", "dev", c])
    run(["ip", "-n", ns, "link", "set", c, "up"])
    run(["ip", "-n", ns, "route", "add", "default", "via", hip])
    run(["nft", "-f", "-"], input=nft_rules(n, up, cip, mode, ips))
    return ips


def teardown(n):
    ns, h, _ = names(n)
    run(["nft", "delete", "table", "inet", f"cell_{n}"], check=False)
    run(["ip", "link", "del", h], check=False)
    run(["ip", "netns", "del", ns], check=False)


def leftovers(n):
    """What of the cell's network still exists (empty list = all gone)."""
    ns, h, _ = names(n)
    left = []
    if os.path.exists(f"/run/netns/{ns}"):
        left.append(f"netns {ns}")
    if os.path.exists(f"/sys/class/net/{h}"):
        left.append(f"link {h}")
    if run(["nft", "list", "table", "inet", f"cell_{n}"], check=False).returncode == 0:
        left.append(f"nft table inet cell_{n}")
    return left
