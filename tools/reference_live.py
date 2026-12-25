#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record what the reference lists while it is at work: its connections, neighbors, sessions and routes.

A new router has nothing in those menus, and nobody can add an item to them. This tool starts two reference routers
that are linked to each other and to nothing else, sets both up to talk with each other in as many ways as it can,
and records each menu that then lists something. The result is docs/reference/live-<version>.json, from which
reference_model.py takes the columns, the flags and the order of those menus. Both routers are thrown away.
See docs/REFERENCE-LAB.md.

--keep leaves the two running after the recording, with the ports printed.
"""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_inventory as inventory
import reference_lab as lab

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/reference"
LINKS = (2, 3, 4, 5)
WIRE = 33900
# Ports of the first router that only this tool uses.
MORE = {"proxy": (28880, 8080), "socks": (28180, 1080)}
SHIFT = {"a": 5000, "b": 6000}
# Menus whose content is the router's own and says nothing about their form, or that are recorded elsewhere.
APART = ("app", "dude", "file", "log", "certificate/builtin", "console", "iot", "system/default-configuration", "system/history",
         "system/package", "user")
LEGEND = re.compile(r"Flags: (?:.|\n(?= {7}))*")
# Keys the two routers made. No listing shows them.
KEYS = re.compile(r"private-key|preshared-key|(?:auth|enc)-key|password|secret")
# The passwords of two routers that nobody can reach and that end with the recording.
WORD = "lab-only-1"
PHASES = [
    # Addresses, names and routing.
    """ab /ip firewall connection tracking set enabled=yes
a /system identity set name=lab-a
b /system identity set name=lab-b
a /ip address add address=10.9.0.1/24 interface=ether2
b /ip address add address=10.9.0.2/24 interface=ether2
a /ip address add address=10.8.0.1/24 interface=ether3
a /ipv6 address add address=fd09::1/64 interface=ether2 advertise=yes
b /ipv6 address add address=fd09::2/64 interface=ether2 advertise=no
ab /interface bridge add name=lo1
a /ip address add address=1.1.1.1/32 interface=lo1
b /ip address add address=2.2.2.2/32 interface=lo1
ab /ipv6 firewall filter add chain=input action=accept connection-state=established
b /ip dns set allow-remote-requests=yes
b /ip dns static add name=a.lab address=10.9.0.2 ttl=1h
b /ip dns static add name=a.lab address=fd09::2 type=AAAA ttl=1h
b /ip dns static add name=c.lab cname=a.lab type=CNAME
b /ip dns static add name=t.lab text="hello lab" type=TXT
b /ip dns static add name=m.lab mx-exchange=a.lab mx-preference=10 type=MX
a /ip dns set servers=10.9.0.2 allow-remote-requests=yes
a /routing ospf instance add name=o1 router-id=1.1.1.1
b /routing ospf instance add name=o1 router-id=2.2.2.2
a /routing ospf instance add name=o3 router-id=1.1.1.1 version=3
b /routing ospf instance add name=o3 router-id=2.2.2.2 version=3
ab /routing ospf area add name=bb instance=o1
ab /routing ospf area add name=b3 instance=o3
ab /routing ospf interface-template add interfaces=ether2,lo1 area=bb use-bfd=yes
ab /routing ospf interface-template add interfaces=ether2 area=b3
a /mpls ldp add lsr-id=1.1.1.1 transport-addresses=1.1.1.1 afi=ip
b /mpls ldp add lsr-id=2.2.2.2 transport-addresses=2.2.2.2 afi=ip
ab /mpls ldp interface add interface=ether2
a /routing bgp instance add name=b1 as=65001 router-id=1.1.1.1
b /routing bgp instance add name=b1 as=65002 router-id=2.2.2.2
a /routing bgp connection add name=c1 instance=b1 remote.address=10.9.0.2 local.role=ebgp output.redistribute=connected use-bfd=yes
b /routing bgp connection add name=c1 instance=b1 remote.address=10.9.0.1 local.role=ebgp output.redistribute=connected use-bfd=yes
ab /routing rip instance add name=r1 redistribute=connected
ab /routing rip interface-template add interfaces=ether2 instance=r1
a /routing isis instance add name=i1 areas=49.0001 system-id=0000.0000.0001 afi=ip
b /routing isis instance add name=i1 areas=49.0001 system-id=0000.0000.0002 afi=ip
ab /routing isis interface-template add instance=i1 interfaces=ether2 levels=l1,l2
ab /routing bfd configuration add interfaces=ether2
ab /routing pimsm instance add name=p1 vrf=main
ab /routing pimsm interface-template add instance=p1 interfaces=ether2,lo1
a /routing pimsm bsr candidate add instance=p1 address=1.1.1.1%lo1
a /routing pimsm bsr rp-candidate add instance=p1 address=1.1.1.1%lo1
ab /routing gmp add interfaces=ether2 groups=239.1.1.1
b /routing gmp add interfaces=ether2 groups=239.1.1.2
a /routing filter rule add chain=lab rule="accept"
a /routing filter select-rule add chain=lab do-where=lab""",
    # Certificates, sign-ins and services.
    f"""a /certificate add name=ca common-name=ca key-usage=key-cert-sign,crl-sign key-size=2048
a /certificate sign ca
a /certificate add name=srv common-name=10.9.0.1 key-size=2048
a /certificate sign srv ca=ca
a /certificate scep-server add ca-cert=ca path=/scep/lab
a /certificate scep-server otp generate minutes-valid=60
a /ip pool add name=pp ranges=10.7.0.10-10.7.0.50
a /ip pool add name=p3 ranges=10.8.0.10-10.8.0.50
a /ipv6 pool add name=p6 prefix=fd10::/48 prefix-length=64
a /ppp profile add name=lab local-address=10.7.0.1 remote-address=pp dns-server=10.9.0.1 rate-limit=1M/2M
a /ppp secret add name=one password={WORD} profile=lab
a /ppp secret add name=two password={WORD} profile=lab
a /ppp secret add name=three password={WORD} profile=lab
a /ppp secret add name=four password={WORD} profile=lab
a /interface pptp-server server set enabled=yes default-profile=lab
a /interface l2tp-server server set enabled=yes default-profile=lab use-ipsec=yes ipsec-secret={WORD}
a /interface sstp-server server set enabled=yes default-profile=lab certificate=srv authentication=mschap2
a /interface ovpn-server server add name=ov1 default-profile=lab certificate=srv disabled=no
a /interface pppoe-server server add service-name=lab interface=ether2 default-profile=lab disabled=no
b /interface pptp-client add name=pt1 connect-to=10.9.0.1 user=one password={WORD} disabled=no
b /interface pppoe-client add name=pe1 interface=ether2 user=two password={WORD} disabled=no
b /interface l2tp-client add name=l21 connect-to=10.9.0.1 user=um1 password={WORD} use-ipsec=yes ipsec-secret={WORD} disabled=no
b /interface sstp-client add name=ss1 connect-to=10.9.0.1 user=three password={WORD} authentication=mschap2 disabled=no
b /interface ovpn-client add name=ov1 connect-to=10.9.0.1 user=four password={WORD} disabled=no
a /ppp l2tp-secret add address=10.9.0.9/32 secret={WORD}
a /user-manager set enabled=yes
a /user-manager router add name=self address=127.0.0.1 shared-secret={WORD}
a /user-manager user add name=um1 password={WORD}
a /radius add service=ppp,dot1x address=127.0.0.1 secret={WORD}
a /ppp aaa set use-radius=yes accounting=yes
a /interface dot1x server add interface=ether4 accounting=yes
b /interface dot1x client add interface=ether4 eap-methods=eap-mschapv2 identity=um1 password={WORD}
a /ip ipsec peer add name=pb address=10.9.0.2/32 exchange-mode=ike2
b /ip ipsec peer add name=pa address=10.9.0.1/32 exchange-mode=ike2
a /ip ipsec identity add peer=pb secret={WORD}
b /ip ipsec identity add peer=pa secret={WORD}
a /ip ipsec policy add peer=pb tunnel=yes src-address=1.1.1.1/32 dst-address=2.2.2.2/32
b /ip ipsec policy add peer=pa tunnel=yes src-address=2.2.2.2/32 dst-address=1.1.1.1/32
a /ip ipsec key rsa generate-key name=k1 key-size=2048
a /ip dhcp-server add name=d3 interface=ether3 address-pool=p3 disabled=no
a /ip dhcp-server network add address=10.8.0.0/24 gateway=10.8.0.1
b /ip dhcp-client add interface=ether3 add-default-route=no
a /ipv6 dhcp-server add name=d6 interface=ether2 prefix-pool=p6
b /ipv6 dhcp-client add interface=ether2 request=prefix pool-name=got6
a /ip hotspot profile add name=hp hotspot-address=10.8.0.1 login-by=http-pap,cookie dns-name=hot.lab
a /ip hotspot user add name=guest password={WORD}
a /ip hotspot add name=h1 interface=ether3 profile=hp address-pool=none disabled=no
a /ip kid-control add name=kid mon=0s-1d
a /ip kid-control device add name=dev1 user=kid mac-address=52:54:00:77:01:03
a /ip proxy set enabled=yes port=8080 cache-on-disk=no max-cache-size=4096 cache-administrator=lab
a /ip socks set enabled=yes port=1080 version=5
a /tool bandwidth-server set enabled=yes authenticate=no
a /tool netwatch add host=10.9.0.2 interval=5s
a /ip firewall address-list add list=lab address=192.0.2.7 timeout=1h
a /ip firewall nat add chain=srcnat action=masquerade out-interface=ether3
a /ip firewall nat add chain=dstnat protocol=tcp dst-address=10.9.0.1 dst-port=8899 action=dst-nat to-addresses=10.8.0.50 to-ports=80
a /ip firewall filter add chain=forward action=fasttrack-connection connection-state=established
a /ip firewall mangle add chain=prerouting action=mark-connection new-connection-mark=labmark protocol=tcp dst-port=8899""",
    # Bridges and tunnels.
    """ab /interface vxlan add name=vx1 vni=10 port=8472
a /interface vxlan vteps add interface=vx1 remote-ip=10.9.0.2
b /interface vxlan vteps add interface=vx1 remote-ip=10.9.0.1
ab /interface bridge add name=bx protocol-mode=mstp vlan-filtering=yes igmp-snooping=yes mvrp=yes
ab /interface bridge port add bridge=bx interface=vx1
ab /interface bridge vlan add bridge=bx vlan-ids=100 tagged=bx,vx1
ab /interface vlan add name=v100 interface=bx vlan-id=100
a /ip address add address=10.6.0.1/24 interface=v100
b /ip address add address=10.6.0.2/24 interface=v100
b /routing gmp add interfaces=v100 groups=239.1.1.3
a /interface bridge msti add bridge=bx identifier=1 vlan-mapping=100
a /interface bridge port mst-override add interface=vx1 identifier=1 priority=0x40
a /interface detect-internet set detect-interface-list=all internet-interface-list=all lan-interface-list=all wan-interface-list=all
a /interface vpls add name=vp1 peer=2.2.2.2 vpls-id=1:1 disabled=no
b /interface vpls add name=vp1 peer=1.1.1.1 vpls-id=1:1 disabled=no
ab /interface vrrp add name=vr1 interface=ether2 vrid=9
ab /ip address add address=10.9.0.9/32 interface=vr1
a /interface gre add name=gre1 remote-address=10.9.0.2 local-address=10.9.0.1
b /interface gre add name=gre1 remote-address=10.9.0.1 local-address=10.9.0.2
a /interface eoip add name=eo1 remote-address=10.9.0.2 tunnel-id=7
b /interface eoip add name=eo1 remote-address=10.9.0.1 tunnel-id=7
ab /interface mesh add name=mesh1
ab /interface mesh port add mesh=mesh1 interface=ether5
a /ip address add address=10.5.0.1/24 interface=mesh1
b /ip address add address=10.5.0.2/24 interface=mesh1
ab /interface wireguard add name=wg1 listen-port=13231
a /ip address add address=10.4.0.1/24 interface=wg1
b /ip address add address=10.4.0.2/24 interface=wg1"""]
# Disabled items beside the running ones, for the listings in which all letters show.
MIXED = f"""a /interface eoip add name=xe remote-address=10.9.0.77 tunnel-id=77 disabled=yes
a /interface gre add name=xg remote-address=10.9.0.77 disabled=yes
a /interface vlan add name=xv interface=ether3 vlan-id=77 disabled=yes
a /interface vlan add name=xv2 interface=ether3 vlan-id=78 disabled=no
a /interface vrrp add name=xr interface=ether3 vrid=77 disabled=yes
a /interface wireguard add name=xw listen-port=7777 disabled=yes
a /interface vxlan add name=xx vni=77 port=8472 disabled=yes
a /interface vpls add name=xp peer=2.2.2.77 vpls-id=7:7 disabled=yes
a /interface mesh add name=xm disabled=yes
a /interface pptp-server add name=ps1 user=ww disabled=no
a /interface pptp-server add name=ps2 user=wx disabled=yes
a /ip address add address=10.77.0.1/24 interface=ether3 disabled=yes
a /ip arp add address=10.9.0.78 interface=ether2 mac-address=02:00:00:00:00:78 disabled=yes
a /ip dhcp-server lease add address=10.8.0.33 mac-address=02:00:00:00:00:33
a /ip dhcp-server lease add address=10.8.0.34 mac-address=02:00:00:00:00:34 disabled=yes
a /ip dhcp-server add name=xd interface=lo1 address-pool=p3 disabled=yes
a /ip firewall filter add chain=xx action=accept disabled=yes
a /ip firewall mangle add chain=prerouting action=passthrough
a /ip firewall mangle add chain=prerouting action=accept disabled=yes
a /ip firewall nat add chain=dstnat action=redirect protocol=tcp dst-port=80 hotspot=local-dst to-ports=99
a /ip ipsec peer add name=xi address=10.9.0.88 disabled=yes
a /ip ipsec identity add peer=xi secret={WORD} disabled=yes
a /ip route add dst-address=10.99.0.0/16 gateway=10.9.0.2
a /ip route add dst-address=10.98.0.0/16 gateway=10.9.0.2 disabled=yes
a /ip route add dst-address=10.97.0.0/16 gateway=10.9.0.2 distance=200
a /ip route add dst-address=10.97.0.0/16 gateway=10.9.0.2 distance=201
a /ipv6 pool add name=xq prefix=fd77::/48 prefix-length=64
a /ipv6 address add address=fd77::1/64 interface=ether3 disabled=yes
a /queue simple add name=xs target=10.8.0.0/24 disabled=yes
a /queue simple add name=xs2 target=10.8.0.0/24 max-limit=1M/2500k
a /ip kid-control device add name=dev2 user=kid mac-address=02:00:00:00:00:35
a /interface bridge vlan add bridge=bx vlan-ids=200 tagged=bx disabled=yes
a /interface bridge host add bridge=bx interface=vx1 mac-address=02:00:00:00:00:36 vid=100
a /interface bridge mdb add bridge=bx group=239.9.9.9 interface=vx1 vid=100
a /routing ospf interface-template add interfaces=ether3 area=bb disabled=yes
a /mpls ldp accept-filter add prefix=10.0.0.0/8 accept=yes disabled=yes
a /radius add service=login address=127.0.0.9 disabled=yes
a /certificate add name=xc common-name=xc
a /ip hotspot add name=xh interface=lo1 disabled=yes
a /ip dns static add name=x.lab address=1.2.3.4 disabled=yes
a /interface pppoe-server server add service-name=xx interface=ether3 disabled=yes
a /tool netwatch add host=10.9.0.99 disabled=yes
b /interface pptp-client add name=xa connect-to=10.9.0.77 user=x disabled=yes
b /interface sstp-client add name=xb connect-to=10.9.0.77 user=x disabled=yes
b /interface l2tp-client add name=xc connect-to=10.9.0.77 user=x disabled=yes
b /interface pppoe-client add name=xd interface=ether3 user=x disabled=yes
b /interface ovpn-client add name=xo connect-to=10.9.0.77 user=x disabled=yes
b /ip dhcp-client add interface=ether2 disabled=yes
b /ipv6 dhcp-client add interface=ether3 request=prefix pool-name=xx disabled=yes
a /interface gre6 add name=g61 remote-address=fd09::2 local-address=fd09::1
a /interface gre6 add name=g62 remote-address=fd09::22 disabled=yes
a /interface eoipv6 add name=e61 remote-address=fd09::2 local-address=fd09::1 tunnel-id=61
a /interface eoipv6 add name=e62 remote-address=fd09::22 tunnel-id=62 disabled=yes
a /interface ipip add name=i41 remote-address=10.9.0.2 local-address=10.9.0.1
a /interface ipip add name=i42 remote-address=10.9.0.77 disabled=yes
a /interface ipipv6 add name=i61 remote-address=fd09::2 local-address=fd09::1
a /interface ipipv6 add name=i62 remote-address=fd09::22 disabled=yes
a /interface 6to4 add name=t41 remote-address=10.9.0.2 local-address=10.9.0.1
a /interface 6to4 add name=t42 remote-address=10.9.0.77 disabled=yes
a /interface veth add name=ve1 address=10.55.0.2/24 gateway=10.55.0.1
a /interface veth add name=ve2 address=10.56.0.2/24 gateway=10.56.0.1 disabled=yes
a /interface macvlan add name=mv1 interface=ether3
a /interface macvlan add name=mv2 interface=ether3 disabled=yes
a /interface l2tp-ether add name=le1 connect-to=10.9.0.2 disabled=no
a /interface l2tp-ether add name=le2 connect-to=10.9.0.77 disabled=yes
a /interface ovpn-server add name=os1 user=wq
a /interface ovpn-server add name=os2 user=wr disabled=yes
a /interface ethernet disable ether4
a /interface bridge port add bridge=lo1 interface=xv disabled=yes
a /interface vrrp add name=xr2 interface=ether3 vrid=78 group-authority=vr1
a /ip dhcp-server lease set [find address=10.8.0.33] block-access=yes
a /routing rule add dst-address=10.0.0.0/8 action=lookup table=main"""
# Two rules with every matcher a firewall table takes, for the names, the order and the forms of all of them.
MATCHERS = ("""src-address=1.1.1.1 dst-address=2.2.2.2 src-address-list=a dst-address-list=b in-interface=ether2 out-interface=ether3
in-interface-list=all out-interface-list=all packet-size=100-200 connection-state=new ttl=equal:5 dscp=3 tcp-flags=syn
time=0s-1d,sun,mon,tue,wed,thu,fri,sat content=abc log=yes log-prefix=x tls-host=abc limit=5,5:packet connection-mark=no-mark
packet-mark=no-mark routing-mark=main src-address-type=local dst-address-type=local random=5 nth=2,1 psd=21,3s,3,1 src-port=1
dst-port=2 port=3 hotspot=auth""", """src-address=1.1.1.1 dst-limit=1,5,dst-address/1m40s per-connection-classifier=src-address:2/0
connection-bytes=0-100 connection-limit=5,32 connection-rate=0-1k connection-type=ftp connection-nat-state=srcnat tcp-mss=100-200
fragment=no ipv4-options=any ipsec-policy=in,none ingress-priority=1 priority=2 in-bridge-port=vx1 out-bridge-port=vx1
in-bridge-port-list=all out-bridge-port-list=all src-mac-address=02:00:00:00:00:01 realm=1 dst-port=2 hotspot=auth
limit=5,5:packet""")
# What makes entries that do not last. It runs right before the recording.
TRAFFIC = f"""a :resolve a.lab
a :resolve a.lab type=ipv6
a :put [:resolve c.lab]
a /ping 2.2.2.2 count=2 src-address=1.1.1.1
a /ping 10.6.0.2 count=2
b /ping 10.4.0.1 count=2
a /ping 10.5.0.2 count=2
a /ping 239.1.1.2 count=2 src-address=1.1.1.1
b /tool fetch url="http://10.8.0.1/login?username=guest&password={WORD}" keep-result=no
b /tool fetch url="http://10.9.0.1:8899/" keep-result=no
a /tool sniffer set filter-interface=ether2 memory-limit=100
a /tool sniffer start
a :delay 3s
a /tool sniffer stop"""
# Commands that run on while the menus are read.
RUNNING = [("b", "/tool bandwidth-test address=10.9.0.1 duration=90s direction=receive protocol=tcp"),
           ("a", "/tool netwatch print interval=1s")]


@contextmanager
def pair(folder):
    """Two reference routers, each with a management card of its own and wires to the other."""
    running = []

    def command(name):
        ports = {key: (host + SHIFT[name], guest) for key, (host, guest) in {**lab.PORTS, **MORE}.items()}
        # The router keeps the name of a card by its address, and the prepared one knows only the first.
        words = ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max", "-m", "512", "-smp", "2",
                 "-drive", f"if=ide,format=qcow2,file={folder / 'ready.qcow2'}", "-snapshot", "-display", "none", "-monitor", "none",
                 "-serial", "null", "-nic", "user,restrict=on,model=e1000," + ",".join(
                     f"hostfwd=tcp:127.0.0.1:{host}-:{guest}" for host, guest in ports.values())]
        for at in LINKS:
            words += ["-nic", f"socket,model=e1000,mac=52:54:00:77:0{'ab'.index(name)}:0{at}," + (
                "listen" if name == "a" else "connect") + f"=127.0.0.1:{WIRE + at}"]
        return words
    try:
        for name in SHIFT:
            running.append(subprocess.Popen(command(name), stdin=subprocess.DEVNULL, **lab._identity()))
            time.sleep(1)  # The first one has to listen before the second one connects.
        yield {name: Session(name, running[at]) for at, name in enumerate(SHIFT)}
    finally:
        for process in running:
            process.terminate()
        for process in running:
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()


class Session:
    def __init__(self, name, process):
        self.name, self.process, self.link = name, process, None

    @property
    def api(self):
        until = time.monotonic() + 120
        while self.link is None:
            try:
                self.link = lab.Api(lab.PORTS["api"][0] + SHIFT[self.name], timeout=40)
            except (OSError, lab.LabError, lab.ApiError):
                if time.monotonic() > until or self.process.poll() is not None:
                    raise lab.LabError(f"router {self.name} does not answer") from None
                time.sleep(1)
        return self.link

    def call(self, path, **attributes):
        try:
            return self.api.call(path, **attributes)
        except (OSError, lab.LabError):
            self.link.close()
            self.link = None
            raise lab.LabError(f"{path}: no answer") from None

    def run(self, line):
        return "".join(row.get("ret", "") for row in self.call("/execute", script=line, **{"as-string": ""})).replace("\r", "")


def setup(routers, text):
    for line in text.splitlines():
        names, line = line.split(" ", 1)
        for name in names:
            try:
                answer = routers[name].run(line)
            except (lab.ApiError, lab.LabError) as exc:
                answer = str(exc)
            if re.search(r"\((?:/|line )", answer) or "failure" in answer or "error" in answer:
                print(f"{name} {line}: {answer.strip().splitlines()[-1]}", file=sys.stderr)


def tunnel(routers):
    """The two ends of the WireGuard tunnel need each other's key."""
    keys = {name: router.call("/interface/wireguard/print")[0]["public-key"] for name, router in routers.items()}
    for name, other, at in (("a", "b", "2"), ("b", "a", "1")):
        routers[name].call("/interface/wireguard/peers/add", interface="wg1", **{
            "public-key": keys[other], "allowed-address": f"10.4.0.{at}/32", "endpoint-address": f"10.9.0.{at}", "endpoint-port": "13231"})


def clients():
    """A session through the proxy and one through the SOCKS server of the first router, open while the menus are read."""
    held = []
    for key, first in (("proxy", b"GET http://10.9.0.2/ HTTP/1.1\r\nHost: 10.9.0.2\r\n\r\n"), ("socks", b"\x05\x01\x00")):
        try:
            link = socket.create_connection(("127.0.0.1", MORE[key][0] + SHIFT["a"]), timeout=5)
            link.sendall(first)
            answer = link.recv(4096)
            if key == "socks" and answer[:2] == b"\x05\x00":
                link.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("10.9.0.2") + (80).to_bytes(2, "big"))
                link.recv(100)
            held.append(link)
        except OSError as exc:
            print(f"{key}: {exc}", file=sys.stderr)
    return held


def steady(router, name):
    """The rows of a menu and its two listings, all from a moment in which nothing changed."""
    line = "/" + name.replace("/", " ")
    for _ in range(25):
        before = router.call("/" + name + "/print")
        found = {"print": router.run(line + " print"), "detail": router.run(line + " print detail")}
        if before == router.call("/" + name + "/print"):
            break
    else:
        found["moving"] = True
    return {"rows": before, **found} if before else None


def tidy(text):
    lines = [line.rstrip() for line in text.split("\n")]
    return "\n".join(lines).strip("\n")


def record(routers, tree, known):
    menus = {}
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        if "print" not in node or any(name == part or name.startswith(part + "/") for part in APART):
            continue
        if known.get(name) and not known[name]["table"] and (known[name].get("rest") or {}).get("kind") != "list":
            continue
        for at, router in routers.items():
            try:
                found = steady(router, name)
            except (lab.ApiError, lab.LabError) as exc:
                print(f"{name}: {str(exc).splitlines()[0]}", file=sys.stderr)
                break
            if found is None:
                continue
            found.update({key: tidy(found[key]) for key in ("print", "detail")})
            if found["print"] == tidy((known.get(name) or {}).get("print") or "") or len(found["rows"]) > 64:
                continue
            for row in found["rows"]:
                for key in inventory.PRIVATE & row.keys():
                    # As long as what it stands for, so that the lines of the listing still break where they did.
                    masked = "<" + "varies".ljust(len(row[key]) - 2, "~") + ">" if row[key] else "<varies>"
                    for part in ("print", "detail"):
                        found[part] = found[part].replace(row[key], masked) if row[key] else found[part]
                    row[key] = masked
                for key in row:
                    if row[key] not in ("", "true", "false") and KEYS.fullmatch(key) and row[key] not in found["print"] + found["detail"]:
                        row[key] = "<varies>"
            menus.setdefault(name, {})[at] = found
    return menus


def rules(router, tree):
    """Add the two rules to each table, in a chain that nothing jumps to, without the matchers the table refuses."""
    for family in ("ip", "ipv6"):
        for table in ("filter", "nat", "mangle", "raw"):
            for at, matchers in enumerate(MATCHERS):
                if family == "ipv6":
                    matchers = matchers.replace("1.1.1.1", "fd01::1").replace("2.2.2.2", "fd01::2")
                words = [word for word in matchers.split() if word.split("=")[0] in tree[family]["firewall"][table]["add"]]
                line = f"/{family} firewall {table} add chain=xy action=accept protocol=tcp comment=many{at} "
                while answer := router.run(line + " ".join(words)).strip():
                    refused = [word for word in words if re.search(rf"\b{word.split('=')[0]}\b", answer)]
                    if not refused:
                        print(f"{line}: {answer.splitlines()[-1]}", file=sys.stderr)
                        break
                    words.remove(refused[0])


def mixed(routers, tree, menus, known):
    """The listings again with a disabled copy of an item in each menu, so that letters stand beside each other.
    They are recorded as those of the routers a+ and b+."""
    setup(routers, MIXED)
    rules(routers["a"], tree)
    for name in sorted(menus):
        node = tree
        for part in name.split("/"):
            node = node[part]
        words = node.get("add", {})
        if not {"disabled", "copy-from"} <= words.keys() or name.split("/")[0] in ("user", "system"):
            continue
        for at, found in menus[name].items():
            own = [row for row in found["rows"] if row.get("dynamic") != "true" and row.get("builtin") != "true"]
            if own:
                try:
                    routers[at].call(f"/{name}/add", **{"copy-from": own[0][".id"], "disabled": "yes"},
                                     **({"name": "copy"} if "name" in words else {}))
                except (lab.ApiError, lab.LabError):
                    pass  # A menu that takes no second item of the kind.
    time.sleep(5)
    for name, entry in record(routers, tree, known).items():
        for at, found in entry.items():
            before = menus.get(name, {}).get(at)
            if not before or LEGEND.match(found["detail"]) and LEGEND.match(found["detail"])[0] != (LEGEND.match(before["detail"]) or [""])[0]:
                menus.setdefault(name, {})[at + "+"] = found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--keep", action="store_true", help="leave both routers running until this command is interrupted")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    console = json.loads((OUT / f"console-{args.reference}.json").read_text(encoding="utf-8"))
    state = json.loads((OUT / f"state-{args.reference}.json").read_text(encoding="utf-8"))["menus"]

    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        with pair(args.lab) as routers:
            for phase in PHASES:
                setup(routers, phase)
            tunnel(routers)
            print("set up. Waiting for the sessions between the two", flush=True)
            time.sleep(75)
            setup(routers, TRAFFIC)
            for name, line in RUNNING:
                routers[name].call("/execute", script=line)
            held = clients()
            menus = record(routers, console["tree"], state)
            mixed(routers, console["tree"], menus, state)
            for link in held:
                link.close()
            file = args.out / f"live-{args.reference}.json"
            file.write_text(json.dumps({"format": 1, "source": console["source"], "menus": menus}, indent=0, sort_keys=True) + "\n")
            moving = sorted(name for name, entry in menus.items() for found in entry.values() if found.get("moving"))
            print(f"{len(menus)} menus -> {file}" + (f". Changed while they were read: {' '.join(moving)}" if moving else ""), flush=True)
            if args.keep:
                for name, shift in SHIFT.items():
                    print(f"router {name}: " + ", ".join(f"{key} 127.0.0.1:{host + shift}" for key, (host, _) in lab.PORTS.items()), flush=True)
                signal.pause()
    except KeyboardInterrupt:
        return 130
    except lab.LabError as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
