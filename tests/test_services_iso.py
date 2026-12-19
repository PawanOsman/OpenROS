#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exercise ancillary services and transfer a non-secret export to another VM."""
import argparse
import base64
from pathlib import Path
import shlex
import subprocess
import sys

from test_iso import default_iso, boot, passed, CheckFailed


def check_network(g):
    g.check("boot network state", "test ! -e /run/openros-replay-errors && cat /proc/sys/net/ipv4/ip_forward",
            pattern="^1$")
    g.check("VRF", "ip -d link show vrftest", pattern="vrf table 12")
    g.check("queue class", "tc class show dev br0", pattern=r"rate 5Mbit")
    g.check("ingress police", "tc filter show dev br0 ingress", pattern=r"rate 6Mbit")
    g.check("address", "ip -br -4 addr show dev br0", pattern=r"192\.0\.2\.1/24")
    g.check("masquerade", "nft list chain ip openros_nat srcnat", pattern="masquerade")
    g.check("filter", "nft list chain inet openros forward", pattern=r"@addr_.*drop")
    g.check("DHCP options", "grep -h 'option:router,192.0.2.1' /run/*dhcp*.conf")
    g.check("WireGuard listen port", "wg show wgtest listen-port", pattern="^13233$")


def check_routing(g):
    g.check("FRR processes", "pgrep -x bgpd; pgrep -x ospfd; pgrep -x zebra")
    g.check("BGP config", "vtysh -c 'show running-config'", pattern=r"^router bgp 65001")
    g.check("OSPF config", "vtysh -c 'show running-config'", pattern=r"^router ospf")
    g.check("OSPF daemon", "vtysh -c 'show ip ospf'", pattern=r"192\.0\.2\.1")


def services(iso):
    with boot(iso, False) as g:
        g.cli("ip dhcp-client disable interface=eth0")
        g.check("lease removed", "test ! -e /run/openros-dhcp-eth0; test -z \"$(ip -4 route show proto 16)\"")
        g.cli("ip dhcp-client enable interface=eth0")
        g.check("lease reacquired", "for i in 1 2 3 4 5; do ip -4 -o addr show dev eth0 | grep -q 10.0.2.15/24 "
                "&& exit 0; sleep 1; done; exit 1")
        # QEMU restrict=on can omit the router option. Exercise that hook with
        # an explicit gateway and check that it preserves a static address.
        g.check("DHCP gateway", "ip link add probe type dummy; ip link set probe up; "
                "ip addr add 172.23.1.1/24 dev probe; "
                "env interface=probe ip=172.23.0.5 subnet=255.255.255.0 router=172.23.0.1 "
                "/etc/openros/udhcpc.script bound; ip route show dev probe proto 16", pattern="default.*172.23.0.1")
        g.check("DHCP deconfigure", "env interface=probe /etc/openros/udhcpc.script deconfig; "
                "test -z \"$(ip route show dev probe proto 16)\"; ip -4 -o addr show dev probe | grep 172.23.1.1/24; "
                "ip link del probe")
        passed("WAN lease release and reacquisition")
        for line in [
            "/interface/bridge/add name=br0",
            "/ip/address/add address=192.0.2.1/24 interface=br0",
            "/ip/pool/add name=pool1 ranges=192.0.2.5-192.0.2.100",
            "/ip/dhcp-server/add interface=br0 address-pool=pool1",
            "/ip/dhcp-server/network/add address=192.0.2.0/24 gateway=192.0.2.1 dns-server=192.0.2.1",
            "/ip/dns/set allow-remote-requests=yes",
            "/ip/firewall/nat/add chain=srcnat out-interface=eth0 action=masquerade",
            "/ip/firewall/address-list/add list=lab address=198.51.100.7",
            "/ip/firewall/filter/add chain=forward src-address-list=lab action=drop comment='lab check'",
            "/interface/wireguard/add name=wgtest listen-port=13233",
            "queue simple add name=q target=br0 max-limit=5M/6M",
            "ip vrf add name=vrftest table=12",
        ]:
            g.cli(line)
        check_network(g)
        passed("VRF, simple queue, network options and slash menus")
        g.cli("/export file=lab")
        g.cli("/import file-name=lab.rsc dry-run", pattern=r"syntax checked")
        g.check("redacted export", "if grep -Fq -f /etc/wireguard/wgtest.key /rw/lab.rsc; then exit 1; fi")
        export = g.check("read export", "base64 -w0 /rw/lab.rsc").strip()
        base64.b64decode(export, validate=True)
        public = g.check("public key", "wg show wgtest public-key").strip()
        g.check("reject script", "printf '%s\\n' '/system identity set name=invalid' '/system reboot' >/rw/bad.rsc")
        g.cli("/import file-name=bad", status=1)
        g.check("no partial import of unknown menus", "test \"$(hostname)\" != invalid")
        passed("Export redaction, syntax check and rejected script")
        g.cli("service frr enable", pattern="complete")
        g.check("FRR configure", "vtysh -c 'configure terminal' -c 'router bgp 65001' "
                "-c 'bgp router-id 192.0.2.1' -c 'exit' -c 'router ospf' -c 'ospf router-id 192.0.2.1' "
                "-c 'end' -c 'write memory'")
        check_routing(g)
        passed("FRR startup and local BGP and OSPF configuration")
        g.check("Open vSwitch bridge", "ovs-vsctl --timeout=5 add-br ovs0; ip link show dev ovs0")
        g.check("offline image", "tar -C /usr -cf /tmp/sample.tar bin/busybox; "
                "podman import --change 'CMD [\"/bin/busybox\",\"echo\",\"worked\"]' /tmp/sample.tar localhost/sample:0.2")
        g.cli("container add image=localhost/sample:0.2 name=smoke")
        g.check("offline container", "podman wait smoke; podman logs smoke", pattern=r"^worked$")
        passed("Open vSwitch bridge and offline BusyBox container")
        g.reboot()
        check_network(g)
        check_routing(g)
        if g.check("persistent public key", "wg show wgtest public-key").strip() != public:
            raise CheckFailed("WireGuard key changed during reboot")
        passed("FRR, VRF, queue and WireGuard identity survived reboot")

    with boot(iso, False) as g:
        g.check("transfer export", "printf %s " + shlex.quote(export) + " | base64 -d >/rw/new.rsc")
        g.cli("/import file-name=new", pattern="imported")
        check_network(g)
        if g.check("new WireGuard key", "wg show wgtest public-key").strip() == public:
            raise CheckFailed("configuration export cloned private identity")
        passed("Second machine imported network settings with an independent WireGuard key")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    try:
        services(parser.parse_args().iso.resolve(strict=True))
    except (CheckFailed, OSError, subprocess.CalledProcessError) as error:
        print("FAIL", error, file=sys.stderr)
        sys.exit(1)
