#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS ISO packet and persistence checks. Run on Linux (including WSL2).

    python3 oss/tests/test_iso.py [--iso path/to/openros.iso] [--uefi]

Requires qemu-system-x86_64 and mkfs.ext4, plus OVMF for --uefi. No root
required. The host only prepares a disposable image and talks to QEMU's serial
port. A and B are network namespaces inside the guest, with separate veth
pairs for the bridge and routed networks. Only OpenROS configures the router.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time


class CheckFailed(Exception):
    pass


def default_iso():
    root = Path(__file__).resolve().parents[1]
    release = (root / "config/release.conf").read_text()
    version = re.search(r'^OPENROS_VERSION="([a-zA-Z0-9_.-]+)"$', release, re.M)
    if not version:
        raise ValueError("Missing OpenROS version in release.conf")
    return root / "build" / f"openros-{version[1]}-x86_64.iso"


def refused(output):
    """Whether the console said that a command failed. It says why, and shows no exit status."""
    return re.search(r"\(line \d+ column \d+\)|^(?:Script Error: |failure: |bad |expected |invalid |input does not match |no such |syntax error)",
                     output, re.M)


def passed(name):
    print("PASS", name, flush=True)


class Guest:
    def __init__(self, process):
        self.process = process

    def prompt(self, label, timeout=30):
        deadline = time.monotonic() + timeout
        data = bytearray()
        while b"openros> " not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise CheckFailed(f"{label} timed out waiting for the OpenROS prompt")
            chunk = os.read(self.process.stdout.fileno(), 16384)
            if not chunk:
                raise CheckFailed(f"{label} lost the QEMU serial console")
            data.extend(chunk)
        # Never echo the console transcript. It can contain initial credentials.
        return data.decode(errors="replace").replace("\r", "")

    def send(self, line):
        self.process.stdin.write((line + "\n").encode())
        self.process.stdin.flush()

    def check(self, label, cmd, *, status=0, pattern=None, timeout=30):
        # The serial terminal can echo our input. Only match output between
        # markers whose literal strings never occur in the command itself.
        self.send(f"!printf '\\n__%s__\\n' START; (set -e; {cmd}); "
                  "printf '\\n__%s_%d__\\n' END \"$?\"")
        transcript = self.prompt(label, timeout)
        match = re.search(r"__START__\n(.*?)\n__END_(\d+)__", transcript, re.S)
        if not match:
            raise CheckFailed(f"{label} returned no command status")
        output, rc = match.groups()
        # iproute2 colors just the address on a tty, leaving /prefix outside.
        output = re.sub(r"\x1b\[[\d;]*m", "", output)
        if int(rc) != status:
            raise CheckFailed(f"{label} exited {rc}, expected {status}")
        if pattern and not re.search(pattern, output, re.M):
            raise CheckFailed(f"{label} did not return the expected result")
        return output

    def cli(self, command, **kwargs):
        # Only log the command path, never the values of keys or credentials.
        label = " ".join(w for w in command.split()[:3] if "=" not in w)
        return self.check(label, "openros " + command, **kwargs)

    def ping(self, label, destination, *, blocked=False, routed=False):
        received = 0 if blocked else 2
        output = self.check(label, f"ip netns exec a ping -n -i 0.25 -c 2 -W 2 {destination}",
                            status=1 if blocked else 0,
                            pattern=rf"2 packets transmitted, {received} received")
        if routed and output.count("ttl=63") != 2:
            raise CheckFailed(f"{label} did not traverse exactly one router")

    def reboot(self):
        old = self.check("first boot ID", "cat /proc/sys/kernel/random/boot_id").strip()
        # Keep the console occupied while PID 1 handles the request. A failed
        # request would return the previous prompt, so verify the kernel boot ID.
        self.send("!openros system reboot && sleep 15")
        self.prompt("second boot", 180)
        new = self.check("second boot ID", "cat /proc/sys/kernel/random/boot_id").strip()
        if old == new:
            raise CheckFailed("system reboot did not start a new kernel")


@contextmanager
def boot(iso, uefi, *, template=None, second_nic=0, wires=()):
    """Start the image. More network cards are all on one cable, which has no other machine. wires are cables to another
    guest: ("listen", port) here and ("connect", port) in the guest that starts later."""
    with tempfile.TemporaryDirectory(prefix="openros-test-") as directory:
        root = Path(directory)
        fmt = "qcow2" if template else "raw"
        disk = root / ("state." + fmt)
        if template:
            shutil.copyfile(template, disk)
        else:
            with disk.open("xb") as stream:
                stream.truncate(128 * 1024 * 1024)
        cmd = ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max",
               "-m", "1024", "-smp", "2", "-boot", "order=d", "-cdrom", str(iso),
               "-drive", f"if=virtio,format={fmt},file={disk}",
               "-nic", "user,restrict=on,model=virtio-net-pci",
               "-display", "none", "-monitor", "none", "-serial", "stdio"]
        for number in range(second_nic):
            cmd += ["-netdev", f"hubport,id=lan{number},hubid=1", "-device", f"virtio-net-pci,netdev=lan{number}"]
        for number, (side, port) in enumerate(wires):
            cmd += ["-netdev", f"socket,id=wire{number},{side}=127.0.0.1:{port}", "-device",
                    f"virtio-net-pci,netdev=wire{number},mac=52:54:00:{'5a' if side == 'listen' else '5b'}:00:{number + 2:02x}"]
        if uefi:
            ovmf = Path("/usr/share/OVMF")
            variables = root / "vars.fd"
            shutil.copyfile(ovmf / "OVMF_VARS_4M.fd", variables)
            cmd.extend(["-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}/OVMF_CODE_4M.fd",
                        "-drive", f"if=pflash,format=raw,file={variables}"])
        # WSL build shells sometimes run as root. Drop privileges in child
        # processes without changing any host user or device permissions.
        kwargs = {"cwd": root}
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            kvm = Path("/dev/kvm")
            group = kvm.stat().st_gid if kvm.exists() else None
            kwargs.update(user=user.pw_uid, group=user.pw_gid, extra_groups=[group] if group else [])
            for path in [*root.iterdir(), root]:
                os.chown(path, user.pw_uid, user.pw_gid)
        if not template:
            subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "OPENROS-DATA", str(disk)],
                           check=True, **kwargs)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kwargs) as process:
            try:
                guest = Guest(process)
                guest.prompt("initial boot", 180)
                yield guest
            finally:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()


def bridge(g, restored=False):
    if not restored:
        g.cli("interface add bridge name=brtest")
    for ns in ("a", "b"):
        uplink, peer = f"bp{ns}", f"host{ns}"
        addr = "172.16.10.2" if ns == "a" else "172.16.10.3"
        if not restored:
            g.cli(f"interface add veth name={uplink} peer={peer}")
            g.cli(f"interface set {uplink} up")
            g.cli(f"interface bridge port brtest --port {uplink}")
        g.check("bridge client " + ns, f"ip netns add {ns}; ip -n {ns} link set lo up; "
                f"ip link set {peer} netns {ns}; ip -n {ns} link set {peer} up; "
                f"ip -n {ns} addr add {addr}/24 dev {peer}")
    if not restored:
        g.cli("interface set brtest up")
    g.ping("bridge between A and B", "172.16.10.3")
    if not restored:
        passed("Bridge forwarding")
        g.cli("interface add vlan name=vlan20 link=brtest vlan-id=20")
        g.cli("interface set vlan20 up")
        g.cli("ip address add vlan20 172.16.20.1/24")
    g.check("VLAN client", "ip -n a link add link hosta name tag20 type vlan id 20; "
            "ip -n a link set tag20 up; ip -n a addr add 172.16.20.2/24 dev tag20")
    g.ping("tagged request", "172.16.20.1")
    g.cli("tool ping 172.16.20.2 --count 2", pattern=r"2 packets transmitted, 2 received")
    if not restored:
        passed("VLAN 20 in both directions")


def route(g, restored=False):
    for ns, port, peer, subnet, number in (
            ("a", "lanA", "client", "192.0.2", 1),
            ("b", "lanB", "server", "198.51.100", 2)):
        if not restored:
            g.cli(f"interface add veth name={port} peer={peer}")
            g.cli(f"interface set {port} up")
            g.cli(f"ip address add {port} {subnet}.1/24")
            g.cli(f"ipv6 address add {port} 2001:db8:{number}::1/64")
        g.check("routed client " + ns, f"ip link set {peer} netns {ns}; ip -n {ns} link set {peer} up; "
                f"ip -n {ns} addr add {subnet}.2/24 dev {peer}; "
                f"ip -n {ns} route add default via {subnet}.1; "
                f"ip -n {ns} -6 addr add 2001:db8:{number}::2/64 dev {peer} nodad; "
                f"ip -n {ns} -6 route add default via 2001:db8:{number}::1")
    g.check("remote loopback", "ip -n b addr add 203.0.113.9/32 dev lo")
    if not restored:
        g.cli("ip route add 203.0.113.0/24 gateway=198.51.100.2")
    else:
        # With B's return route gone again, the restored masquerade rule is
        # required for the static next-hop packet to reach A.
        g.check("remove B return route", "ip -n b route del default")
    g.ping("static route", "203.0.113.9", routed=True)
    if not restored:
        passed("IPv4 static next hop")
    g.check("wait for IPv6 DAD", "sleep 2")
    g.ping("IPv6 forwarding", "2001:db8:2::2")
    if not restored:
        passed("IPv6 forwarding")


def firewall(g):
    g.cli("ip firewall address-list add list=clients address=192.0.2.2")
    g.cli("ip firewall address-list print --json", pattern=r"192\.0\.2\.2")
    g.cli("ip firewall filter add chain=forward action=drop protocol=icmp src-address-list=clients")
    g.ping("deny ICMP", "203.0.113.9", blocked=True)
    g.cli("ip firewall address-list remove 0")
    g.ping("empty address list", "203.0.113.9", routed=True)
    g.cli("ip firewall address-list add list=clients address=192.0.2.0/24")
    g.ping("subnet match", "203.0.113.9", blocked=True)
    g.cli("ip firewall filter remove 0")
    g.ping("restore ICMP", "203.0.113.9", routed=True)
    passed("Forward filter, address list membership, subnet match and removal")
    g.check("remove B return route", "ip -n b route del default")
    g.ping("without NAT", "198.51.100.2", blocked=True)
    g.cli("ip firewall nat add chain=srcnat out-interface=lanB action=masquerade src-address-list=clients")
    g.ping("with NAT", "198.51.100.2", routed=True)
    passed("Source masquerade without a return route")
    g.ping("before destination translation", "203.0.113.44", blocked=True)
    g.cli("ip firewall nat add chain=dstnat in-interface=lanA dst-address=203.0.113.44 "
          "protocol=icmp action=dst-nat to-addresses=198.51.100.2")
    g.ping("destination translation", "203.0.113.44", routed=True)
    passed("Destination NAT")


def wan(g):
    g.check("WAN DHCP", "for i in 1 2 3 4 5 6 7 8; do "
            "ip -4 -o addr show dev ether1 | grep -Fq 10.0.2.15/24 && exit 0; sleep 1; done; exit 1")
    try:
        leases = json.loads(g.cli("ip dhcp-client print --json"))
    except json.JSONDecodeError:
        raise CheckFailed("DHCP client status was not valid JSON") from None
    expected = {"interface": "ether1", "status": "bound", "address": "10.0.2.15/24"}
    if not isinstance(leases, list) or not any(
            isinstance(row, dict) and all(row.get(k) == v for k, v in expected.items()) for row in leases):
        raise CheckFailed("CLI DHCP client status does not match the bound ether1 lease")


def services(g):
    g.check("port names", "test -d /sys/class/net/ether1 && ! test -e /sys/class/net/eth0")
    g.check("system log", "logger openros-log-check; for i in 1 2 3 4 5; do "
            "grep -q openros-log-check /var/log/messages && exit 0; sleep 1; done; exit 1")
    running = "pgrep -f '[b]in/openros-winbox --managed' || true"
    g.check("service recovery", f"old=$({running}); test -n \"$old\" || exit 2; kill -9 $old; "
            f"for i in 1 2 3 4 5 6 7 8; do new=$({running}); test -n \"$new\" && test \"$new\" != \"$old\" && exit 0; "
            "sleep 1; done; exit 1")
    passed("Port names, one system log, and a killed service comes back")


def lan(g, restored=False):
    if not restored:
        g.cli("ip pool add name=pool ranges=192.0.2.100-192.0.2.110")
        g.cli("ip dhcp-server add interface=lanA address-pool=pool gateway=192.0.2.1")
    # Accept an ACK, leaving our client's static test address intact.
    g.check("DHCP client", "ip netns exec a busybox udhcpc -i client -s /bin/true -f -q -n -t 4 -T 2",
            pattern=r"lease of 192\.0\.2\.(10[0-9]|110) obtained from 192\.0\.2\.1")
    # The second client owns a stable MAC. Its reservation is outside the
    # dynamic range, so an ordinary lease cannot accidentally pass this test.
    mac = "02:00:00:00:02:55"
    if not restored:
        passed("Custom DHCP pool")
        g.cli(f"ip dhcp-server lease add mac-address={mac} address=192.0.2.55 server=lanA")
    g.check("reserved client interface",
            f"ip -n a link add link client name reserved address {mac} type macvlan mode bridge; "
            "ip -n a link set reserved up")
    g.check("reserved DHCP client", "ip netns exec a busybox udhcpc -i reserved -s /bin/true -f -q -n -t 4 -T 2",
            pattern=r"lease of 192\.0\.2\.55 obtained from 192\.0\.2\.1")
    dig = "ip netns exec a dig @192.0.2.1 localhost. A +short +time=1 +tries=2"
    if not restored:
        passed("DHCP reservation for a second client outside the dynamic pool")
        g.check("DNS closed by default", f"if {dig} | grep -Fxq 127.0.0.1; then exit 1; fi")
        g.cli("ip dns set allow-remote-requests=yes")
    g.check("DNS client", dig, pattern=r"^127\.0\.0\.1$")
    if not restored:
        passed("DNS closed by default, enabled for LAN client")


def wireguard(g, restored=False):
    # Only the *client* fixture key lives outside the managed configuration.
    # It never leaves the disposable guest, even across the reboot.
    if not restored:
        g.check("WireGuard keys", "umask 077; wg genkey > /tmp/wgr; wg genkey > /rw/test-client.key")
        g.cli('interface add wireguard name=wgtest listen-port=51821 key="$(cat /tmp/wgr)" '
              'peer="key=$(wg pubkey < /rw/test-client.key),allowed=10.60.0.2/32"')
        g.cli("ip address add wgtest 10.60.0.1/24")
        g.cli("interface set wgtest up")
        g.check("WireGuard public key", 'test "$(wg show wgtest public-key)" = "$(wg pubkey < /tmp/wgr)"')
        g.check("record server public key", "wg show wgtest public-key > /rw/test-server.pub")
        g.check("another peer", "wg genkey | wg pubkey > /tmp/other.pub")
        g.cli('interface wireguard peers add interface=wgtest public-key="$(cat /tmp/other.pub)" '
              'allowed-address=10.60.0.0/24,10.60.0.2/32')
        g.check("the first peer keeps its address",
                'wg show wgtest allowed-ips | grep -F "$(wg pubkey < /rw/test-client.key)" | grep -qF 10.60.0.2/32')
        g.cli('interface wireguard peers remove interface=wgtest public-key="$(cat /tmp/other.pub)"')
    g.check("original peer retained",
            'test "$(wg show wgtest peers)" = "$(wg pubkey < /rw/test-client.key)"')
    g.check("WireGuard client", "ip -n a link add wgA type wireguard; "
            'ip netns exec a wg set wgA private-key /rw/test-client.key peer "$(cat /rw/test-server.pub)" '
            "endpoint 192.0.2.1:51821 allowed-ips 10.60.0.1/32; "
            "ip -n a addr add 10.60.0.2/24 dev wgA; ip -n a link set wgA up")
    g.ping("WireGuard tunnel", "10.60.0.1")
    if not restored:
        passed("WireGuard address stays with the first peer, original peer and tunnel traffic verified")


def persistence(g):
    # The image must list its own packages, each with every component it needs.
    listed = json.loads(g.cli("system package print --json"))
    if not listed or any(row["status"] != "enabled" for row in listed):
        raise CheckFailed("the image has a missing, disabled or degraded package")
    g.cli("system identity set checkname")
    g.cli("ip firewall address-list add list=blocked address=198.51.100.2")
    g.cli("ip firewall filter add chain=forward protocol=icmp dst-address-list=blocked action=drop")
    g.ping("selective filter", "198.51.100.2", blocked=True)
    g.reboot()
    wan(g)
    g.check("restored hostname", "hostname", pattern=r"^checkname$")
    g.check("restored bridge", "test -d /sys/class/net/brtest/bridge")
    g.check("restored address", "ip -4 -o addr show dev vlan20", pattern=r"172\.16\.20\.1/24")
    g.check("restored filter", "nft list chain inet openros forward", pattern=r"icmp.*drop")
    g.check("restored NAT", "nft list chain ip openros_nat srcnat", pattern=r"lanB.*masquerade")
    g.cli("ip firewall address-list print --json", pattern=r"198\.51\.100\.2")
    passed("Reboot restored identity, bridge, VLAN address, filter and NAT")
    # Only recreate the test clients. Do not issue configuration operations
    # to the router after the reboot.
    bridge(g, restored=True)
    route(g, restored=True)
    g.ping("restored selective filter", "198.51.100.2", blocked=True)
    lan(g, restored=True)
    wireguard(g, restored=True)
    passed("Restored bridge, VLAN, IPv4, IPv6, NAT, filter, dynamic and reserved DHCP, DNS and WireGuard")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true", help="boot with OVMF instead of BIOS")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("--iso must be a regular file")
    try:
        with boot(args.iso.resolve(), args.uefi) as g:
            g.check("persistent drive", "grep -q ' /rw ext4 rw' /proc/mounts")
            wan(g)
            passed(("UEFI" if args.uefi else "BIOS") + " boot and bound WAN DHCP status")
            services(g)
            g.cli("ip address add absent0 192.0.2.5/24", status=1)
            g.cli("ip firewall nat add chain=srcnat action=drop", status=1)
            passed("Rejected nonexistent interface and invalid NAT action")
            bridge(g)
            route(g)
            firewall(g)
            lan(g)
            wireguard(g)
            persistence(g)
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
