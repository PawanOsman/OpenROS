#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Run isolated management checks on a disposable OpenROS ISO boot.

    python3 oss/tests/test_management_iso.py --iso oss/build/openros-<version>-x86_64.iso

Uses the same restricted QEMU environment as test_iso.py. No guest ports are
published. The guest generates a throwaway password, keeps it in memory, and
runs the repository's separate WinBox test client against its own loopback.
"""
import argparse
import base64
from pathlib import Path
import subprocess
import sys
import zlib

from test_iso import default_iso, CheckFailed, boot, passed


GUEST = r'''
import base64
from http.client import HTTPConnection, HTTPSConnection
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from wb_client2 import Client, T_DWORD, T_DWORD_ARRAY, m2_serialize
sys.path.insert(0, "/usr/local/bin")
from openros_winbox_codec import M2

LOCAL = "127.0.0.1"


def http(method, path, status, body=None, auth=None, csrf=True):
    c = HTTPConnection(LOCAL, 80, timeout=30)
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    if csrf:
        headers["X-OpenROS-Request"] = "1"
    try:
        c.request(method, path, None if body is None else json.dumps(body), headers)
        res = c.getresponse()
        data = res.read()
        assert res.status == status, (method, path, res.status)
        if path == "/" and status == 200:
            assert b"__NONCE__" not in data and b"OpenROS" in data
            assert "nonce-" in res.getheader("Content-Security-Policy")
            return
        return json.loads(data) if data else None
    finally:
        c.close()


def listeners():
    for _ in range(40):
        seen = set()
        for table in ("tcp", "tcp6", "udp", "udp6"):
            for line in Path("/proc/net", table).read_text().splitlines()[1:]:
                _, local, _, state, *_ = line.split()
                ip, port = local.split(":")
                port = int(port, 16)
                if table.startswith("udp"):
                    assert port != 5678
                    continue
                if state == "0A" and port in (22, 80, 443, 8291, 8728, 8729):
                    assert ip == "0100007F", "management bound outside IPv4 loopback"
                    seen.add(port)
        if {80, 8291, 8728} <= seen:
            return
        time.sleep(0.25)
    raise AssertionError("missing management listener")


def sentence(conn, *words):
    encoded = [w.encode() for w in words]
    assert all(len(w) < 128 for w in encoded)
    conn.sendall(b"".join(bytes([len(w)]) + w for w in encoded) + b"\0")


def reply(stream):
    words = []
    while True:
        n, = stream.read(1)
        if n == 0:
            return words
        if n >= 128:
            assert n < 192
            n = ((n & 63) << 8) + stream.read(1)[0]
        words.append(stream.read(n).decode())


def wire(password, auth):
    with socket.create_connection((LOCAL, 8728), timeout=30) as sock, sock.makefile("rb") as data:
        sentence(sock, "/login", "=name=root", "=password=" + password, ".tag=login")
        assert reply(data) == ["!done", ".tag=login"]
        sentence(sock, "/interface/print", "?name=lo", "=.proplist=name", ".tag=only")
        assert reply(data) == ["!re", ".tag=only", "=name=lo"]
        assert reply(data) == ["!done", ".tag=only"]
        sentence(sock, "/ip/firewall/nat/add", "=chain=srcnat", "=action=masquerade",
                 "=out-interface=ether1", ".tag=add")
        result = reply(data)
        assert result[:2] == ["!done", ".tag=add"]
        ident = next(w[5:] for w in result if w.startswith("=ret=*"))
        row = http("GET", "/rest/ip/firewall/nat/" + ident, 200, auth=auth)
        assert row["action"] == "masquerade" and row["out-interface"] == "ether1"
        sentence(sock, "/ip/firewall/nat/remove", "=.id=" + ident)
        assert reply(data)[0] == "!done"
        assert not http("GET", "/rest/ip/firewall/nat", 200, auth=auth)
        sentence(sock, "/system/unsupported/print", ".tag=unsupported")
        # The reference answers a menu that is not there with two of them.
        for _ in range(2):
            assert reply(data)[:2] == ["!trap", ".tag=unsupported"]
        assert reply(data) == ["!done", ".tag=unsupported"]


def winbox(password):
    client = Client(LOCAL, 8291, "admin", password)
    try:
        client.s.settimeout(60)
        assert client.handshake()
        def request(path, command):
            client.s.sendall(client.encrypt(m2_serialize([
                (T_DWORD_ARRAY, 0xff0001, path), (T_DWORD_ARRAY, 0xff0002, [0, 1]),
                (T_DWORD, 0xff0006, 1), (T_DWORD, 0xff0007, command)])))
            return M2.parse(client.decrypt(client.read_frame()))
        assert request([13, 4], 7).get(0xff0006) == 1
        # Interfaces, whose name has the same field on RouterOS.
        names = [row.get(0x10006) for row in request([20, 0], 0xfe0004).get(0xfe0002)]
        assert b"lo" in names and b"ether1" in names
    finally:
        client.s.close()


def tls(password, auth):
    # These additional instances bind exclusively to guest loopback. Ask the
    # kernel to give their otherwise unused plaintext listeners temporary ports.
    with tempfile.TemporaryDirectory(dir="/run") as root:
        cert, key = Path(root, "cert.pem"), Path(root, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=OpenROS-test", "-addext", "subjectAltName=IP:" + LOCAL,
                        "-keyout", key, "-out", cert], capture_output=True, check=True, timeout=60)
        ctx = ssl.create_default_context(cafile=str(cert))
        options = ["--listen", LOCAL, "--tls-cert", cert, "--tls-key", key]
        processes = []
        try:
            for program, port_arg in (("openros-api", "--http-port"), ("openros-rosapi", "--port")):
                processes.append(subprocess.Popen([program, port_arg, "0", *options],
                    stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL))
            for port in (443, 8729):
                for _ in range(80):
                    try:
                        with socket.create_connection((LOCAL, port), timeout=10) as sock:
                            with ctx.wrap_socket(sock, server_hostname=LOCAL) as conn:
                                assert conn.version() in ("TLSv1.2", "TLSv1.3")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                else:
                    raise AssertionError("TLS listener failed to start")
            c = HTTPSConnection(LOCAL, 443, context=ctx, timeout=30)
            try:
                c.request("GET", "/rest/interface?name=lo&.proplist=name", headers={"Authorization": auth})
                res = c.getresponse()
                assert res.status == 200 and json.loads(res.read()) == [{"name": "lo"}]
            finally:
                c.close()
            with socket.create_connection((LOCAL, 8729), timeout=30) as sock:
                with ctx.wrap_socket(sock, server_hostname=LOCAL) as conn, conn.makefile("rb") as data:
                    sentence(conn, "/login", "=name=root", "=password=" + password)
                    assert reply(data) == ["!done"]
                    sentence(conn, "/system/identity/print", "=.proplist=name")
                    assert reply(data) == ["!re", "=name=managed"]
                    assert reply(data) == ["!done"]
        finally:
            for proc in processes:
                proc.terminate()
                proc.wait(timeout=5)


def rotate(password, auth):
    client = Client(LOCAL, 8291, "admin", password)
    try:
        client.s.settimeout(60)
        assert client.handshake()
        with socket.create_connection((LOCAL, 8728), timeout=30) as sock, sock.makefile("rb") as data:
            sentence(sock, "/login", "=name=root", "=password=" + password)
            assert reply(data) == ["!done"]
            replacement = secrets.token_urlsafe(24)
            subprocess.run(["openros", "password", "--stdin"], input=replacement + "\n",
                           capture_output=True, text=True, check=True, timeout=60)
            sentence(sock, "/interface/print")
            assert reply(data)[0] == "!fatal"
            try:
                client.request([(T_DWORD_ARRAY, 0xff0001, [20, 0]), (T_DWORD, 0xff0007, 0xfe0004)])
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass
            else:
                raise AssertionError("WinBox did not invalidate an active session")
        http("GET", "/api/dashboard", 401, auth=auth)
        new_auth = "Basic " + base64.b64encode(("root:" + replacement).encode()).decode()
        http("GET", "/api/dashboard", 200, auth=new_auth)
        winbox(replacement)
    finally:
        client.s.close()


def main():
    stage = "listeners"
    try:
        listeners()
        for path in ("/", "/api/dashboard", "/rest/interface"):
            http("GET", path, 401)
        http("POST", "/api/exec", 401, {"cmd": "openros system resource"})
        assert not Path("/etc/openros/winbox-users.json").exists()
        print("PASS default-auth")
        stage = "provisioning"
        password = secrets.token_urlsafe(24)
        subprocess.run(["openros", "password", "--stdin"], input=password + "\n",
                       capture_output=True, text=True, check=True, timeout=60)
        store = Path("/etc/openros/winbox-users.json")
        assert store.stat().st_mode & 0o777 == 0o600
        assert password not in store.read_text()
        auth = "Basic " + base64.b64encode(("root:" + password).encode()).decode()
        stage = "dashboard"
        http("GET", "/", 200, auth=auth)
        status = http("GET", "/api/dashboard", 200, auth=auth)
        assert status["resource"]["version"] and status["interfaces"]
        http("POST", "/api/exec", 403, {"cmd": "openros interface print"}, auth, csrf=False)
        http("POST", "/api/exec", 403, {"cmd": "openros system reboot"}, auth)
        assert http("POST", "/api/exec", 200, {"cmd": "openros interface print"}, auth)["rc"] == 0
        stage = "REST"
        http("POST", "/rest/system/identity/set", 200, {"name": "managed"}, auth)
        assert http("GET", "/api/dashboard", 200, auth=auth)["identity"] == "managed"
        rows = http("GET", "/rest/interface?name=lo&.proplist=name", 200, auth=auth)
        assert rows == [{"name": "lo"}]
        address = {"interface": "lo", "address": "192.0.2.1/32"}
        http("PUT", "/rest/ip/address", 201, address, auth)
        path = "/rest/ip/address?address=192.0.2.1%2F32"
        items = http("GET", path, 200, auth=auth)
        assert len(items) == 1 and items[0]["interface"] == "lo"
        http("DELETE", "/rest/ip/address/" + items[0][".id"], 204, auth=auth)
        assert http("GET", path, 200, auth=auth) == []
        entries = "/rest/ip/firewall/address-list"
        rules = "/rest/ip/firewall/filter"
        entry = http("PUT", entries, 201, {"list": "testers", "address": "192.0.2.0/24"}, auth)
        rule = http("PUT", rules, 201, {"chain": "forward", "action": "accept",
                                        "src-address-list": "testers"}, auth)
        assert http("GET", rules + "?src-address-list=testers", 200, auth=auth)[0][".id"] == rule[".id"]
        http("DELETE", rules + "/" + rule[".id"], 204, auth=auth)
        http("DELETE", entries + "/" + entry[".id"], 204, auth=auth)
        print("PASS dashboard-rest")
        stage = "wire"
        wire(password, auth)
        print("PASS wire-query-nat")
        stage = "winbox"
        winbox(password)
        print("PASS winbox-login-interfaces")
        stage = "TLS"
        tls(password, auth)
        print("PASS verified-tls-443-8729")
        stage = "rotate"
        rotate(password, auth)
        print("PASS credential-rotation")
    except Exception as exc:
        # Report the failing stage and line only. Keep passwords and data local.
        import traceback
        # Our own checks of a request carry its method, path and status, and nothing else.
        about = exc.args if isinstance(exc, AssertionError) and isinstance(exc.args[0] if exc.args else None, tuple) else ""
        print("FAIL", stage, type(exc).__name__, [entry.lineno for entry in traceback.extract_tb(exc.__traceback__)], about)


main()
'''


def upload(g, name, data):
    # Compressed chunks stay below the serial terminal's canonical line limit.
    encoded = base64.b64encode(zlib.compress(data, level=9)).decode()
    for start in range(0, len(encoded), 900):
        chunk = encoded[start:start + 900]
        op = ">" if start == 0 else ">>"
        g.check("copy test client", f"umask 077; printf '%s' {chunk} {op} /run/check.b64")
    g.check("unpack test client", "python3 -c 'import base64, zlib, pathlib; p=pathlib.Path; "
            f'p("/run/{name}").write_bytes(zlib.decompress(base64.b64decode(p("/run/check.b64").read_bytes())))' + "'")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    client = Path(__file__).resolve().parents[2] / "wb_client2.py"
    if not args.iso.is_file() or not client.is_file():
        parser.error("The OpenROS ISO and the repository's wb_client2.py fixture are required")
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            upload(guest, "wb_client2.py", client.read_bytes())
            upload(guest, "check_management.py", GUEST.encode())
            output = guest.check("guest management checks", "python3 -B /run/check_management.py", timeout=220)
            for result in ("default-auth", "dashboard-rest", "wire-query-nat", "winbox-login-interfaces",
                           "verified-tls-443-8729", "credential-rotation"):
                if f"PASS {result}" not in output.splitlines():
                    failure = next((s for s in output.splitlines() if s.startswith("FAIL ")), "check incomplete")
                    raise CheckFailed(f"{result} ({failure})")
                passed(result)
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
