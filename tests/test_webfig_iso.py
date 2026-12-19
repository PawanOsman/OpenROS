#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Headless browser checks for a disposable OpenROS ISO in a private Linux network.

    uv run --no-project --with playwright python -B oss/tests/test_webfig_iso.py --iso FILE

Requires Google Chrome or Chromium, QEMU and permission to create a network
namespace. No host NIC or existing browser profile is shared with the test.
"""
import argparse
from contextlib import contextmanager
from pathlib import Path
import os
import pwd
import secrets
import shutil
import subprocess
import tempfile
import sys

from test_iso import Guest, default_iso, passed

BASE = "http://127.0.0.1:18472"
ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def boot(iso):
    args = ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max",
            "-m", "1024", "-smp", "2", "-boot", "order=d", "-cdrom", str(iso.resolve()),
            "-nic", "user,restrict=on,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:18472-:8082",
            "-display", "none", "-monitor", "none", "-serial", "stdio"]
    opts = {}
    with tempfile.TemporaryDirectory() as work:
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            os.chown(work, user.pw_uid, user.pw_gid)
            kvm = Path("/dev/kvm")
            opts.update(user=user.pw_uid, group=user.pw_gid,
                        extra_groups=[kvm.stat().st_gid] if kvm.exists() else [])
        with subprocess.Popen(args, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **opts) as vm:
            try:
                guest = Guest(vm)
                guest.prompt("boot", 180)
                yield guest
            finally:
                vm.terminate()
                try:
                    vm.wait(5)
                except subprocess.TimeoutExpired:
                    vm.kill()


def overlay(guest):
    """Optional development pass before building. Never enabled for image verification."""
    import io
    import tarfile
    from test_management_iso import upload
    root = ROOT / "rootfs"
    paths = [*(root / "www").glob("*.*"), *(root / "usr/local/bin").glob("openros*.py"),
             root / "usr/local/bin/openros-api"]
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w") as archive:
        for path in paths:
            archive.add(path, arcname=str(path.relative_to(root)))
    upload(guest, "webfig.tar", content.getvalue())
    guest.check("temporary development overlay", "tar -xf /run/webfig.tar -C /")


def smoke(guest, args):
    from playwright.sync_api import sync_playwright
    password = secrets.token_urlsafe(24)
    guest.check("set disposable password", "printf '%s\\n' " + password + " | openros password --stdin")
    guest.check("start isolated web service",
                "openros-api --listen 0.0.0.0 --allow-insecure-lan --http-port 8082 "
                "</dev/null >/run/browser.log 2>&1 & sleep 1; kill -0 $!")
    with sync_playwright() as pw:
        program = shutil.which("google-chrome") or shutil.which("chromium")
        browser = pw.chromium.launch(executable_path=program, headless=True)
        try:
            context = browser.new_context(http_credentials={"username": "root", "password": password, "origin": BASE},
                                          viewport={"width": 1400, "height": 900})
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(type(e).__name__))
            page.set_default_timeout(18000)
            response = page.goto(BASE + "/webfig/")
            assert response.status == 200 and "nonce-" in response.headers["content-security-policy"]
            page.wait_for_selector(".card strong")
            page.wait_for_selector("#content tbody tr")
            page.wait_for_selector("#status.live")
            assert page.locator("#content canvas").count() == 1
            if args.screenshot:
                # Keep the live overview open while the second tab exercises
                # configuration. This captures real counters during navigation.
                overview = page
                page = overview.context.new_page()
                page.set_default_timeout(18000)
                page.on("pageerror", lambda e: errors.append(type(e).__name__))
                page.goto(BASE + "/webfig/")
                page.wait_for_selector("#status.live")
            paths = page.locator("nav a").evaluate_all("els=>els.map(a=>a.hash.slice(1))")
            assert len(paths) == len(set(paths)) >= 27
            passed("Authenticated dashboard, live counters and CSP")

            def visit(path):
                page.locator('nav a[href="#' + path + '"]').click()
                page.locator('nav a[aria-current][href="#' + path + '"]').wait_for()
                page.wait_for_function("()=>document.querySelector('#content .panel') || "
                                       "!document.getElementById('notice').hidden")
                assert page.locator("#notice").is_hidden(), path

            for path in paths[1:]:
                visit(path)
            assert not errors
            passed(f"{len(paths)} web pages loaded")

            def action(label, **values):
                page.get_by_role("button", name=label, exact=True).first.click()
                form = page.locator("#record")
                for name, value in values.items():
                    field = form.locator('[name="' + name + '"]')
                    if field.evaluate("e=>e.tagName === 'SELECT'"):
                        field.select_option(value)
                    else:
                        field.fill(value)
                form.locator("#submit").click()
                page.wait_for_function("()=>!document.querySelector('#problem').hidden || "
                                       "(document.querySelector('#notice.success:not([hidden])') && !document.querySelector('#editor').open)")
                assert page.locator("#problem").is_hidden(), label

            visit("system/identity")
            action("Edit", name="browser-lab")
            guest.check("identity persisted", "hostname", pattern="^browser-lab$")
            visit("interface/bridge")
            action("+ Add", name="browserbr")
            visit("interface/vlan")
            action("+ Add", name="browservlan", interface="browserbr", **{"vlan-id":"42"})
            action("Remove")
            visit("ipv6/address")
            action("+ Add", interface="browserbr", address="2001:db8::1/64")
            page.locator("#filter").fill("2001:db8::1")
            action("Remove")
            visit("ipv6/route")
            action("+ Add", interface="browserbr", **{"dst-address":"2001:db8:1234::/64"})
            page.locator("#filter").fill("2001:db8:1234")
            action("Remove")
            passed("Bridge, VLAN, IPv6 address and route")
            visit("ip/pool")
            action("+ Add", name="browserpool", ranges="192.0.2.10-192.0.2.29")
            page.locator("#filter").fill("browserpool")
            assert page.locator("tbody tr").count() == 1
            visit("ip/dhcp-server/network")
            action("+ Add", address="192.0.2.0/24", gateway="192.0.2.1")
            action("Edit", dns="192.0.2.53")
            action("Remove")
            visit("ip/dhcp-server")
            action("+ Add", name="browserdhcp", interface="browserbr", disabled="true",
                   **{"address-pool":"browserpool"})
            action("Remove")
            visit("ip/pool")
            action("Remove")
            visit("interface/bridge")
            action("Remove")
            passed("Identity, filtering, DHCP networks, server and pool lifecycle")
            visit("interface/wireguard")
            action("+ Add", name="browserwg", **{"listen-port": "51828"})
            assert "private-key" not in page.locator("#results").inner_text()
            action("Remove")
            visit("system/script")
            action("+ Add", name="browserjob", source=':local x "web"\n:put ($x . " smoke")', policy="read")
            action("Run")
            assert "web smoke" in page.locator("#notice").inner_text()
            action("Edit", source=':put "updated"', policy="read,write")
            action("Run")
            assert "updated" in page.locator("#notice").inner_text()
            visit("system/scheduler")
            action("+ Add", name="browserclock", interval="1h", disabled="true", policy="read", **{"on-event":"browserjob"})
            action("Remove")
            visit("system/script")
            action("Remove")
            passed("WireGuard, script editing, run output and scheduler lifecycle")
            page.set_viewport_size({"width": 390, "height": 820})
            page.locator("#menu").click()
            visit("ip/address")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert not errors
            passed("Mobile navigation and no JavaScript errors")
            if args.screenshot:
                overview.wait_for_function("()=>!document.querySelector('.legend').textContent.includes('Sampling')")
                overview.screenshot(path=str(args.screenshot))
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso())
    parser.add_argument("--overlay", action="store_true", help="test working tree files inside a temporary VM")
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("OpenROS ISO required")
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with boot(args.iso) as guest:
        if args.overlay:
            print("Testing development overlay, not the packaged files")
            overlay(guest)
        smoke(guest, args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not disclose console transcripts, credentials or HTTP headers.
        import traceback
        frames = traceback.extract_tb(exc.__traceback__)
        source = [f.lineno for f in frames if Path(f.filename).name == Path(__file__).name]
        print("FAIL web console", type(exc).__name__, source, file=sys.stderr)
        sys.exit(1)
