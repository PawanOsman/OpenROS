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
import re
import secrets
import shutil
import subprocess
import tempfile
import sys

from test_iso import Guest, default_iso, passed

BASE = "https://127.0.0.1:18472"
ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def boot(iso):
    args = ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max",
            "-m", "1024", "-smp", "2", "-boot", "order=d", "-cdrom", str(iso.resolve()),
            "-nic", "user,restrict=on,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:18472-:8443",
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
    from playwright.sync_api import expect, sync_playwright
    password = secrets.token_urlsafe(24)
    guest.check("set disposable password", "printf '%s\\n' " + password + " | openros password --stdin")
    # Windows with credentials and the terminal are served over TLS only.
    guest.check("disposable certificate",
                "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=openros-test "
                "-keyout /run/web.key -out /run/web.crt 2>/dev/null; test -s /run/web.crt")
    guest.check("start isolated web service",
                "openros-api --listen 0.0.0.0 --tls-port 8443 --tls-cert /run/web.crt --tls-key /run/web.key "
                "</dev/null >/run/browser.log 2>&1 & sleep 1; kill -0 $!")
    with sync_playwright() as pw:
        program = shutil.which("google-chrome") or shutil.which("chromium")
        browser = pw.chromium.launch(executable_path=program, headless=True)
        try:
            # The certificate was made a moment ago in this machine, which only this test can reach.
            context = browser.new_context(ignore_https_errors=True, viewport={"width": 1400, "height": 900})
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(type(e).__name__))
            page.set_default_timeout(18000)
            response = page.goto(BASE + "/webfig/")
            assert response.status == 200 and "nonce-" in response.headers["content-security-policy"]
            page.get_by_label("Password").fill("not-" + password)
            page.get_by_role("button", name="Login").click()
            page.locator("#problem").wait_for()
            page.get_by_label("Password").fill(password)
            page.get_by_role("button", name="Login").click()
            page.locator("#nav a").first.wait_for()
            cookie, = context.cookies()
            assert cookie["httpOnly"] and cookie["secure"] and cookie["sameSite"] == "Strict"
            view = page.locator("#view")
            expect(view.locator("tbody tr").first).to_be_visible()
            assert page.evaluate("Object.keys(localStorage).every(k=>k.startsWith('openros-'))")
            passed("Sign-in, protected session cookie and CSP")

            def visit(window, group=None, tab=None):
                address = (group + ":" if group else "") + window + ("." + tab if tab else "")
                page.evaluate("h=>{location.hash=h}", "#" + address.replace(" ", "_"))
                expect(page.locator("#head")).to_contain_text(tab or window)
                view.locator("table, .form").first.wait_for()
                assert view.locator(".problem:visible").count() == 0, window

            def fill(**values):
                for name, value in values.items():
                    field = view.get_by_label(name.replace("_", " "), exact=True).first
                    if field.evaluate("e=>e.tagName === 'SELECT'"):
                        field.select_option(label=value)
                    elif isinstance(value, bool):
                        field.set_checked(value)
                    else:
                        field.fill(value)

            def row(text):
                return view.locator("tbody tr:not(.note)").filter(has_text=text)

            def add(text, **values):
                view.get_by_role("button", name="New", exact=True).click()
                fill(**values)
                view.get_by_role("button", name="OK", exact=True).click()
                expect(row(text)).to_be_visible()

            def remove(text):
                row(text).locator(".pick input").check()
                view.get_by_role("button", name="Remove", exact=True).click()
                expect(row(text)).to_have_count(0)

            names = page.evaluate("Model.windows.filter(w=>!w.nonpublic).flatMap(w=>Model.tabs(w)"
                                  ".filter(t=>!['termopen','alias'].includes(t.type)).map(t=>App.address(w,t)))")
            assert len(names) == len(set(names)) > 300
            for address in names[::12]:
                page.evaluate("h=>{location.hash=h}", address)
                page.wait_for_function("()=>App.view && (App.view.form || App.view.grid && App.view.grid.at || "
                                       "App.view.banner && !App.view.banner.hidden)")
            assert not errors
            passed(f"{len(names)} tabs described, every twelfth opened")

            visit("Identity", "System")
            fill(Identity="browser-lab")
            view.get_by_role("button", name="Apply", exact=True).click()
            expect(page.locator("#identity")).to_have_text("browser-lab")
            guest.check("identity persisted", "hostname", pattern="^browser-lab$")
            visit("Bridge", tab="Bridge")
            add("browserbr", Name="browserbr")
            visit("Addresses", "IP")
            add("192.0.2.1/24", Address="192.0.2.1/24", Interface="browserbr", Comment="browser note")
            expect(row("192.0.2.1/24")).to_contain_text("browser note")
            row("192.0.2.1/24").locator(".pick input").check()
            view.get_by_role("button", name="Disable", exact=True).click()
            expect(row("192.0.2.1/24")).to_have_class(re.compile(r"\boff\b"))
            row("192.0.2.1/24").locator("button.open").click()
            fill(Address="192.0.2.2/25")
            view.get_by_role("button", name="OK", exact=True).click()
            expect(row("192.0.2.2/25")).to_be_visible()
            view.get_by_role("switch", name="Filter").click()
            view.get_by_label("Column", exact=True).select_option(label="Address")
            view.get_by_label("Value", exact=True).fill("192.0.2.2/25")
            expect(view.locator("tbody tr[data-id]")).to_have_count(1)
            view.get_by_role("switch", name="Filter").click()
            remove("192.0.2.2/25")
            page.locator("#undo").click()
            expect(row("192.0.2.2/25")).to_be_visible()
            page.locator("#redo").click()
            expect(row("192.0.2.2/25")).to_have_count(0)
            passed("Identity, bridge, and an address added, disabled, edited, found, removed and brought back")

            page.locator("#safe").click()
            expect(page.locator("#safe")).to_have_attribute("aria-checked", "true")
            visit("Bridge", tab="Bridge")
            add("browsersafe", Name="browsersafe")
            page.locator("#safe").click()
            page.locator("dialog[open]").get_by_role("button", name="Undo changes").click()
            expect(row("browsersafe")).to_have_count(0)
            remove("browserbr")
            passed("Safe Mode takes a change back")

            visit("Ping", "Tools")
            fill(Ping_To="127.0.0.1", Packet_Count="2")
            view.get_by_role("button", name="Start", exact=True).click()
            expect(view.get_by_text("Finished", exact=True)).to_be_visible()
            page.evaluate("()=>{location.hash='#Terminal'}")
            screen = view.locator(".screen")
            expect(screen).to_contain_text("/>")
            view.locator(".terminal").click()
            page.keyboard.type(":put (40 + 2)")
            page.keyboard.press("Enter")
            expect(screen).to_contain_text("\n42")
            passed("A command with an end, and the terminal")

            page.set_viewport_size({"width": 390, "height": 820})
            page.get_by_role("button", name="Menu", exact=True).click()
            page.locator("#nav").get_by_role("button", name="Search").click()
            page.get_by_label("Search configuration").fill("Addresses")
            page.locator("dialog.finder a").filter(has_text="Addresses").first.click()
            view.locator("tbody tr").first.wait_for()
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            if args.screenshot:
                page.set_viewport_size({"width": 1400, "height": 900})
                visit("Interfaces")
                page.wait_for_timeout(3000)
                page.screenshot(path=str(args.screenshot))
            page.get_by_role("button", name="More", exact=True).click()
            page.get_by_role("button", name="Logout").click()
            page.get_by_label("Password").wait_for()
            assert not context.cookies() and not errors
            passed("Mobile navigation, sign-out and no JavaScript errors")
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
