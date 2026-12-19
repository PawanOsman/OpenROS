#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Run the scripting and scheduler suite in a disposable OpenROS QEMU guest.

    python3 oss/tests/test_scripting_iso.py [--iso path/to/openros.iso] [--uefi]
"""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from test_iso import default_iso, CheckFailed, boot, passed


SOURCE = (':global answer 0; :local scale 2; '
          ':for i from=1 to=4 do={:set answer ($answer + $i * $scale)}; '
          ':if ($answer=20) do={:put ("sum=" . $answer)} else={:error "bad loop"}')


def evaluate(g, source, **options):
    return g.check("script-eval", f"printf '%s\\n' {shlex.quote(source)} | openros script-eval --stdin", **options)


def rows(g, menu):
    # The serial console also receives kernel messages during boot. A printk
    # timestamp like "[    3.908005]" parses as a complete JSON array by itself.
    # Remove only timestamped console lines, keeping strict CLI JSON validation.
    output = g.cli(menu + " print --json")
    output = re.sub(r"(?m)^\[ *\d+\.\d{6}\] [^\n]*\n?", "", output)
    try:
        result = json.loads(output)
    except json.JSONDecodeError as exc:
        raise CheckFailed(f"{menu} print returned invalid JSON at line {exc.lineno}") from None
    if not isinstance(result, list):
        raise CheckFailed(f"{menu} print did not return rows")
    return result


def named(g, menu, name):
    found = [row for row in rows(g, menu) if row.get("name") == name]
    if len(found) != 1:
        raise CheckFailed(f"expected one {menu} entry named {name}")
    return found[0]


def scripts(g):
    g.send(':local total 0; :for i from=1 to=4 do={ :set total ($total + $i) }; :put $total')
    if not re.search(r"^10$", g.prompt("console arithmetic"), re.M):
        raise CheckFailed("interactive script did not calculate 10")
    g.send('/system script add name=sample source={\n:put [/system identity get name]\n}')
    if "(exit " in g.prompt("multiline source"):
        raise CheckFailed("multiline console script failed")
    g.send('/system script run sample')
    if "(exit " in g.prompt("console script run") or named(g, "system script", "sample")["run-count"] != 1:
        raise CheckFailed("console did not run the stored script")
    g.check("write script import", "printf '%s\\n' ':global imported 42' '/system script run sample' >/rw/code.rsc")
    g.cli("/import file-name=code.rsc dry-run", pattern="syntax checked script")
    if rows(g, "system script environment") or named(g, "system script", "sample")["run-count"] != 1:
        raise CheckFailed("dry run executed a stored script")
    g.cli("/import file-name=code.rsc", pattern="imported script")
    if named(g, "system script environment", "imported")["value"] != 42 or named(g, "system script", "sample")["run-count"] != 2:
        raise CheckFailed("script import did not run the named script")
    g.cli("system script remove sample")
    passed("Interactive arithmetic, multiline named script, script import dry run and nested execution")

    g.cli(f"system script add name=lab source={shlex.quote(SOURCE)}")
    g.cli("system script run lab", pattern="^sum=20$")
    script = named(g, "system script", "lab")
    if not script.get(".id") or script["source"] != SOURCE or int(script["run-count"]) != 1:
        raise CheckFailed("script record did not preserve ID, source and run counter")
    if str(named(g, "system script environment", "answer")["value"]) != "20":
        raise CheckFailed("global answer was not retained")
    passed("Stored script, variables, loop, condition, output and environment")

    g.cli("interface add dummy name=probe")
    g.cli("ip address add probe 192.0.2.33/24")
    evaluate(g, "/system identity set name=scriptcheck; :put [/system identity get name]", pattern="^scriptcheck$")
    count = len(rows(g, "interface"))
    evaluate(g, ":put [/interface print count-only]", pattern=f"^{count}$")
    evaluate(g, ':put [:len [/ip address find where interface="probe"]]', pattern="^1$")
    evaluate(g, '/ip firewall address-list add list=lab address=192.0.2.11; '
                '/ip firewall address-list add list=keep address=192.0.2.12; '
                '/ip firewall address-list remove [find where list="lab"]')
    lists = rows(g, "ip firewall address-list")
    if [row["list"] for row in lists] != ["keep"]:
        raise CheckFailed("find/remove affected the wrong firewall address-list entry")
    passed("Inline identity commands, interface count, IP query and targeted firewall change")

    evaluate(g, r':local items [/interface print as-value where name~"^(probe|ether)[0-9]{0,2}\$"]; '
                ':local table [:serialize to=dsv options=dsv.remap value=$items order={"name"}]; '
                ':local parsed [:deserialize from=dsv options=dsv.array value=$table]; '
                ':foreach row in=$parsed do={:put ($row->"name")}', pattern="^probe$")
    evaluate(g, ':put [/ip address print count-only where address in 192.0.2.0/24]', pattern="^1$")
    evaluate(g, ':local n 0; :retry command={:set n ($n+1); :if ($n<3) do={:error "pending"}} '
                'delay=1ms max=3; :put ("attempts=" . $n)', pattern="^attempts=3$")
    readonly = (':local n [/system script job print count-only as-value where script=[:jobname]]; '
                ':onerror e in={/system identity set name=wrong} do={:put ([:jobname] . "-" . $n)}')
    g.cli(f"system script add name=observer policy=read source={shlex.quote(readonly)}")
    g.cli("system script run observer", pattern="^observer-1$")
    g.check("read-only job left identity intact", "hostname", pattern="^scriptcheck$")
    if rows(g, "system script job"):
        raise CheckFailed("completed script left a stale job")
    g.cli("system script remove observer")
    passed("DSV interface round-trip, grouped regex, subnet match, retry, live jobs and policy enforcement")

    g.check("create configuration", "printf '%s\\n' '/system identity set name=imported' > /rw/lab.rsc")
    g.cli("/import file-name=lab.rsc dry-run")
    g.check("dry run did not change identity", "hostname", pattern="^scriptcheck$")
    g.cli("/import file-name=lab.rsc")
    g.check("applied import", "hostname", pattern="^imported$")
    for source in ('sh "touch /tmp/blocked-script"', "/system reboot", ":delay 2m"):
        evaluate(g, source, status=1)
    g.check("no shell command effect", "test ! -e /tmp/blocked-script")
    passed("Dry-run and actual import, denied shell and reboot requests, bounded delay")


def wait_for_runs(g, name, minimum):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        job = named(g, "system scheduler", name)
        if job.get("last-status") == "ok" and int(job["run-count"]) >= minimum:
            return job
        if job.get("last-status") in ("failed", "timeout"):
            raise CheckFailed(f"{name} execution {job['last-status']}")
        time.sleep(0.4)
    raise CheckFailed(f"timed out waiting for {name}")


def check_reboot(g):
    g.reboot()
    if int(wait_for_runs(g, "atboot", 1)["run-count"]) != 1:
        raise CheckFailed("startup ran more than once")
    g.check("startup event changed identity", "hostname", pattern="^afterboot$")
    interval = named(g, "system scheduler", "periodic")
    if not interval["disabled"] or int(interval["run-count"]) != 0:
        raise CheckFailed("disabled entry ran after reboot or counter did not reset")
    if named(g, "system script", "lab")["source"] != SOURCE:
        raise CheckFailed("script source changed during reboot")
    g.cli("system script run lab", pattern="^sum=20$")


def scheduler(g):
    g.cli("system scheduler add name=periodic interval=1s on-event=lab")
    wait_for_runs(g, "periodic", 2)
    g.cli("system scheduler disable periodic")
    evaluate(g, ':put [/system scheduler get [find where name=periodic] disabled]', pattern="^true$")
    g.cli("system scheduler add name=restricted start-time=startup policy=read "
          "on-event='/system identity set name=unexpected'")
    g.cli("system scheduler run restricted", status=1)
    if named(g, "system scheduler", "restricted").get("last-status") != "failed":
        raise CheckFailed("restricted scheduled mutation did not fail")
    g.cli("system scheduler remove restricted")
    count = named(g, "system scheduler", "periodic")["run-count"]
    g.cli("system scheduler add name=atboot start-time=startup on-event='/system identity set name=afterboot'")
    g.check("startup is deferred", "sleep 2; hostname", pattern="^imported$")
    if named(g, "system scheduler", "periodic")["run-count"] != count:
        raise CheckFailed("timer continued firing after being disabled")
    passed("Periodic named script, disable and deferred startup action")
    check_reboot(g)
    passed("Persistent scripts, scheduler counters and inline startup action after reboot")

    g.cli("system backup save name=scriptlab")
    g.cli("system scheduler remove atboot")
    g.cli("system scheduler remove periodic")
    g.cli("system script remove lab")
    if rows(g, "system script") or rows(g, "system scheduler"):
        raise CheckFailed("scripts or scheduled jobs remained after removal")
    g.cli("system identity set changed")
    g.cli("system backup load name=scriptlab", pattern=r'"reboot_required":\s*true')
    check_reboot(g)
    passed("Backup restored removed scripts and schedules across a second reboot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("select one OpenROS image using --iso")
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            guest.cli("system storage --json", pattern=r'"persistent":\s*true')
            scripts(guest)
            scheduler(guest)
    except (CheckFailed, OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL {exc}")
