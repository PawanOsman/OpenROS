#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Put the same requests to the reference router and to OpenROS, and score where they differ.

Every reference menu is asked for its listing, its export and its REST reply. The reference
answers are the recorded factory state in docs/reference, so that part needs no vendor image.
Then the items that were added on the reference are added to OpenROS, see reference_items.py.
The cases in tests/reference_cases.json change settings. They run on both live routers when the
reference lab is installed. See docs/REFERENCE-LAB.md.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import reference_inventory as inventory
import reference_items as items
import reference_lab as lab
from test_iso import CheckFailed, boot, default_iso
from test_management_iso import upload

REFERENCE = ROOT / "docs/reference"
CASES = ROOT / "tests/reference_cases.json"
# Identifiers, clocks and counters differ between any two routers. Their values are not compared.
VOLATILE = re.compile(
    r"^\.|^(uptime|time|date|age|since|cpu-load)$|(^|-)(bytes?|packets?|drops?|used|count|counter|usage)$"
    r"|^(rx|tx|fp-rx|fp-tx|last|next|total|free|write|bad|build|expires)-|-(at|after|since|uptime|age)$")
# The two guests are different virtual machines. These describe the machine, not the software.
# Arguments of add and set that choose rows. They are not properties.
SELECTORS = {"numbers", "copy-from", "place-before"}
MACHINE = {"mac-address", "orig-mac-address", "board-name", "architecture-name", "platform", "cpu", "cpu-count",
           "cpu-frequency", "software-id", "serial-number", "system-id", "factory-software", "version"}

GUEST = r'''
import base64
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import os
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import time
import zlib

CLI = "/usr/local/bin/openros"
suite = json.load(open("/run/reference_suite.json"))
sys.path.insert(0, "/usr/local/bin")
try:
    import openros_engine as engine
except ImportError:
    # An image from before the command engine.
    engine = None
# One console session: the item numbers of a listing hold for the lines after it.
SESSION = {"OPENROS_SAFE_OWNER": secrets.token_hex(32)}
TABLE = ("import json, sys; sys.path.insert(0, '/usr/local/bin'); import openros_engine; "
         "print(json.dumps(openros_engine.live().table(sys.argv[1], True)))")


def run(argv, source=None, limit=20):
    """Run one command. After a timeout everything it started is ended, so that a command which
    hangs cannot hold a lock or the processor while later commands run."""
    process = subprocess.Popen([CLI, *argv], stdin=subprocess.DEVNULL if source is None else subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                               env={**os.environ, **SESSION}, start_new_session=True)
    try:
        out, err = process.communicate(source, timeout=limit)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        return {"rc": -1, "out": "", "err": "timeout"}
    return {"rc": process.returncode, "out": out, "err": err[-300:]}


def console(line, limit=20):
    """Send one line the way openros-console does."""
    if (line.startswith((":", "{")) or "[" in line or "={" in line or ";" in line
            or engine is not None and engine.routes(line)):
        if line.startswith(("system ", "ip ", "interface ")):
            line = "/" + line
        return run(["script-eval", "--stdin"], line, limit)
    try:
        return run(shlex.split(line), limit=limit)
    except ValueError as exc:
        return {"rc": -1, "out": "", "err": str(exc)}


def short(answer):
    return {**answer, "out": answer["out"][:20000]}


def rows(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    data = [data] if isinstance(data, dict) else data
    if isinstance(data, list) and all(isinstance(row, dict) for row in data):
        return data[:64]
    return None


def rest(auth, name):
    connection = HTTPConnection("127.0.0.1", 80, timeout=20)
    try:
        connection.request("GET", "/rest/" + name, headers={"Authorization": auth})
        reply = connection.getresponse()
        body = reply.read(4 << 20)
    except OSError:
        return {"status": 0}
    finally:
        connection.close()
    answer = {"status": reply.status}
    if reply.status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            return answer
        answer["kind"] = "list" if isinstance(data, list) else "object"
        answer["rows"] = rows(body)
    return answer


def survey(name):
    line = "/" + name.replace("/", " ")
    if engine is not None and name in engine.menus():
        # The rows the engine gives the API and REST. Another process, as the survey runs in threads.
        try:
            listing = subprocess.run([sys.executable, "-B", "-c", TABLE, name], capture_output=True, text=True,
                                     timeout=20, stdin=subprocess.DEVNULL)
            listing = {"rc": listing.returncode, "out": listing.stdout}
        except subprocess.TimeoutExpired:
            listing = {"rc": -1, "out": ""}
    else:
        listing = run(shlex.split(line) + ["print", "--json"])
    return {"rows": rows(listing["out"]) if listing["rc"] == 0 else None,
            "print": short(console(line + " print")),
            "export": short(console(line + " export verbose"))}


# The recording knew the hardware address of its gateway, which is in the listing of /ip arp.
subprocess.run(["ping", "-c", "1", "-W", "2", "10.0.2.2"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
started = time.monotonic()
answers = {"menus": {}, "cases": [], "seconds": {}}
# These requests only read, so a few may run at once. The change cases run one at a time.
with ThreadPoolExecutor(max_workers=3) as pool:
    answers["menus"] = dict(zip(suite["menus"], pool.map(survey, suite["menus"])))
answers["seconds"]["console"] = round(time.monotonic() - started)

# REST needs an account. The password is random, stays in this guest and ends with it.
started = time.monotonic()
password = secrets.token_urlsafe(24)
subprocess.run([CLI, "password", "--stdin"], input=password + "\n", capture_output=True, text=True, timeout=60)
auth = "Basic " + base64.b64encode(("root:" + password).encode()).decode()
for _ in range(60):
    try:
        socket.create_connection(("127.0.0.1", 80), timeout=2).close()
        break
    except OSError:
        time.sleep(1)
for name in suite["menus"]:
    answers["menus"][name]["rest"] = rest(auth, name)
answers["seconds"]["rest"] = round(time.monotonic() - started)

# The change cases come last, so that every listing above shows the factory state. They are a
# console session of their own, as they are on the reference: no listing has given out numbers yet.
SESSION["OPENROS_SAFE_OWNER"] = secrets.token_hex(32)
for case in suite["cases"]:
    # A change may start several commands of its own, so a case line gets longer than a listing.
    answers["cases"].append([short(console(line, 60)) for line in case["console"]])

# The items of reference_items.py, in a process of its own.
started = time.monotonic()
if suite["items"]["menus"]:
    with open("/run/reference_items.json", "w") as file:
        json.dump(suite["items"], file)
    done = subprocess.run([sys.executable, "-B", "/run/reference_items.py"], capture_output=True, text=True)
    try:
        answers["items"] = json.loads(done.stdout.splitlines()[-1])
    except (ValueError, IndexError):
        answers["items"] = {"setup": {}, "menus": {}, "left": {"program": done.stderr[-500:]}}
answers["seconds"]["items"] = round(time.monotonic() - started)

blob = base64.b64encode(zlib.compress(json.dumps(answers).encode(), 9)).decode()
print("ANSWERS-BEGIN")
for at in range(0, len(blob), 76):
    print(blob[at:at + 76])
print("ANSWERS-END")
'''


def plain(value):
    """Spell a value the way the reference API does."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(plain(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return str(value)


def text(value):
    """Drop what the recording drops: line endings, trailing spaces and an export's comment header."""
    lines = (line.rstrip() for line in value.replace("\r", "").split("\n"))
    return "\n".join(line for line in lines if not line.startswith("#")).strip("\n")


def comparable(name):
    return name not in MACHINE and not VOLATILE.search(name)


def compare_rows(prefix, table, reference, ours):
    """Compare two listings. Return (check, passed) pairs."""
    checks = []
    wanted = sorted({key for row in reference for key in row if not key.startswith(".")})
    have = {key for row in ours or [] for key in row}
    checks += [(f"{prefix} has {key}", key in have) for key in wanted]
    if table:
        checks.append((f"{prefix} row count", ours is not None and len(ours) == len(reference)))
    named = {plain(row.get("name")): row for row in ours or [] if "name" in row}
    for index, row in enumerate(reference):
        if not table:
            other = ours[0] if ours else None
        elif "name" in row:
            other = named.get(row["name"])
        else:
            other = ours[index] if ours and len(ours) == len(reference) else None
        label = f"{prefix} {row['name']}" if table and "name" in row else prefix
        for key, value in row.items():
            if comparable(key) and value != "<varies>" and not value.startswith("<"):
                checks.append((f"{label} {key}={value}", other is not None and key in other and plain(other[key]) == value))
    return checks


def compare_menu(reference, ours):
    """Score one menu. Return {layer: [(check, passed), ...]}."""
    layers = {"accepted": [], "console": [], "text": [], "rest": []}
    if reference["rows"] is not None:
        layers["accepted"].append(("print accepted", ours["print"]["rc"] == 0))
        table = reference["table"] or len(reference["rows"]) > 1
        layers["console"] = compare_rows("print", table, reference["rows"], ours["rows"])
        layers["text"].append(("print text", ours["print"]["rc"] == 0 and text(ours["print"]["out"]) == reference["print"]))
    if reference.get("export") is not None:
        layers["text"].append(("export verbose text",
                               ours["export"]["rc"] == 0 and text(ours["export"]["out"]) == reference["export"]))
    wanted, got = reference["rest"], ours["rest"]
    layers["rest"].append((f"REST status {wanted['status']}", got["status"] == wanted["status"]))
    if wanted["status"] == 200:
        layers["rest"].append((f"REST returns {wanted['kind']}", got.get("kind") == wanted["kind"]))
        rows = wanted.get("rows", reference["rows"])
        layers["rest"] += compare_rows("REST", reference["table"] or len(rows or ()) > 1, rows, got.get("rows"))
    return layers


def reference_cases(cases, directory):
    """Run the change cases on the live reference router."""
    answers = []
    with lab.running(directory) as router:
        api = router.api()
        for case in cases:
            lines = []
            for line in case["console"]:
                try:
                    output, failed = inventory.execute(api, line)
                except lab.ApiError:
                    output, failed = "", True
                lines.append({"failed": failed, "out": output})
            answers.append(lines)
        api.close()
    return answers


def compare_case(case, reference, ours):
    checks = []
    for line, wanted, got in zip(case["console"], reference, ours):
        label = line if len(line) <= 70 else line[:67] + "..."
        same = wanted["failed"] == (got["rc"] != 0)
        checks.append((f"outcome: {label}", same))
        if not wanted["failed"]:
            checks.append((f"output: {label}", same and text(got["out"]) == wanted["out"]))
    return checks


def openros_answers(iso, suite, uefi=False):
    with boot(iso.resolve(), uefi) as guest:
        upload(guest, "reference_suite.json", json.dumps(suite, separators=(",", ":")).encode())
        upload(guest, "reference_probe.py", GUEST.encode())
        upload(guest, "reference_items.py", items.PROGRAM.encode())
        output = guest.check("reference requests", "python3 -B /run/reference_probe.py 2>/dev/null", timeout=3600)
    match = re.search(r"ANSWERS-BEGIN\n(.*?)\nANSWERS-END", output, re.S)
    if not match:
        raise CheckFailed("the OpenROS guest returned no answers")
    return json.loads(zlib.decompress(base64.b64decode(match[1])))


def catalogue(tree):
    """Compare the section paths of the ISO's window catalogue with the console menus of the installed router.

    A catalogue path that is no console menu is a hardware-only menu, a window with no console
    menu of its own, or a path the catalogue spells differently from the console.
    """
    windows = json.loads((ROOT / "rootfs/usr/local/bin/openros_catalog.json").read_text())
    named = sorted({tab[1] for window in windows for tab in window[4]})
    menus = {"/".join(path) for path, _ in inventory.menus(tree)}

    def present(path):
        node = tree
        for part in path.split("/"):
            node = node.get(part) if isinstance(node, dict) else None
            if not isinstance(node, dict):
                return False
        return True
    return {"catalogue-sections": len(named), "console-menus": sum(present(path) for path in named),
            "not-console-menus": [path for path in named if not present(path)],
            "console-menus-not-in-catalogue": sorted(menus - set(named))}


def arguments(tree, only=None):
    """Count the reference's settable arguments that OpenROS can write with any valid value.

    On a menu of the command engine that is what its backend applies and what the engine keeps
    itself. Elsewhere it is what the section registry can write. This reads source and runs
    nothing. Return ({top menu: [known, all]}, menus without a section).
    """
    sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
    import openros_engine
    import openros_engine_menus
    import openros_sections
    registry, totals, absent = openros_sections.registry(), {}, []
    model, stores = openros_engine.menus(), openros_engine_menus.stores()
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        if only and not (name + "/").startswith(only + "/"):
            continue
        wanted = (set(inventory.arguments(node, "set")) | set(inventory.arguments(node, "add"))) - SELECTORS
        page = registry.get(name)
        if page is None:
            absent.append(name)
        writable = page and page["status"] == "managed"
        known = {field["key"] for field in page["fields"] if not field.get("ro")} if writable else set()
        if name in stores:
            owned = stores[name].owned
            known = wanted if owned is None else set(owned) | {"comment"} | set(model[name].get("stored", ()))
        done = totals.setdefault(path[0], [0, 0])
        done[0] += len(wanted & known)
        done[1] += len(wanted)
    return totals, absent


def tally(checks):
    return [sum(passed for _, passed in checks), len(checks)]


def report(version, state, answers, cases, case_answers, known, recorded):
    sections = {}
    totals = {top: {"menus": 0, "equal": 0, "arguments": pair} for top, pair in known.items()}
    for name, reference in state.items():
        layers = compare_menu(reference, answers["menus"][name])
        if "items" in answers and "row" in recorded.get(name, {}):
            layers["items"] = items.compare(name, recorded[name], answers["items"]["menus"].get(name))
        entry = sections[name] = {layer: tally(checks) for layer, checks in layers.items()}
        entry["failed"] = [check for checks in layers.values() for check, passed in checks if not passed][:20]
    for case, wanted, got in zip(cases, case_answers or [], answers["cases"]):
        checks = compare_case(case, wanted, got)
        entry = sections.setdefault(case["section"], {})
        done = entry.get("cases", [0, 0])
        entry["cases"] = [done[0] + tally(checks)[0], done[1] + len(checks)]
        entry.setdefault("failed", []).extend(check for check, passed in checks if not passed)
    for name, entry in sections.items():
        top = totals.setdefault(name.split("/")[0], {"menus": 0, "equal": 0})
        counted = [value for key, value in entry.items() if key != "failed"]
        entry["passed"], entry["checks"] = (sum(column) for column in zip(*counted))
        # A case group such as the script language is scored but is not a menu.
        top["menus"] += name in state
        top["equal"] += name in state and entry["passed"] == entry["checks"]
        for key, value in entry.items():
            if key not in ("failed", "passed", "checks"):
                done = top.setdefault(key, [0, 0])
                top[key] = [done[0] + value[0], done[1] + value[1]]
    return {"openros": version, "totals": totals, "sections": sections}


def rate(pair):
    return "—" if not pair or not pair[1] else f"{pair[0]:,} / {pair[1]:,}"


def markdown(result):
    lines = ["| Menu | Menus | Settable arguments known | Listing accepted | Properties and defaults | "
             "Console text equal | REST | An added item | Change cases | Menus fully equal |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    total = {}
    for name, top in sorted(result["totals"].items(), key=lambda item: -sum(v[1] for k, v in item[1].items()
                                                                           if isinstance(v, list))):
        for key, value in top.items():
            total[key] = total.get(key, 0) + value if isinstance(value, int) else [
                a + b for a, b in zip(total.get(key, [0, 0]), value)]
        lines.append(f"| `/{name}` | {top['menus']} | {rate(top.get('arguments'))} | {rate(top.get('accepted'))} | "
                     f"{rate(top.get('console'))} | "
                     f"{rate(top.get('text'))} | {rate(top.get('rest'))} | {rate(top.get('items'))} | "
                     f"{rate(top.get('cases'))} | {top['equal']} |")
    lines.append(f"| **All** | **{total['menus']}** | **{rate(total.get('arguments'))}** | "
                 f"**{rate(total.get('accepted'))}** | **{rate(total.get('console'))}** | "
                 f"**{rate(total.get('text'))}** | **{rate(total.get('rest'))}** | "
                 f"**{rate(total.get('items'))}** | **{rate(total.get('cases'))}** | "
                 f"**{total['equal']}** |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="the OpenROS image to score")
    parser.add_argument("--uefi", action="store_true")
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--lab", type=Path, default=lab.LAB, help="the reference lab, for the change cases")
    parser.add_argument("--shift", type=int, default=0, help="add this to the lab's ports, to run beside a lab router")
    parser.add_argument("--cases", type=Path, default=CASES)
    parser.add_argument("--only", help="score only menus under this path, such as ip/firewall")
    parser.add_argument("--out", type=Path, default=REFERENCE)
    parser.add_argument("--answers", type=Path, help="keep the OpenROS answers in this file and reuse them when it exists")
    args = parser.parse_args()
    lab.PORTS.update({name: (host + args.shift, guest) for name, (host, guest) in lab.PORTS.items()})
    if not (REFERENCE / f"state-{args.reference}.json").exists():
        parser.error(f"No recorded reference {args.reference} in {REFERENCE}. Run reference_inventory.py first.")
    try:
        tree = json.loads((REFERENCE / f"console-{args.reference}.json").read_text())["tree"]
        state = json.loads((REFERENCE / f"state-{args.reference}.json").read_text())["menus"]
        recorded = json.loads((REFERENCE / f"shapes-{args.reference}.json").read_text())["menus"]
        cases = json.loads(args.cases.read_text())
        if args.only:
            state = {name: entry for name, entry in state.items() if (name + "/").startswith(args.only.strip("/") + "/")}
            cases = [case for case in cases if (case["section"] + "/").startswith(args.only.strip("/") + "/")]
        if not args.iso.is_file():
            parser.error("Provide a built OpenROS ISO")
        case_answers = None
        if args.answers and args.answers.exists():
            pass
        elif (args.lab / "ready.qcow2").exists():
            case_answers = reference_cases(cases, args.lab)
        else:
            print("No reference lab here. The change cases are skipped.", file=sys.stderr)
        started = time.monotonic()
        if args.answers and args.answers.exists():
            answers = json.loads(args.answers.read_text())
            case_answers = answers["reference-cases"]
        else:
            answers = openros_answers(args.iso, {"menus": sorted(state), "items": items.job(recorded, args.only),
                                                 "cases": cases if case_answers else []}, args.uefi)
            if args.answers:
                args.answers.write_text(json.dumps({**answers, "reference-cases": case_answers}))
    except (CheckFailed, lab.LabError, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    version = re.search(r"openros-([a-zA-Z0-9_.-]+)-x86_64", args.iso.name)
    known, absent = arguments(tree, args.only and args.only.strip("/"))
    result = report(version[1] if version else args.iso.stem, state, answers, cases, case_answers, known,
                    recorded)
    result["reference"] = args.reference
    result["catalogue"] = {**catalogue(tree), "console-menus-without-a-section": absent}
    table = markdown(result)
    if not args.only:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / f"score-openros-{result['openros']}.json").write_text(
            json.dumps(result, indent=0, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        (args.out / f"score-openros-{result['openros']}.md").write_text(table + "\n", encoding="utf-8")
    print(table)
    if args.only:
        for name, entry in sorted(result["sections"].items()):
            print(f"\n{name}: {entry['passed']} of {entry['checks']}")
            for check in entry["failed"]:
                print("  differs:", check)
        for case, wanted, got in zip(cases, case_answers or [], answers["cases"]):
            print(f"\ncase {case['section']}")
            for line, a, b in zip(case["console"], wanted, got):
                print(f"  {line}\n    reference: {'FAILED ' if a['failed'] else ''}{a['out'][:150]!r}"
                      f"\n    openros:   {'FAILED ' if b['rc'] else ''}{(b['out'] or b['err']).strip()[:150]!r}")
    print(f"\nOpenROS answered in {time.monotonic() - started:.0f}s "
          f"(console {answers['seconds']['console']}s, REST {answers['seconds']['rest']}s, "
          f"items {answers['seconds'].get('items', 0)}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
