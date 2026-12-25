# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The scripts of events: what each may do, when it starts, what it reads, and what the log and the history say about it."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402,F401
import engine_fixture  # noqa: E402
import openros_dhcp as dhcp  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_hotspot as hotspot  # noqa: E402
import openros_journal as journal  # noqa: E402
import openros_logging as logging  # noqa: E402
import openros_observer_netwatch as netwatch  # noqa: E402
import openros_ppp_follow as follow  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_rights as rights  # noqa: E402
import openros_script as language  # noqa: E402
import openros_script_bindings as bindings  # noqa: E402
import openros_script_events as events  # noqa: E402
import openros_script_hooks as hooks  # noqa: E402
import openros_script_jobs as execution  # noqa: E402
import openros_scripts as scripts  # noqa: E402

COMMON = "ftp,reboot,read,write,test,romon"


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.patch(scripts, "STORE", self.folder / "scripts.json")
        self.patch(scripts, "RUNTIME", self.folder / "run")
        self.patch(hooks, "QUEUE", self.folder / "queue")
        engine_fixture.private(self, folder.name)
        self.lines = []
        self.patch(logging, "note", lambda topic, level, text: self.lines.append((topic, level, text)))

    def patch(self, *args, **more):
        return self.enterContext(patch.object(*args, **more))

    def run_event(self, kind, name, action, fields=None):
        hooks.run(kind, name, action, fields or {})
        lines, self.lines = self.lines, []
        return lines

    def said(self, kind, name, action, fields=None):
        """What the script logs with :log info."""
        said = []
        with patch.object(scripts.syslog, "syslog", lambda level, text: said.append(text.removeprefix("script: "))):
            self.assertEqual(self.run_event(kind, name, action, fields), [])
        return said


class Rights(Base):
    def policies(self, source):
        return set(source.all.split(","))

    def test_the_policies_and_the_name_of_each_hook(self):
        kept = {"policy", "password", "sensitive"}
        for kind, name, trace, owner, policies in (
                ("traffic", "t1", "traffic-monitor:t1", "", COMMON), ("netwatch-down", "nw", "netwatch:nw", "*sys", "reboot,read,write,test"),
                ("vrrp-master", "v1", "vrrp:v1-on-master", "", COMMON), ("ppp-up", "<pppoe-a>", "ppp:<pppoe-a>", "", COMMON),
                ("guest-login", "p", "hotspot", "", COMMON), ("lease", "s", "dhcp-lease", "", hooks.WHOLE), ("alert", "e", "dhcp-alert", "", hooks.WHOLE),
                ("client4", "e", "dhcp-client", "", hooks.WHOLE), ("client6", "e", "dhcp-ia", "", hooks.WHOLE), ("binding6", "s", "dhcp-binding", "", hooks.WHOLE)):
            found = hooks.chosen(kind, name, ":put 1")
            self.assertEqual((found.trace, found.owner, found.name, self.policies(found)), (trace, owner, "", set(policies.split(",")) - kept), kind)

    def test_a_stored_script_that_asks_for_more_does_not_run(self):
        scripts.repository(["add", "name=wide", "source=:put 1"])
        self.assertIsNone(hooks.chosen("traffic", "t", "wide"))
        self.assertIsNone(hooks.chosen("ppp-up", "<pppoe-a>", "wide"))
        self.assertEqual(self.lines, [
            ("script", "error", "executing script wide from net failed, please check it manually (not enough permissions)"),
            ("script", "error", "executing script wide (not enough permissions)")])
        # The hooks of DHCP have every policy, and with it a stored script has those that no script in the hook itself gets.
        self.assertEqual(self.policies(hooks.chosen("lease", "s", "wide")), set(hooks.WHOLE.split(",")))
        scripts.repository(["set", "wide", "policy=read"])
        found = hooks.chosen("traffic", "t", "wide")
        self.assertEqual((self.policies(found), found.owner, found.name), (set(COMMON.split(",")), "", "wide"))
        self.assertEqual(scripts.repository(["get", "wide", "run-count"]), 2)

    def test_a_script_without_that_condition_runs_with_its_own(self):
        scripts.repository(["add", "name=wide", "source=:put 1", "dont-require-permissions=yes", "policy=read,policy"])
        found = hooks.chosen("netwatch-up", "n", "wide")
        self.assertEqual((self.policies(found), found.owner), ({"read", "policy"}, "admin"))

    def test_what_a_script_in_a_hook_may_do(self):
        source = hooks.chosen("traffic", "t", ":put 1")
        with scripts.job(source, event="traffic"):
            record = scripts.CURRENT.get()[-1]
            for line in ("ip dns static add name=a.b address=192.0.2.1", "tool fetch url=http://192.0.2.1/", "system script add name=x source=", "export file=x"):
                rights.check_words(line.split(), record)
            for line in ("tool sniffer start", "tool torch ether1", "user add name=x", "system backup save"):
                with self.subTest(line):
                    self.assertRaises(ValueError, rights.check_words, line.split(), record)
        with scripts.job(hooks.chosen("netwatch-up", "n", ":put 1"), event="netwatch-up"):
            with self.assertRaises(ValueError):
                rights.check_words(["export", "file=x"], scripts.CURRENT.get()[-1])
            with self.assertRaises(ValueError):
                rights.check_words(["tool", "romon", "discover"], scripts.CURRENT.get()[-1])


class Running(Base):
    def test_nothing_of_the_language_is_missing(self):
        scripts.repository(["add", "name=inner", "policy=read", "source=:global seen inner; :log info \"in $seen\""])
        self.assertEqual(self.said("traffic", "t", """
            :global seen outer
            :local f do={:return ($1 * 2)}
            :local g [:parse ":return 7"]
            /system script run inner
            :for i from=1 to=30000 do={}
            :log info ([$f 4] + [$g]); :log info $seen"""), ["in inner", "15", "inner"])
        # Its global variables end with it, and it never saw those of the router.
        self.assertEqual(scripts.environment(["find"]), [])
        scripts.evaluate(":global seen 1")
        self.assertEqual(self.said("traffic", "t", ":global seen; :log info [:typeof $seen]"), ["nothing"])

    def test_the_variables_belong_to_the_script_of_the_hook(self):
        fields = {"leaseBound": "1", "lease-options": {"3": "\n\0\0\1"}}
        self.assertEqual(self.said("lease", "s", ':log info "$leaseBound $[:typeof $leaseBound] $[:typeof $"lease-options"] $[:typeof $other]"', fields),
                         ["1 str array nothing"])
        self.assertEqual(self.said("lease", "s", ":local f do={:log info [:typeof $leaseBound]}; $f; :if (true) do={:log info $leaseBound}", fields),
                         ["nothing", "1"])
        again = scripts.unpacked(json.loads(json.dumps(scripts.packed({**fields, "remote-address": language.Address("192.0.2.1"), "interface": language.ItemId("*5")}))))
        self.assertEqual({key: language.kind(value) for key, value in again.items()},
                         {"leaseBound": "str", "lease-options": "array", "remote-address": "ip", "interface": "id"})

    def test_whose_global_variables_a_script_has(self):
        count = ":global n; :set n ($n + 1); :log info $n"
        scripts.evaluate(":global n 10")
        # Only a script with all of read, write, policy and test has those of the administrator.
        scripts.repository(["add", "name=whole", "source=" + count])
        scripts.repository(["add", "name=part", "policy=read,write", "source=" + count])
        self.assertEqual([self.said("lease", "", "whole") for _ in range(2)], [["11"], ["12"]])
        # One that stands in a hook of DHCP has them on the reference. Here such scripts have some of their own.
        self.assertEqual([self.said("lease", "", action) for action in (count, "part", count)], [["1"], ["2"], ["3"]])
        self.assertEqual(self.said("client4", "e", count), ["4"])
        # The others start with none each time.
        self.assertEqual([self.said("netwatch-up", "w", count) for _ in range(2)], [["1"], ["1"]])
        self.assertEqual(scripts.load_globals(scripts.variables_file()), {"n": 12})

    def test_what_the_log_says_about_a_failure(self):
        scripts.repository(["add", "name=sc", "policy=read", 'source=:error "x"'])
        for kind, name, action, first, second in (
                ("traffic", "t", ':error "x"', "executing script from net failed, please check it manually", "(traffic-monitor:t) x (:error; line 1)"),
                ("netwatch-up", "n", "sc", "executing script sc from netwatch failed, please check it manually", "(netwatch:n) x (:error; line 1)"),
                ("lease", "s", ":local a [", "executing script from dhcp failed, please check it manually", "(dhcp-lease) "),
                ("ppp-down", "<l2tp-b>", ':error "x"', "executing script", "(ppp:<l2tp-b>) x (:error; line 1)"),
                ("dial-up", "pc1", ':error "x"', "executing script from ppp failed, please check it manually", "(ppp:pc1) x (:error; line 1)")):
            with self.subTest(kind):
                found = self.run_event(kind, name, action)
                self.assertEqual(found[0], ("script", "error", first))
                self.assertEqual(found[1][:2], ("script,error", "debug"))
                self.assertTrue(found[1][2].startswith(second), found[1][2])

    def test_a_job_shows_who_started_it(self):
        rows = []
        self.patch(scripts.language, "run", lambda *_, **__: rows.extend(scripts.running()))
        hooks.run("traffic", "t", ":put 1", {})
        row = next(row for row in rows if row["trace"] == "traffic-monitor:t")
        self.assertEqual((row["owner"], row["policy"], row["script"]), ("", COMMON, None))


class Order(Base):
    """The turns of the hooks, with pipes in the place of the processes."""
    def setUp(self):
        super().setUp()
        self.started, self.ends, self.full = [], [], False
        self.patch(hooks, "start", self.start)
        with patch.object(hooks.threading, "Thread"):
            self.runner = hooks.Runner()

    def start(self, kind, name, action, fields):
        if self.full:
            raise execution.Full("no place")
        ready, theirs = os.pipe()
        self.ends.append(theirs)
        self.started.append((name, fields.get("n")))
        return ready

    def finish(self, number):
        os.close(self.ends[number])

    def test_the_events_of_a_hook_follow_each_other(self):
        for n in range(3):
            self.runner.add("lease", "s1", "x", {"n": n})
        self.runner.add("netwatch-up", "other", "x", {"n": 9})
        self.runner._turn(0)
        # A hook does not wait for another one.
        self.assertEqual(self.started, [("s1", 0), ("other", 9)])
        self.runner._turn(0)
        self.assertEqual(len(self.started), 2)
        self.finish(0)
        self.runner._turn(0)
        self.runner._turn(0)
        self.assertEqual(self.started[2:], [("s1", 1)])
        # One that neither ends nor waits holds the next one up for some seconds only.
        key = ("lease", "s1")
        self.runner.busy[key] = self.runner.busy[key][0], 0
        self.runner._turn(0)
        self.runner._turn(0)
        self.assertEqual(self.started[3:], [("s1", 2)])

    def test_an_event_waits_for_a_place(self):
        self.full = True
        self.runner.add("lease", "s1", "x", {"n": 1})
        self.runner._turn(0)
        self.full = False
        self.runner._turn(0)
        self.assertEqual((self.started, self.runner.count, self.runner.waiting), ([("s1", 1)], 0, {}))

    def test_events_of_other_processes(self):
        for n in range(12):
            hooks.tell("guest-login", "p", ":put 1", {"n": n}, ("guest", str(n)))
        hooks.tell("guest-login", "p", "", {})
        self.assertEqual({path.stat().st_mode & 0o777 for path in hooks.QUEUE.iterdir()}, {0o600})
        self.runner._turn(0)
        self.assertEqual(self.started, [("p", n) for n in range(12)])
        self.assertEqual(list(hooks.QUEUE.iterdir()), [])

    def test_too_many_events(self):
        with patch.object(hooks, "MOST", 1):
            self.runner.add("lease", "s1", "x", {})
            self.runner.add("lease", "s1", "x", {})
        self.assertIn("too many events", self.lines[-1][2])


class Collector:
    def __init__(self):
        self.seen = []

    def add(self, kind, name, action, fields, key=None):
        if action:
            self.seen.append((kind, name, action, fields))

    def take(self):
        seen, self.seen = self.seen, []
        return seen


class Traffic(Base):
    def test_a_script_runs_when_the_rate_crosses_the_threshold(self):
        self.patch(events, "STATUS", self.folder / "status")
        self.patch(events, "_stamp", lambda path: 1)
        row = {".id": "*1", "name": "t", "interface": "e", "traffic": "received", "threshold": "1k", "disabled": False, "on-event": "x"}
        for trigger, expected in (("above", [0, 0, 1, 0, 0, 0, 1]), ("below", [0, 1, 0, 0, 1, 0, 0]), ("always", [0, 1, 1, 0, 1, 0, 1])):
            with self.subTest(trigger), patch.object(events.DB, "read", return_value=[{**row, "trigger": trigger}]):
                watcher, count = events.Watcher(Collector()), 0
                self.addCleanup(watcher.observer.shutdown)
                found = []
                for second, bits in enumerate((0, 0, 9000, 9000, 100, 100, 5000)):
                    count += bits // 8
                    with patch.object(events, "_counter", return_value=(1, count, second * 10**9)):
                        watcher._traffic()
                    found.append(len(watcher.runner.take()))
                self.assertEqual(found, expected)

    def test_the_policy_of_an_older_version(self):
        tables = {events.BASE: [{".id": "*1", "name": "t", "interface": "e", "traffic": "received", "trigger": "above", "threshold": "0", "disabled": True,
                                 "comment": "", "policy": "read,write"}]}
        self.patch(provider.storage, "_read", lambda path: json.dumps({"schema": 1, "tables": tables}))
        self.assertNotIn("policy", events.DB.load()[events.BASE][0])


class Leases(Base):
    CONFIG = {"addresses": [["lan", "10.5.0.1/24"]], "pools": {"p": "10.5.0.10-10.5.0.99"}, "leases": {}, "dns": {"servers": []},
              "networks": {"10.5.0.0/24": {"address": "10.5.0.0/24", "gateway": "10.5.0.1", "domain": "lab.x"}},
              "servers": {"lan": {"interface": "lan", "name": "s1", "address-pool": "p", "lease-time": "10m", "lease-script": "x", "disabled": False}}}
    MAC = "02:00:00:00:00:01"

    def setUp(self):
        super().setUp()
        self.config = json.loads(json.dumps(self.CONFIG))
        self.patch(events.net, "load", lambda: json.loads(json.dumps(self.config)))
        self.patch(events.net, "STATE", self.folder / "network.json")
        self.patch(events, "SPOOL", self.folder / "notices")
        self.patch(dhcp, "LEASES", self.folder / "leases")
        self.edit()
        self.write()

    def edit(self):
        events.net.STATE.write_text(json.dumps(self.config) + " " * int(time.monotonic_ns() % 997))

    def write(self, *rows):
        dhcp.LEASES.write_text("".join(f"{int(time.time()) + 600} {self.MAC} {address} {host} *\n" for address, host in rows))

    def watcher(self, boot=False):
        watcher = events.Watcher(Collector(), boot)
        self.addCleanup(watcher.observer.shutdown)
        watcher._leases()
        return watcher

    def look(self, watcher):
        watcher._leases()
        return [(name, fields["leaseBound"], fields["leaseActIP"], fields["lease-hostname"]) for _, name, _, fields in watcher.runner.take()]

    def test_the_variables(self):
        watcher = self.watcher()
        self.write(("10.5.0.20", "pc"))
        watcher._leases()
        (kind, name, action, fields), = watcher.runner.take()
        options = fields.pop("lease-options")
        self.assertEqual((kind, name, action, fields), ("lease", "s1", "x", {
            "leaseBound": "1", "leaseServerName": "s1", "leaseActMAC": self.MAC, "leaseActIP": "10.5.0.20", "lease-hostname": "pc"}))
        self.assertEqual(options, {"1": "\xff\xff\xff\0", "15": "lab.x", "3": "\n\5\0\1", "51": "\0\0\2X", "53": "\5", "54": "\n\5\0\1"})
        self.write()
        watcher._leases()
        self.assertNotIn("lease-options", watcher.runner.take()[0][3])

    def test_a_lease_stays_known_while_the_settings_change(self):
        watcher = self.watcher()
        self.write(("10.5.0.20", "pc"))
        self.assertEqual(self.look(watcher), [("s1", "1", "10.5.0.20", "pc")])
        self.config["pools"]["p"] = "10.5.0.50-10.5.0.99"
        self.edit()
        self.assertEqual(self.look(watcher), [])
        # The interface has no address for a moment.
        self.config["addresses"] = []
        self.edit()
        self.assertEqual(self.look(watcher), [])
        self.config["addresses"] = [["lan", "10.5.0.1/24"]]
        self.config["servers"]["lan"]["disabled"] = True
        self.edit()
        self.assertEqual(self.look(watcher), [("s1", "0", "10.5.0.20", "pc")])

    def test_a_script_for_a_server_that_has_clients(self):
        del self.config["servers"]["lan"]["lease-script"]
        self.edit()
        self.write(("10.5.0.20", "pc"))
        watcher = self.watcher()
        self.config["servers"]["lan"]["lease-script"] = "x"
        self.edit()
        self.assertEqual(self.look(watcher), [])
        self.write()
        self.assertEqual(self.look(watcher), [("s1", "0", "10.5.0.20", "pc")])

    def test_the_first_look(self):
        self.write(("10.5.0.20", "pc"))
        for boot in (False, True):
            # What is in the file when the router starts is from before.
            self.assertEqual(self.watcher(boot).runner.take(), [])

    def test_a_wrong_script_is_kept(self):
        self.assertEqual(events.validate_lease_script(":local a ["), ":local a [")
        for wrong in (":put 1\0", "x" * 40000):
            self.assertRaises(ValueError, events.validate_lease_script, wrong)


class Changes(Base):
    def test_the_lease_of_a_client(self):
        state = {"address": "10.9.9.60/24", "ifindex": 3, "server": "10.9.9.1", "gateway": "", "dns": ["10.9.9.1"], "expires": time.time() + 99, "lifetime": 600}
        self.patch(bindings.socket, "if_nametoindex", lambda name: 3)
        self.patch(bindings.net, "load", lambda: {"dhcp-clients": {"e3": {"script": "x"}}, "dhcp": {"e3": True}})
        import openros_dhcp_client as client
        found = self.patch(client, "_state", return_value={})
        watch = bindings.Bindings()
        self.assertEqual(watch._clients("client4"), [])
        found.return_value = state
        (kind, name, action, fields), = watch._clients("client4")
        self.assertEqual(fields, {"bound": "1", "server-address": "10.9.9.1", "lease-address": "10.9.9.60", "interface": "e3", "vendor-specific": "",
                                  "lease-options": {"1": "\xff\xff\xff\0", "51": "\0\0\2X", "53": "\5", "54": "\n\t\t\1", "6": "\n\t\t\1"}})
        # A renewal with less time left is no new lease.
        found.return_value = {**state, "lifetime": 300}
        self.assertEqual(watch._clients("client4"), [])
        found.return_value = {}
        self.assertEqual(watch._clients("client4")[0][3], {"bound": "0", "server-address": "10.9.9.1", "lease-address": "10.9.9.60", "interface": "e3",
                                                           "vendor-specific": ""})
        found.return_value = state
        self.assertEqual([len(bindings.Bindings(boot)._clients("client4")) for boot in (True, False)], [1, 0])
        # A client that is disabled, and one that is removed with its script.
        for config in ({"dhcp-clients": {"e3": {"script": "x"}}, "dhcp": {"e3": False}}, {}):
            watch = bindings.Bindings()
            watch._clients("client4")
            with patch.object(bindings.net, "load", lambda: config):
                (kind, name, action, fields), = watch._clients("client4")
                self.assertEqual((name, action, fields["bound"], fields["lease-address"]), ("e3", "x", "0", "10.9.9.60"))
                self.assertEqual(watch._clients("client4"), [])

    def test_the_sessions_of_ppp(self):
        profile = {"name": "p", "on-up": "u", "on-down": "d"}
        user = {"user": "a", "service": "pppoe", "interface": "ppp0", "menu": "m", "id": "*1", "address": "10.6.6.60", "name": "<pppoe-a>", "local": "10.6.6.1",
                "caller": "02:00:00:00:00:03", "called": "evs", "profile": profile, "secret": {}}
        link = {"user": "", "service": "", "interface": "ppp1", "menu": "", "id": "", "address": "10.7.7.2", "name": "pc1", "local": "10.7.7.2",
                "remote": "10.7.7.1", "caller": "", "profile": profile, "secret": {}}
        there = {"ppp0": 7, "ppp1": 8}
        self.patch(bindings.socket, "if_nametoindex", lambda name: there[name] if name in there else self.fail(name))

        def name_of(index):
            if index not in there.values():
                raise OSError
        self.patch(bindings.socket, "if_indextoname", name_of)
        self.patch(bindings, "_numbers", lambda: {"ppp0": "*A", "ppp1": "*B"})
        watch = bindings.Bindings()
        self.patch(follow.Follower, "poll", lambda self: None)
        self.patch(follow.Follower, "profiles", lambda self: [profile])
        self.assertEqual(watch._ppp(), [])
        watch.follower.rows = []
        self.assertEqual(watch._ppp(), [])
        watch.follower.rows = [dict(user), dict(link)]
        up = sorted(watch._ppp())
        self.assertEqual([event[:3] for event in up], [("dial-up", "pc1", "u"), ("ppp-up", "<pppoe-a>", "u")])
        self.assertEqual({key: (language.kind(value), value) for key, value in up[1][3].items()}, {
            "user": ("str", "a"), "local-address": ("ip", "10.6.6.1"), "remote-address": ("ip", "10.6.6.60"), "caller-id": ("str", "02:00:00:00:00:03"),
            "called-id": ("str", "evs"), "interface": ("id", "*A")})
        self.assertEqual(sorted(up[0][3]), ["called-id", "caller-id", "interface", "local-address", "remote-address"])
        # A listing without the session, while its interface is there, ends nothing.
        watch.follower.rows = []
        self.assertEqual(watch._ppp(), [])
        # The same user again on a new interface: first the end, then the start.
        there["ppp0"] = 9
        watch.follower.rows = [dict(user), dict(link)]
        self.assertEqual([event[:3] for event in watch._ppp()], [("ppp-down", "<pppoe-a>", "d"), ("ppp-up", "<pppoe-a>", "u")])

    def test_the_guests_of_a_hotspot(self):
        told = []
        self.patch(hooks, "tell", lambda *args: told.append(args))
        tables = {hotspot.BASE: [{"name": "h", "interface": "e2"}], hotspot.USERS: [{"name": "g", "profile": "p"}],
                  hotspot.GROUPS: [{"name": "p", "on-login": "in", "on-logout": "out"}]}
        row = {"user": "g", "to": "10.0.0.9", "mac-address": "02:00:00:00:00:0a", "server": "h", "since": time.monotonic() - 2, "count": [168, 3, 170, 4], "cause": 6}
        hotspot._call(tables, "guest-login", [row])
        hotspot._call({**tables, hotspot.USERS: []}, "guest-logout", [{**row, "profile": "p"}])
        base = {"user": "g", "username": "g", "address": "10.0.0.9", "mac-address": "02:00:00:00:00:0A", "interface": "e2"}
        self.assertEqual([call[:4] for call in told], [("guest-login", "p", "in", base), ("guest-logout", "p", "out", {
            **base, "cause": "admin reset", "uptime-secs": "2", "bytes-in": "168", "bytes-out": "170", "bytes-total": "338", "packets-in": "3", "packets-out": "4"})])

    def test_what_a_netwatch_script_reads(self):
        row = {".id": "*1", "host": "10.9.9.1", "type": "icmp", "interval": "5s", "timeout": "1s"}
        result = {"status": "up", "since": "2026-12-24T12:32:00+00:00", "done-tests": 1, "failed-tests": 0, "sent-count": 10, "response-count": 10, "loss-count": 0,
                  "loss-percent": 0.0, "rtt-avg": "0.045ms", "rtt-min": "0.005ms", "rtt-max": "1.250ms", "rtt-jitter": "0.243ms", "rtt-stdev": "0.071ms"}
        found = netwatch.seen(row, result)
        self.assertEqual({key: found[key] for key in ("id", "name", "comment", "interval", "timeout", "rtt-avg", "rtt-max", "loss-percent", "done-tests", "status")},
                         {"id": "*1", "name": "type: icmp, host: 10.9.9.1", "comment": "", "interval": "500", "timeout": "100", "rtt-avg": "45", "rtt-max": "1250",
                          "loss-percent": "0", "done-tests": "1", "status": "up"})
        self.assertEqual({type(value) for value in found.values()}, {str})
        web = netwatch.seen({**row, "type": "http-get", "name": "w"}, {**result, "status": "down"})
        self.assertEqual((web["name"], web["type"], web["http-status-code"], web["http-resp-time"], web["tcp-connect-time"]), ("w", "http_get", "0", "0", "0"))


class Told(Base):
    STATIC = "ip/dns/static"

    def setUp(self):
        super().setUp()
        import openros_admin as admin
        self.patch(admin, "HISTORY", self.folder / "history.json")
        self.patch(journal, "_safe", lambda: False)
        self.patch(journal, "ETC", self.folder)
        self.router = engine.Engine({self.STATIC: engine.Memory()}, path=self.folder / "engine.json", permit=lambda: False)
        self.patch(engine, "live", lambda: self.router)

    def change(self, *words):
        self.router.command(["ip", "dns", "static", *words])

    def test_the_history_and_the_log_name_the_hook(self):
        source = hooks.chosen("traffic", "evtm", ":put 1")
        with scripts._reset(scripts.ORIGIN, scripts.ORIGIN.set({"owner": source.owner, "trace": source.trace, "session": None})), \
                scripts.job(source, event="traffic"):
            self.change("add", "name=l1.x", "address=192.0.2.9")
        number = self.router.table(self.STATIC, True)[0][".id"]
        row = journal.rows()[0]
        self.assertEqual((row["action"], row["by"], row["trace"]), ("static dns entry added", "", "traffic-monitor:evtm"))
        self.assertEqual(self.lines[0][:2], ("system", "info"))
        # A type that nobody gave is not in the line, though the history has it.
        self.assertEqual(self.lines[0][2], f"static dns entry added by traffic-monitor:evtm ({number} = /ip dns static add address=192.0.2.9 name=l1.x)")
        self.change("set", "l1.x", "comment=hi there")
        self.assertEqual((journal.rows()[0]["trace"], journal.rows()[0]["by"]), ("", ""))
        self.assertRegex(self.lines[-1][2], rf'^static dns entry changed by \S+:admin \(/ip dns static set {re.escape(number)} comment="hi there"\)$')

    def test_a_message_with_two_topics(self):
        level, topics, text = logging._event("Dec 24 07:00:01 r user.debug openros_script,error: (dhcp-lease) x (:error; line 1)")
        self.assertEqual((set(topics) >= {"script", "error"}, text), (True, "(dhcp-lease) x (:error; line 1)"))
        self.assertTrue(logging.OWN.match("Dec 24 07:00:01 r user.info openros_script:script: x"))
        self.assertFalse(logging.OWN.match("Dec 24 07:00:01 r user.info openros_script: x"))


if __name__ == "__main__":
    unittest.main()
