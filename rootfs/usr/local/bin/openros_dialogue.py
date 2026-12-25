# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands that ask questions on a terminal. The setup commands take the pages of the setup windows, one question a
line. A command that stops the router or replaces its settings asks once."""
from contextvars import ContextVar
import ipaddress
import os
import sys
from typing import NamedTuple

from openros_engine import EngineError
from openros_script import Running


# How a line typed in WinBox or on the web page asks before a command goes on. It gets the question and the work. The line
# ends there, because the answer is another request.
ASKS = ContextVar("openros_line_asks", default=None)
# A console says with this that somebody typed the line, for one whose output it pages.
TYPED = "OPENROS_TYPED"


class Question(NamedTuple):
    title: str
    label: str
    text: str
    secret: bool


def _addresses(text, kind):
    try:
        return [kind(part) for part in text.split(",") if part] or True
    except ValueError:
        return False


def ask(fields, step, interfaces):
    """Yield a Question, to be sent its answer, or a text to show. step is the function of the setup window."""
    pages = []
    for node in fields:
        if node["type"] == "tab":
            pages.append((node["name"], []))
        elif node.get("_key"):
            pages[-1][1].append(node)
    values, page = {"interface": next(iter(interfaces), "")}, 1
    while True:
        title, nodes = pages[page - 1]
        for node in nodes:
            key, preset = node["_key"], node.get("def")
            switch = node["type"] == "bool"
            text = values.get(key) or (preset if isinstance(preset, str) else "")
            while True:
                answer = (yield Question(title, node["name"].lower(), {"true": "yes", "false": "no"}.get(text, text), key == "password")).strip()
                if switch and answer not in ("yes", "no"):
                    yield "Answer yes or no"
                elif key == "interface" and answer not in interfaces:
                    yield "There is no such interface"
                elif "ipaddr" in node["type"] and not _addresses(answer, ipaddress.IPv4Address):
                    yield "Enter an IPv4 address"
                elif node["type"] == "network" and not _addresses(answer, ipaddress.IPv4Interface):
                    yield "Enter an address with the length of its network, such as 192.0.2.1/24"
                else:
                    break
            values[key], title = {"yes": "true", "no": "false"}[answer] if switch else answer, ""
        try:
            found = step(page, values)
        except ValueError as error:
            # The page is asked again, with what was entered.
            yield str(error)
            continue
        if found is None:
            return
        page, note = found if isinstance(found, tuple) else (found, "")
        if note:
            yield note


def _dhcp():
    from openros_winbox_services_windows import DHCP_SETUP, dhcp_setup
    return DHCP_SETUP, dhcp_setup


def _hotspot():
    from openros_winbox_services_windows import HOTSPOT_SETUP, hotspot_setup
    return HOTSPOT_SETUP, hotspot_setup


def take_over(holder, take):
    """What to do when Safe Mode is wanted and somebody has it. take is called with release or unroll."""
    answer = yield Question("", f"Safe Mode is on, and {holder['user']} has it over {holder['owner']}. Undo its changes, release it "
                                "and keep them, or don't take it [u/r/d]", "", False)
    otherwise = {"u": "unroll", "r": "release"}.get(answer.strip().lower()[:1])
    if otherwise:
        take(otherwise)
        yield "Safe Mode taken, the earlier changes " + ("undone" if otherwise == "unroll" else "saved")
    else:
        yield "Safe Mode not taken"


def alone(source, known=(), menu=()):
    """The command of a line that is one command of a menu and runs nothing else on the way, or None."""
    from openros_script_parse import Program, read
    from openros_scripts import command

    def runs(node):
        if isinstance(node, dict):
            return any(map(runs, node.values()))
        return isinstance(node, Program) or isinstance(node, (tuple, list)) and any(map(runs, node))
    found = read(source, menus=command, known=known, menu=menu).commands
    return found[0] if len(found) == 1 and found[0].kind == "menu" and not runs(found[0].args) else None


def confirm(question, work, words):
    """Nothing but yes lets a command go on that stops the router or replaces its settings."""
    answer = yield Question("", question + " [y/N]", "", False)
    if answer.strip().lower() in ("y", "yes"):
        from openros_rights import check_words
        from openros_scripts import held
        # The account may have lost the right since the question.
        check_words(words)
        with held(["script-eval"]):
            said = work()
        if said:
            yield said


MENUS = {"ip/dhcp-server": _dhcp, "ip/hotspot": _hotspot}


def start(menu):
    from openros_management import rows_for
    fields, step = MENUS[menu]()
    return ask(fields, step, [row["name"] for row in rows_for("interface") if row["name"] != "lo"])


def asked(words):
    """The questions of a command line, or None when it asks none."""
    menu, _, verb = "/".join(words).strip("/").rpartition("/")
    if verb != "setup" or menu not in MENUS:
        return None
    from openros_rights import check
    check(menu, verb)
    return start(menu)


class Setup(Running):
    """The questions on the terminal that the command was typed on."""

    def __init__(self, menu):
        self.menu = menu

    def rows(self, _alive):
        raise EngineError("setup asks questions. Use it on a console")

    def show(self, put, alive):
        if put is not print or not sys.stdout.isatty():
            return self.rows(None)
        import getpass
        from openros_lineedit import read
        # The command came through the standard input, so the answers come from the terminal itself.
        before, talk = sys.stdin, start(self.menu)
        with open(os.ttyname(1), encoding="utf-8", errors="replace") as sys.stdin:
            try:
                said = next(talk)
                while True:
                    if isinstance(said, str):
                        put(said)
                        said = next(talk)
                        continue
                    if said.title:
                        put(said.title + "\n")
                    answer = getpass.getpass(said.label + ": ") if said.secret else read(said.label + ": ", [], text=said.text)
                    # The time that the answer took does not count for the limits of a script.
                    alive()
                    said = talk.send(answer)
            except StopIteration:
                return None
            except (KeyboardInterrupt, EOFError):
                put("")
                return None
            finally:
                sys.stdin = before


def command(menu):
    return lambda _values, _rows: Setup(menu), ()
