# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read the script language into a tree in which every command knows its place in the text.

A mistake in the grammar refuses the whole text before any of it runs. An unknown command or parameter is no such
mistake: the tree holds the refusal at its place, and it is raised when that command is run.

What is not in the grammar is read once more with the spellings that earlier releases of OpenROS took, such as
$my_name, == and :if ($a)do={}.

Expressions are tuples with their kind first:
    ("value", constant)             ("word", text)                      a word a menu command takes as it is written
    ("var", name)                   ("join", [parts])                   a string with substitutions
    ("op", sign, left, right)       ("not" | "neg" | "inv" | "later", operand)
    ("array", [(key or None, item)])                                    ("run", Program)
    ("code", Program, text, globals, place)                             a block that runs later
    ("prop", name)                  ("group", condition)                a property and brackets in a condition
"""
from __future__ import annotations

import re

from openros_script import ItemId, LimitError, ScriptError, raw_text, typed_word

# As long as an import may be. Scripts that are kept have a limit of their own.
MAX_SCRIPT = 2 << 20
DEPTH = 64
# How tight an operator binds. Two operands side by side count as an operator too, and give the second one.
BINDS = {",": 1, " ": 2, "or": 3, "||": 3, "and": 4, "&&": 4, "in": 5, "=": 6, "!=": 6, "<": 6, ">": 6, "<=": 6, ">=": 6,
         "~": 6, "==": 6, "!~": 6, ".": 7, "<<": 8, ">>": 8, "|": 9, "^": 10, "&": 11, "+": 12, "-": 12, "*": 13, "/": 13,
         "%": 13, "->": 14}
PREFIX = {"!": "not", "-": "neg", "~": "inv", ">": "later"}
SIGNS = re.compile(r"->|!=|!~|<=|>=|&&|\|\||<<|>>|[=<>~.|^&+\-*/%,]|(?:and|or|in)(?![A-Za-z0-9_.:/])")
WIDE = re.compile(r"(?:\s|\\\n)*")
OLD_SIGNS = re.compile(r"==|" + SIGNS.pattern)
BLANK = re.compile(r"(?:[ \t\r\f\v]|\\\n[ \t]*)*")
# A word as an operand of an expression, and one that a command takes as it is written.
ATOM = re.compile(r"[A-Za-z0-9_.:/]+")
WORD = re.compile(r"[!#%&*+,\-./0-9:;<>@A-Z^_a-z|~]+".replace(";", ""))
NAME = re.compile(r"[A-Za-z0-9]+")
OLD_NAME = re.compile(r"[A-Za-z0-9_]+")
KEY = re.compile(r"[A-Za-z0-9_.\-]+")
# A few arguments have a slash in their name, such as basic-rates-a/g.
GIVEN = re.compile(r"[A-Za-z0-9_.\-]+(?:/[a-z]+(?==))?")
STEP = re.compile(r"[A-Za-z0-9_.*+\-]+")
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "_": " ", '"': '"', "\\": "\\",
           "$": "$", "?": "?"}

# The arguments of the root commands: first those that need no name, in their order, then the others. After the name
# comes the kind of value: a any, t text, d time, c a condition, b a block, n the name of a new variable, l a list of
# names, k a known variable, s a script as text, f a flag, or the words that can be given.
ROOT = {name: ([part.partition("=")[0] for part in first.split()],
               {part.partition("=")[0]: part.partition("=")[2] for part in (first + " " + rest).split()})
        for name, first, rest in (line.split("|") for line in """\
beep||frequency=t length=d as-value=f
break||
continue||
convert|value=a|from=base32,base64,base64url,byte-array,bit-array-lsb,bit-array-msb,hex,num,raw,url from-scheme=a to=base32,base64,base64url,bit-array-lsb,bit-array-msb,byte-array,hex,num,raw,url to-scheme=a transform=crlf,ed25519-private-to-ed25519-public,ed25519-private-to-x25519-private,ed25519-public-to-x25519-public,lc,lcfirst,lf,md5,none,reverse,rot13,sha256,sha512,uc,ucfirst,x25519-private-to-x25519-public transform-scheme=a
delay|delay-time=d|
deserialize|value=a|delimiter=t from=dsv,json options=json.no-string-conversion,dsv.array,dsv.plain
do|command=b|if=c on-error=b while=c
error|message=a|
execute|script=s|as-string=f file=t
exit||
find|in=a key=a from=a|
for|counter=n|do=b from=a on-error=b step=a to=a
foreach|counter=l|do=b in=a on-error=b
global|name=n value=a|do=b
grep|script=s|after=t as-array=f before=t filename=t pattern=t
if|condition=c|do=b else=b
import|file-name=t|dry-run=f from-line=t verbose=no,progress,yes policy=t
jobname||
len|value=a|
local|name=n value=a|do=b
lock|delay=d|
nothing||
onerror|error=l in=b|do=b
parse|value=a|
password||as-value=f confirm-new-password=t new-password=t old-password=t
pick|counter=a begin=a end=a|
put|message=a|
quit||
range|from=a to=a|step=a
redo||
resolve|domain-name=t|server=t server-port=t type=any,any6,ipv4,ipv6
retry|command=b delay=d|max=t on-error=b
return|value=a|
rndnum|from=a to=a|
rndstr|length=a from=a|
serialize|value=a|delimiter=t file-name=t options=json.pretty,json.no-string-conversion,dsv.ignore-size,dsv.wrap-strings,dsv.remap order=a to=dsv,json
set|name=k value=a|do=b
time|command=b|
timestamp||use-tz=f
toarray|value=a|delimiter=t
tobase64|value=a|
tobool|value=a|
tocrlf|input=t|
toid|value=a|
toip|value=a|
toip6|value=a|
tolf|input=t|
tolower|value=a|
tonsec|value=a|
tonum|value=a|
tostr|value=a|
totime|value=a|
toupper|value=a|
typeof|value=a|
undo||
while|condition=c|do=b""".splitlines())}
# The commands of /terminal, which take their arguments the same way.
TERMINAL = {"ask": (["prompt"], {"prompt": "t", "preinput": "t", "value-name": "t", "sensitive": "no,yes"}),
            "cuu": (["count"], {"count": "t"}), "el": ([], {}), "inkey": ([], {"timeout": "d"}),
            "style": (["style"], {"style": "ambiguous,comment,error,escaped,none,syntax-meta,syntax-noterm,syntax-old,syntax-val,"
                                           "varname,varname-global,varname-local"})}
# Names OpenROS has had for a while.
SPELLED = {"value": {"tolf": "input", "tocrlf": "input", "pick": "counter", "find": "in"},
           "start": {"pick": "begin", "find": "from"}, "from": {"pick": "begin"}, "to": {"pick": "end"}}
EXTRA = frozenset("tobase64 tolower toupper".split())
# The commands every menu may have, for a menu that nothing is known about.
VERBS = frozenset("""add set remove enable disable move make-static reset-alert edit reset print export import get find
    read run run-file save load update start stop restart flush unset renew release comment reboot shutdown
    reset-configuration ping traceroute fetch scan backup monitor monitor-traffic monitor-slaves info warning error
    debug""".split())
CONDITIONS = frozenset("print find export".split())
SAMPLES = frozenset("monitor monitor-traffic monitor-slaves cable-test".split())


def signature(name):
    """What a command of the root or of /terminal takes, or None."""
    return ROOT.get(name) or TERMINAL.get(name.removeprefix("terminal/")) if name.count("/") < 2 else None


class Program:
    """The commands of a text or of a block, in their order."""
    __slots__ = ("commands", "line")

    def __init__(self, commands, line):
        self.commands, self.line = commands, line


class Command:
    """One command. kind is block, call, root, menu or path. text: the reading that it comes from, for its places."""
    __slots__ = ("kind", "name", "args", "line", "path", "text", "wrong", "places")

    def __init__(self, kind, name, args, line, path=(), text=None, wrong=None, places=()):
        self.kind, self.name, self.args, self.line = kind, name, args, line
        self.path, self.text, self.wrong, self.places = path, text, wrong, places

    @property
    def refusal(self):
        """What is wrong with a name in it, or None. It is an error only when the command runs."""
        return self.wrong and f"{self.wrong[0]} {self.text.place(self.wrong[1])}"

    def title(self):
        """The command as an error names it."""
        if self.kind == "menu" and (self.path, self.name) == ((), "ping"):
            return "/tool/ping"
        return {"root": f"/{self.name}" if "/" in self.name else f":{self.name}", "menu": "/" + "/".join([*self.path, self.name]), "call": f"${self.name or ''}"}.get(self.kind, "")

    def place_of(self, word, before=False):
        """Where an argument ends, which is where a menu that does not know it stops. before: where it starts."""
        found = next(((start if before else end) for name, start, end in self.places
                      if name == word or self.text.src[start:end] == word), None)
        return found and self.text.place(found)


class Refused(ScriptError):
    """The text is not in the grammar. The message says where."""
    def __init__(self, message, line=None, where="", argument=None):
        super().__init__(message, line, where, argument)


def tidy(source):
    if not isinstance(source, str):
        raise ScriptError("expected script text")
    if len(source) > MAX_SCRIPT:
        raise LimitError("script too large")
    return source.replace("\r\n", "\n").replace("\r", "\n")


def read(source, *, menus=None, known=(), line=1, column=1, inside=False, menu=()):
    """Return the Program of a text. menus: the adapter that knows the menus, or None. known: global variables that are
    declared already. line, column: where the text starts in the one it was taken from. inside: it is a function. menu: the menu a console is in."""
    parser = Parser(tidy(source), menus, known, line, column)
    parser.menu = tuple(menu)
    if inside:
        parser.names.append(Names(True))
    found = []
    for command, _, _, wrong in parser.parts():
        if wrong:
            raise wrong
        found.append(command)
    return Program(found, line)


def statements(source, menus, known=(), *, again=False):
    """The commands of a file by the lines they are on: [(commands, first line, last line, what is wrong there)].
    Reading ends at a mistake. again: it goes on in the next line."""
    parser, found = Parser(tidy(source), menus, known, 1, 1), []
    while True:
        wrong = None
        for command, start, end, wrong in parser.parts():
            first = parser.line(start)
            last = parser.line(max(start, end - 1))
            if wrong and (end >= parser.end or parser.open and parser.src[end] == "\n"):
                # A bracket that is still open takes the next line along.
                last = min(last + 1, parser.first + parser.src.count("\n"))
            commands = [] if wrong else [command]
            if found and first <= found[-1][2]:
                commands, first = found[-1][0] + commands, found[-1][1]
                found.pop()
            found.append((commands, first, max(last, first), wrong))
            if wrong:
                break
        if not wrong or not again:
            return found
        parser.at = parser.src.find("\n", parser.at)
        if parser.at < 0:
            return found


class Names(dict):
    """The variables a block declares: {name: whether it is a global one}. alone: it is a function, which sees no local
    variable of what is around it."""
    def __init__(self, alone=False, names=()):
        super().__init__(names)
        self.alone = alone


class Parser:
    def __init__(self, source, menus, known, line, column):
        self.src, self.at, self.end = source, 0, len(source)
        self.menus, self.menu = menus, ()
        self.names = [Names(names=dict.fromkeys(known, True))]
        self.first, self.column = line, column
        self.depth = 0
        # The variables read so far. A function keeps those of them that are global around it.
        self.used = []
        self.seen, self.lines = 0, 0
        # Whether the last mistake was between brackets.
        self.open = False
        self.lenient(False)

    def lenient(self, old):
        """Whether to take what earlier releases took."""
        # wide: earlier releases took a line end between brackets for a blank.
        self.old, self.wide = old, False
        self.signs, self.named = (OLD_SIGNS, OLD_NAME) if old else (SIGNS, NAME)

    def parts(self):
        """Yield the commands one by one: (command, start, end, None), and at a mistake (None, start, end, the mistake)."""
        while True:
            if not self.between():
                # A closing bracket that nothing opened ends the text.
                return
            kept = self.at, self.menu, self.depth, self.seen, self.lines, len(self.names)
            for old in (False, True):
                self.at, self.menu, self.depth, self.seen, self.lines = kept[:5]
                del self.names[kept[5]:], self.used[:]
                self.lenient(old)
                try:
                    command = self.command()
                    self.finish(command)
                    wrong = None
                    break
                except Refused as exc:
                    # The mistake is where the grammar says, not where the older spellings end.
                    wrong = wrong if old else exc
                    if not old:
                        stopped, self.open = self.at, self.depth > kept[2]
                except LimitError:
                    raise
                finally:
                    self.lenient(False)
            if wrong:
                self.at = max(stopped, kept[0])
                del self.names[kept[5]:]
                self.menu, self.depth = kept[1:3]
                yield None, kept[0], self.at, wrong
                return
            yield command, kept[0], self.at, None

    # Where things are.

    def line(self, at=None):
        at = self.at if at is None else at
        if at < self.seen:
            return self.first + self.src.count("\n", 0, at)
        # Lines are asked for in the order of the text, so each part of it is counted once.
        self.lines += self.src.count("\n", self.seen, at)
        self.seen = at
        return self.first + self.lines

    def place(self, at=None):
        at = min(self.at if at is None else at, self.end + 1)
        start = self.src.rfind("\n", 0, at) + 1
        column = len(self.src[start:at].encode("utf-8", "replace")) + 1 + max(0, at - self.end)
        line = self.first + self.src.count("\n", 0, at)
        return f"(line {line} column {column + (self.column - 1 if not start else 0)})"

    def refuse(self, text="syntax error", at=None):
        raise Refused(f"{text} {self.place(at)}")

    def deeper(self):
        self.depth += 1
        if self.depth > DEPTH:
            raise LimitError("nesting limit exceeded", self.line())

    # Blanks and words.

    def blanks(self):
        self.at = (WIDE if self.wide else BLANK).match(self.src, self.at).end()

    def char(self):
        return self.src[self.at:self.at + 1]

    def ended(self):
        """At the end of a command."""
        if self.at >= self.end or self.src[self.at] in "\n;}]":
            return True
        # Earlier releases took a comment behind a command as well.
        return self.old and self.src[self.at] == "#" and self.src[self.at - 1:self.at] in (" ", "\t")

    # The text as a list of commands.

    def between(self):
        """Go to the next command. False at the end of the text or of the block."""
        while True:
            self.blanks()
            c = self.char()
            if c and c in "\n;":
                self.at += 1
            elif c == "#":
                end = self.src.find("\n", self.at)
                self.at = self.end if end < 0 else end
            else:
                return bool(c) and c not in "]}"

    def finish(self, command):
        end = self.at
        self.blanks()
        if not self.ended():
            self.refuse("expected end of command", end if command.kind == "block" else None)

    def program(self, closing, missing="syntax error", names=None):
        """The commands up to the closing character, which is taken as well."""
        self.deeper()
        commands, first, menu, wide = [], self.line(), self.menu, self.wide
        self.wide = False
        self.names.append(Names() if names is None else names)
        while self.between():
            commands.append(self.command())
            self.finish(commands[-1])
        if self.char() != closing:
            self.refuse(missing)
        self.at += 1
        self.names.pop()
        self.menu, self.wide = menu, wide
        self.depth -= 1
        return Program(commands, first)

    def command(self):
        start, line, c = self.at, self.line(), self.char()
        if c == "{":
            self.at += 1
            menu = self.menu
            return Command("block", "", self.program("}", "missing closing brace"), line, menu)
        if c == "$":
            node = self.variable()
            if self.old:
                node = self.indexed(node)
            return self.call(node, node[1] if node[0] == "var" else None, line)
        if c in "([":
            return self.call(self.bracketed(), None, line)
        if c in ":/":
            self.at += 1
            self.blanks()
            if c == "/" and self.ended():
                self.menu = ()
                return Command("path", "", (), line)
            return self.walk([], line, True, c)
        return self.walk(list(self.menu), line, False, "")

    # Menus and commands.

    def walk(self, path, line, absolute, sign):
        """Follow the words down the menus to a command or to the menu they end at."""
        named = False
        while True:
            at, word = self.at, None
            if self.char() == "{" and (named or absolute):
                menu, self.menu = self.menu, tuple(path)
                self.at += 1
                block = self.program("}", "missing closing brace")
                self.menu = menu
                return Command("block", "", block, line, tuple(path))
            if self.src.startswith("..", at):
                self.at += 2
                path = path[:-1]
            else:
                found = STEP.match(self.src, at)
                if not found:
                    self.refuse("expected command name")
                word = found[0]
                self.at = found.end()
                if self.char() == "=":
                    self.refuse()
                if not path and word in ROOT and not (named or self.menu and not absolute or word == "import" and self.menu):
                    return self.root(word, line)
                if path == ["terminal"]:
                    short = [name for name in TERMINAL if name.startswith(word)]
                    if len(short) == 1:
                        return self.root("terminal/" + short[0], line)
                what, word = self.look(path, word)
                if what == "root":
                    return self.root(word, line)
                if what == "bad":
                    # Nothing knows it. The rest of it has to be plain words, and none of it is used.
                    self.arguments(plain=True)
                    return Command("path", "", (), line, text=self, wrong=(f"bad command name {word}", at))
                if what == "command":
                    return self.device(path, word, line)
                path = [*path, word]
            named, glued = True, self.at
            self.blanks()
            if self.char() == "/" and glued == self.at:
                self.at += 1
                self.blanks()
                if self.char() == "/":
                    self.refuse("expected command name")
                if not self.ended():
                    continue
            if self.ended():
                self.menu = tuple(path)
                return Command("path", "", (), line, tuple(path))
            if glued == self.at and word is not None and self.char() != "{":
                self.refuse("expected end of command")
            if word is not None and not self.menus and (self.char() in '"$([' or (key := KEY.match(self.src, self.at))
                                                        and self.src.startswith("=", key.end())):
                # Without the menus at hand a name in front of arguments is a command.
                return self.device(path[:-1], word, line)

    def look(self, path, word):
        """What a word is in a menu: ("menu" | "command" | "root" | "bad", its full name)."""
        look = getattr(self.menus, "look", None)
        if look:
            found = look(path, word, self.following(), ROOT.keys() - EXTRA)
            if found:
                return found
        elif not path and word not in VERBS:
            # The name of a root command can be cut short as long as it is the only one.
            found = [name for name in ROOT if name.startswith(word) and name not in EXTRA]
            if len(found) == 1:
                return "root", found[0]
        return ("command" if word in VERBS else "menu"), word

    def following(self):
        """The word behind the one just read."""
        at = BLANK.match(self.src, self.at).end()
        if self.src.startswith("/", at) and at == self.at:
            at = BLANK.match(self.src, at + 1).end()
        found = STEP.match(self.src, at)
        return found[0] if found and self.src[found.end():found.end() + 1] != "=" else ""

    def call(self, function, name, line):
        return Command("call", name, (function, self.arguments()), line)

    def arguments(self, plain=False):
        """The arguments of a function: values and name=value, each value one word, string or bracket."""
        found = []
        while True:
            before = self.at
            self.blanks()
            if self.ended():
                return found
            if before == self.at:
                self.refuse("expected end of command" if found else "syntax error")
            key = KEY.match(self.src, self.at)
            if key and self.src.startswith("=", key.end()):
                self.at = key.end() + 1
                if self.old:
                    self.blanks()
                if self.ended() or self.char() in "{ \t":
                    if not self.old or self.ended():
                        self.refuse(at=key.end())
                found.append((key[0], self.operand("t", key[0], plain)))
                continue
            if self.char() == "{" and not self.old:
                self.refuse()
            value = self.operand("t", "message", plain)
            if self.char() == "=":
                if not self.old or value[0] != "value":
                    self.refuse()
                # A quoted name, as in $f "a b"=1.
                self.at += 1
                found.append((value[1], self.operand("t", value[1], plain)))
                continue
            found.append((None, value))

    def root(self, name, line):
        """A command of the console itself. Its arguments are known, and each takes its kind of value."""
        order, kinds = signature(name)
        args, wrong, declared = {}, None, []
        waiting = list(order)
        while True:
            before = self.at
            self.blanks()
            if self.ended():
                break
            if before == self.at and not (self.old and self.src[before - 1] in ')]}"' or self.old and not args):
                self.refuse("expected end of command")
            start = self.at
            word = KEY.match(self.src, start)
            key = word and self.key(name, word[0], kinds)
            if word and self.src.startswith("=", word.end()) and not (key is None and self.old and self.loose(name)):
                self.at = word.end() + 1
                if key and kinds[key] == "f":
                    if not self.old:
                        self.refuse("expected end of command", word.end())
                    args[key] = self.operand("a", key)
                    continue
                if key is None or key in args:
                    # The value is read, so that the place behind it is known, and then nothing uses it.
                    if self.ended() or self.char() in " \t":
                        self.refuse()
                    self.operand("t", word[0], plain=True)
                    wrong = wrong or (f"bad parameter {word[0]}", self.at)
                    continue
                self.blanks()
                if self.ended():
                    continue
                args[key] = self.value(kinds[key], key, declared, name in ASIDE)
                continue
            if key and kinds[key] == "f" and key not in args and WORD.match(self.src, start).end() == word.end():
                self.at = word.end()
                args[key] = ("value", True)
                continue
            if key and kinds[key] == "b" and key not in args and key != "command":
                # do {...} is do={...}.
                after = BLANK.match(self.src, word.end()).end()
                if self.src.startswith("{", after):
                    self.at = after
                    args[key] = self.value("b", key, declared, name in ASIDE)
                    continue
            if name == "do" and key == "while" and "while" not in args:
                after = BLANK.match(self.src, word.end()).end()
                if after < self.end and self.src[after] in '([$"':
                    self.at = after
                    args[key] = self.value("c", key, declared)
                    continue
            place = next((item for item in waiting if item not in args), None)
            if place is None and key and kinds[key] != "f" and WORD.match(self.src, start).end() == word.end():
                if not self.old or name != "import" or key != "verbose":
                    self.refuse("expected end of command", start)
                self.at = word.end()
                args[key] = ("value", "yes")
                continue
            if place is None:
                found = WORD.match(self.src, start)
                if not found or self.src[start] in "!#":
                    self.refuse("expected end of command")
                self.at = found.end()
                wrong = wrong or (f"bad parameter {found[0]}", self.at)
                continue
            waiting = waiting[waiting.index(place) + 1:]
            args[place] = self.value(kinds[place], place, declared)
        if name in ("local", "global"):
            for word in declared:
                # A name stays what it was declared as first.
                self.names[-1].setdefault(word, name == "global")
        return Command("root", name, args, line, text=self, wrong=wrong)

    @staticmethod
    def loose(name):
        """Commands whose value earlier releases took with a sign in it and without brackets, as in :put a=b."""
        return name in ("put", "error", "return", "if", "while", "set", "local", "global")

    def key(self, command, word, kinds):
        """The argument a name stands for: itself, one it begins, or an older name of it."""
        if word in kinds:
            return word
        found = [name for name in kinds if name.startswith(word)]
        if len(found) == 1:
            return found[0]
        return SPELLED.get(word, {}).get(command)

    # Values.

    def value(self, kind, key, declared, alone=False):
        """One value of a root command, by the kind of value its argument takes."""
        c = self.char()
        if kind in ("n", "l"):
            return self.fresh(kind, declared)
        if kind == "k":
            return self.known()
        if kind == "b":
            if c == "{":
                return self.code("expected closing brace", declared, alone)
            return self.operand("t", key)
        if kind == "s":
            if c == "{":
                return self.code("expected closing brace", seen=True)
            if not c or c not in '"([$':
                self.refuse()
            return self.operand("a", key)
        if kind == "c":
            if self.old:
                return self.spread(key)
            if not c or c not in '"([$':
                self.refuse()
            return self.operand("a", key)
        if kind in ("a", "t", "d"):
            if self.old and kind == "a" and key in ("message", "value"):
                return self.spread(key)
            return self.operand(kind, key)
        # One of several words, or a list of them.
        if c and c in '"([$':
            return self.operand("t", key)
        found = WORD.match(self.src, self.at)
        words = kind.split(",")
        if not found or not all(any(word.startswith(part) for word in words) for part in found[0].split(",")):
            self.refuse()
        self.at = found.end()
        # A part of the word stands for the first it begins.
        return ("value", ",".join(part if part in words else next(word for word in words if word.startswith(part))
                                  for part in found[0].split(",")))

    def spread(self, key):
        """An expression without brackets around it, up to the next argument."""
        start = self.at
        if self.char() not in '"([${!':
            word = WORD.match(self.src, start)
            if word:
                after = BLANK.match(self.src, word.end()).end()
                if after >= self.end or self.src[after] in "\n;}]" or KEY.match(self.src, after) and not re.compile(
                        r"(?:and|or|in)\b").match(self.src, after):
                    return self.operand("a", key)
        left = self.expression(1, stop=True)
        return left

    def fresh(self, kind, declared):
        """The name of a new variable, or several with commas between them."""
        found = []
        while True:
            at = self.at
            if self.char() == '"':
                value = self.quoted("syntax error")
                if value[0] != "value" or not value[1]:
                    self.refuse(at=at)
                name = str(value[1])
            else:
                if self.old and self.char() == "$":
                    self.at += 1
                word = self.named.match(self.src, self.at)
                if not word:
                    self.refuse("expected variable name" if found else "syntax error")
                name = word[0]
                self.at = word.end()
            found.append(name)
            declared.append(name)
            if self.old and kind == "l" and self.src.startswith(",", after := BLANK.match(self.src, self.at).end()):
                self.at = after
            if kind != "l" or self.char() != ",":
                break
            self.at += 1
            if self.old:
                self.blanks()
        return ("value", found if kind == "l" else found[0])

    def known(self):
        """The variable :set changes: its name, or a place in it as ($a->"b")."""
        at, c = self.at, self.char()
        if c == "$":
            node = self.variable()
            return self.indexed(node) if self.old else node
        if c and c in "([":
            return self.operand("a", "name")
        if c == '"':
            node = self.quoted("syntax error")
            if node[0] == "value" and self.exists(str(node[1])):
                return ("var", str(node[1]))
            self.refuse(at=at)
        word = self.named.match(self.src, at)
        if not word or not self.exists(word[0]):
            self.refuse()
        self.at = word.end()
        return ("var", word[0])

    def exists(self, name):
        """Whether :set can change a variable."""
        for names in reversed(self.names):
            if name in names:
                return True
            if names.alone:
                # The names of the arguments a function is called with are not known here.
                return self.old
        return False

    def around(self, used):
        """Those of some variables that are global ones at this place."""
        found = ((name, next((names[name] for names in reversed(self.names) if name in names), False)) for name in used)
        return tuple(name for name, everywhere in found if everywhere)

    def indexed(self, node):
        """$a->"b" without brackets."""
        while self.src.startswith("->", BLANK.match(self.src, self.at).end()):
            self.blanks()
            self.at += 2
            self.blanks()
            node = ("op", "->", node, self.atom())
        return node

    def code(self, missing, declared=(), alone=False, menu=None, seen=False):
        """A block that is run later, with the names its command declares. alone: it is a function."""
        start = self.at + 1
        self.at = start
        line, begin = self.line(), self.src.rfind("\n", 0, start) + 1
        before = self.src[begin:start]
        place = line, len(before if before.isascii() else before.encode("utf-8", "replace")) + (1 if begin else self.column)
        kept, self.menu, used = self.menu, self.menu if menu is None else menu, len(self.used)
        program = self.program("}", missing, Names(alone, dict.fromkeys(declared, False)))
        self.menu = kept
        known = self.around(sorted(set(self.used[used:]))) if alone or seen else ()
        return ("code", program, self.src[start:self.at - 1], known, place)

    def operand(self, kind, key, plain=False):
        """A value outside of brackets: one word as it is written, a string, or something in brackets."""
        at, c = self.at, self.char()
        if c == '"':
            value = self.quoted(f"expected {key} value")
        elif c == "$":
            value = self.variable()
        elif c == "(" and not plain:
            value = self.bracketed()
        elif c == "[" and not plain:
            value = self.bracketed()
        elif c == "{" and kind == "a":
            self.at += 1
            value = self.array()
            if not value[1] and not self.old:
                self.refuse()
        else:
            word = WORD.match(self.src, at)
            if not word or c == "!" and kind not in ("t", "w"):
                self.refuse()
            self.at = word.end()
            text = word[0]
            if kind == "w":
                return ("word", text)
            if kind == "a":
                return ("value", typed_word(text, True))
            if kind == "d":
                return ("value", typed_word(text, True, seconds=True))
            return ("value", text)
        if self.old and self.at < self.end and self.src[self.at] not in " \t\n;}])=" and kind != "a":
            return self.glued(value, kind, key)
        return value

    def glued(self, value, kind, key):
        """Earlier releases joined what stands together, as in comment=a$b."""
        parts = [value]
        while self.at < self.end and self.src[self.at] not in " \t\n;}])=\\":
            parts.append(self.operand("t", key) if self.char() != "=" else ("value", "="))
        return ("join", parts)

    def bracketed(self):
        opening = self.char()
        self.at += 1
        if opening == "[":
            # What a command in brackets declares and the menu it goes to end with the bracket.
            return ("run", self.program("]"))
        self.deeper()
        wide, self.wide = self.wide, self.old
        self.blanks()
        if self.char() == ")":
            self.refuse(at=self.at + 1)
        value = self.expression(1)
        self.blanks()
        if self.char() != ")":
            self.refuse()
        self.at, self.wide = self.at + 1, wide
        self.depth -= 1
        return value

    def variable(self):
        """$name, $"any name", and in old texts ${...}."""
        self.at += 1
        c = self.char()
        if c == '"':
            found = ENCLOSED.match(self.src, self.at)
            text = found and found[1]
            if not found or not self.old and ("\\" in text or "$" in text):
                self.refuse(at=found.end() if found else self.end)
            self.at = found.end()
            self.used.append(text)
            return ("var", text)
        word = self.named.match(self.src, self.at)
        if not word:
            self.refuse()
        self.at = word.end()
        self.used.append(word[0])
        return ("var", word[0])

    def quoted(self, wrong):
        """A string. What follows a $ in it is put into it when it is used."""
        parts, text = [], []
        src = self.src
        self.at += 1
        while True:
            found = QUOTED.match(src, self.at)
            text.append(found[0])
            self.at = found.end()
            c = self.char()
            if c == '"':
                self.at += 1
                break
            if not c:
                self.refuse(wrong)
            if c == "\\":
                text.append(self.escape(wrong))
                continue
            if text:
                parts.append(text)
                text = []
            following = src[self.at + 1:self.at + 2]
            if following and following in "([":
                self.at += 1
                parts.append(self.bracketed())
            else:
                parts.append(self.variable())
        parts.append(text)
        done = []
        for part in parts:
            if isinstance(part, list):
                part = ("value", join_escapes(part))
                if not part[1] and len(parts) > 1:
                    continue
            done.append(part)
        if len(done) == 1 and done[0][0] == "value":
            return done[0]
        # A string is text, also where it holds nothing but one value.
        return ("join", done)

    def escape(self, wrong):
        """What a backslash stands for. The bytes of \\C3\\A9 are joined into characters afterwards."""
        start = self.at
        self.at += 1
        c = self.char()
        if c == "\n":
            # Two lines are joined, and the second one goes on after its indentation.
            self.at += 1
            while self.char() in (" ", "\t") and self.at < self.end:
                self.at += 1
            return ""
        if c in "0123456789ABCDEF" and c:
            following = self.src[self.at + 1:self.at + 2]
            if following and following in "0123456789ABCDEF":
                self.at += 2
                return bytes([int(c + following, 16)])
            if not self.old:
                self.refuse(wrong, start if wrong == "syntax error" else self.at + 1)
        if c in ESCAPES and c:
            self.at += 1
            return ESCAPES[c]
        if not self.old or not c:
            self.refuse(wrong, start if wrong == "syntax error" else None)
        self.at += 1
        return c

    def array(self):
        """{1;2}, {a=1;b=2}. A line end is as good as a semicolon."""
        self.deeper()
        found, wide, self.wide = [], self.wide, False
        while True:
            self.blanks()
            c = self.char()
            if c == "\n":
                self.at += 1
                continue
            if c == "}":
                self.at, self.wide = self.at + 1, wide
                break
            key = None
            word = KEY.match(self.src, self.at)
            if word and self.src.startswith("=", word.end()) and not self.src.startswith("==", word.end()):
                key = word[0]
                self.at = word.end() + 1
            elif c == '"':
                start = self.at
                value = self.quoted("syntax error")
                if self.char() == "=" and value[0] == "value" and "\\" not in self.src[start:self.at]:
                    self.at += 1
                    key = str(value[1])
                else:
                    self.at = start
            elif self.old and c in "$([" and c:
                start = self.at
                value = self.atom()
                if self.char() == "=" and not self.src.startswith("==", self.at):
                    self.at += 1
                    key = value
                else:
                    self.at = start
            block = key is not None and BLOCK.match(self.src, self.at)
            self.blanks()
            if block:
                self.at = block.end() - 1
                found.append((key, self.code("expected closing brace", alone=True)))
            elif key is not None and self.char() in (";", "}", "\n"):
                found.append((None, ("value", key)))
            else:
                found.append((key, self.expression(1)))
            self.blanks()
            if self.old and self.char() == "\n" and self.src.startswith(";", after := WIDE.match(self.src, self.at).end()):
                self.at = after
            c = self.char()
            if c and c in ";\n":
                self.at += 1
            elif c != "}":
                self.refuse()
        self.depth -= 1
        return ("array", found)

    # Expressions.

    def expression(self, least, stop=False, props=False, left=None):
        """Operators by how tight they bind. stop: it is without brackets, and ends at name= and at a block.
        left: the first value, where it has been read already."""
        left, inside = left or self.unary(props), 0
        while True:
            before = self.at
            self.blanks()
            c = self.char()
            if not c or c in ")];\n}":
                break
            found = self.signs.match(self.src, self.at)
            sign = found[0] if found else " "
            if not found and stop:
                self.at = before
                break
            if BINDS[sign] < least:
                break
            if found:
                self.at = found.end()
                self.blanks()
            # << and >> group from the right, all others from the left.
            shift = sign in ("<<", ">>")
            following = BINDS[sign] + (not shift)
            if shift:
                self.deeper()
                inside += 1
            if props and left[0] == "prop" and found and BINDS[sign] >= 5 and sign not in ("->", "."):
                # name="ether".$n compares with the whole value. A word goes up to the next blank.
                right = self.expression(following, stop, left=self.wanted(left[1]))
            else:
                right = self.expression(following, stop, props)
            left = ("not", ("op", "~", left, right)) if sign == "!~" else ("op", SAME.get(sign, sign), left, right)
        self.depth -= inside
        return left

    def unary(self, props=False):
        self.blanks()
        c = self.char()
        if c in PREFIX and c:
            self.at += 1
            self.deeper()
            node = (PREFIX[c], self.unary(props))
            self.depth -= 1
            return node
        if self.old and (c == "+" or NOT.match(self.src, self.at)):
            self.at += 1 if c == "+" else 3
            self.deeper()
            node = self.unary(props)
            self.depth -= 1
            return node if c == "+" else ("not", node)
        return self.atom(props)

    def atom(self, props=False):
        c = self.char()
        if c == '"':
            return self.quoted("syntax error")
        if c == "$":
            return self.variable()
        if c == "(" and props:
            self.at += 1
            self.deeper()
            value = self.expression(1, props=props)
            self.blanks()
            if self.char() != ")":
                self.refuse()
            self.at += 1
            self.depth -= 1
            return ("group", value)
        if c and c in "([":
            return self.bracketed()
        if c == "{":
            self.at += 1
            return self.array()
        word = (PROPERTY if props else ATOM).match(self.src, self.at)
        if not word:
            if self.old and c == "*":
                found = IDENTIFIER.match(self.src, self.at)
                if found:
                    self.at = found.end()
                    return ("value", typed_word(found[0], True))
            # The bracket that closes is taken before the value is missed.
            self.refuse(at=self.at + (bool(c) and c in ")}]"))
        self.at = word.end()
        value = typed_word(word[0], False)
        if value is None and "/" in word[0] and not props:
            # The original takes (10/2) for a name that nothing has. Here it has always been a division.
            before = word[0].partition("/")[0]
            value = typed_word(before, False)
            if value is not None:
                self.at = word.start() + len(before)
        if value is not None:
            return ("value", value)
        self.used.append(word[0])
        return ("prop" if props else "var", word[0])

    # The commands of the menus.

    def device(self, path, verb, line):
        """A command of a menu. Its words go to the menu as they are written, and where each one ends is kept."""
        args, places, kept = [], [], self.menu
        # A command in the arguments begins in the menu of this one.
        self.menu = tuple(path)
        while True:
            before = self.at
            self.blanks()
            if self.ended():
                break
            if before == self.at and not self.old:
                self.refuse("expected end of command")
            start = self.at
            word = GIVEN.match(self.src, start)
            after = self.src[word.end():word.end() + 1] if word else ""
            if verb in CONDITIONS and word and word[0] == "where" and after != "=":
                self.at = word.end()
                places.append(("where", start, self.at))
                self.blanks()
                if self.ended():
                    if verb == "find":
                        break
                    self.refuse("expected end of command", start)
                args.append(("where", self.expression(1, props=True)))
                break
            if verb == "find" and not (word and (word[0] == "from" and after == "=" or word[0] in ("as-value", "from") and after in ("", " "))):
                # The condition of find needs no word in front of it.
                if self.char() == "!" and not self.old:
                    self.refuse()
                args.append(("find", self.expression(1, props=True)))
                places.append(("find", start, self.at))
                break
            sign = self.char() == "!" and KEY.match(self.src, start + 1)
            if sign:
                self.at = sign.end()
                args.append((None, ("word", "!" + sign[0])))
            elif word and after == "=":
                self.at = word.end() + 1
                self.blanks()
                if self.ended():
                    args.append((word[0], None))
                elif self.char() == "{":
                    # A menu keeps the text of a script. It has to be one all the same.
                    code = self.code("expected closing brace", menu=None if word[0] == "do" and verb in SAMPLES else ())
                    args.append((word[0], code if word[0] == "do" and verb in SAMPLES else ("word", code[2])))
                else:
                    args.append((word[0], self.operand("w", word[0])))
            else:
                if self.char() == "{" and not self.old:
                    self.refuse()
                args.append((None, ("word", self.code("expected closing brace", menu=())[2]) if self.char() == "{"
                             else self.operand("w", "message")))
            places.append((word[0] if word else None, start, self.at))
        self.menu = kept
        return Command("menu", verb, args, line, tuple(path), self, None, places)

    def wanted(self, name):
        """The value a property is compared with. A word is taken as it is written."""
        at = self.at
        if not self.old and self.src[at - 1:at] in (" ", "\t"):
            back = at
            while self.src[back - 1:back] in (" ", "\t"):
                back -= 1
            if self.src[back - 1:back] == "=" and self.src[back - 2:back - 1] not in ("!", "<", ">"):
                self.refuse(f"expected {name} value", back)
        c = self.char()
        if c and c in '"$[({':
            return self.quoted(f"expected {name} value") if c == '"' else self.atom()
        word = None if self.ended() else WORD.match(self.src, at)
        if not word:
            self.refuse(f"expected {name} value")
        self.at = word.end()
        return ("word", word[0])


# The commands whose block is a function.
ASIDE = frozenset(("local", "global", "set"))
BLOCK = re.compile(r"do[ \t]*=?[ \t]*\{")
NOT = re.compile(r"not[ \t(\[$]")
IDENTIFIER = re.compile(r"\*[0-9a-fA-F]+")
ENCLOSED = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
QUOTED = re.compile(r'[^"\\$]*')
PROPERTY = re.compile(r"[A-Za-z0-9_.\-:/]+")
SAME = {"==": "=", "&&": "and", "||": "or"}


def join_escapes(parts):
    """Join the pieces of a string. Bytes written one by one can make up a character, or none."""
    if not any(isinstance(part, bytes) for part in parts):
        return "".join(parts)
    return raw_text(b"".join(part if isinstance(part, bytes) else part.encode("utf-8", "surrogatepass") for part in parts))
