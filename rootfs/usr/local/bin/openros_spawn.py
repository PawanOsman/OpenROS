# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Commands for the services and the console, without starting a program for each of them.

Starting openros means an interpreter and about 170 modules, which takes a router longer than the command itself. A
service that runs commands therefore has a helper: a process that imports all of that once and then only forks. Every
command is still a process of its own, with its own output, exit status, locks and memory, and each one starts from
the same state.

The helper hears its own service only, over a pair of sockets without a name, and runs with the rights the service
has. A command that the helper did not begin runs in a new program, as before. One that it began is never repeated.

A console works the same way. Its commands have its terminal, and Ctrl-C reaches them from there.

A helper that nobody uses costs little: it loads its modules when somebody comes, see warm(), and ends after a while
without commands.

A command may run others: a listing of the command engine asks the menu's own backend. So each command has a helper of
its own, which is a copy of it from before its first line.
"""
import atexit
import contextlib
import contextvars
import gc
import math
import os
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import types
import weakref

PROGRAM = "/usr/local/bin/openros"
TITLE = b"openros commands"
# After a helper that ended without any answer, the next one is started this many seconds later.
REST = 60
# A helper without commands for this many seconds ends and gives its memory back. warm() or a command starts the next.
IDLE = 600
# A program without a helper, such as a script, gets one after this many commands.
MANY = 3
# What a helper says about a command: not begun because its code is out of date, begun, ended. What it hears: kill,
# and that commands will come.
STALE, BEGUN, ENDED, KILL, WAKE = b"S", b"B", b"X", b"K", b"W"
_lock = threading.Lock()
_helper = None
_wanted, _rest = False, 0.0
_console = False
_ran = 0
# The helper of leave().
_aside, _aside_rest = None, 0.0


# ---- the service's side ----
class Helper:
    def __init__(self, control, pid, wait, proven):
        # proven: it has answered, or it is a copy of a service that works.
        self.control, self.proven = control, proven
        self.process = os.pidfd_open(pid)
        if wait:
            threading.Thread(target=wait, daemon=True).start()

    def close(self):
        """A helper that hears nobody any more ends after its last command. Other threads may still use the socket, so
        it is only shut down here."""
        with contextlib.suppress(OSError):
            self.control.shutdown(socket.SHUT_RDWR)
        os.close(self.process)
        self.process = None

    def wake(self):
        """Have it load what commands need. False when it is gone."""
        try:
            self.control.send(WAKE, socket.MSG_DONTWAIT)
            return True
        except BlockingIOError:
            return True  # It has enough to do.
        except OSError:
            return False

    def begin(self, words, env, streams, timeout=None, actor=None):
        """Start a command with these three descriptors. Returns the socket that tells its end, or None when it did
        not begin."""
        until = timeout and time.monotonic() + timeout
        with contextlib.ExitStack() as theirs:
            line = None
            try:
                request = os.memfd_create("openros-command")
                theirs.callback(os.close, request)
                with open(request, "wb", closefd=False) as file:
                    file.write(_packed(words, env, actor))
                line, their_line = socket.socketpair()
                theirs.enter_context(their_line)
                self.control.settimeout(timeout)
                socket.send_fds(self.control, [b"\0"], [their_line.fileno(), request, *streams])
                theirs.close()
                line.settimeout(until and max(until - time.monotonic(), 0.001))
                said = line.recv(1)
            except TimeoutError:
                # The helper itself hangs. It must not begin this command later.
                line.close()
                with _lock:
                    if self.process is not None:
                        signal.pidfd_send_signal(self.process, signal.SIGKILL)
                raise subprocess.TimeoutExpired(words, timeout) from None
            except OSError:
                said = b""
            except KeyboardInterrupt:
                if line:
                    with line, contextlib.suppress(OSError):
                        line.sendall(KILL)
                raise
        self.proven = self.proven or bool(said)
        if said == BEGUN:
            return line
        if line:
            line.close()
        return None

    def ask(self, words, env, timeout, actor):
        """The result of a command with nothing on its input, or None when it did not begin."""
        until = time.monotonic() + timeout
        with contextlib.ExitStack() as ours, contextlib.ExitStack() as theirs:
            def pipe():
                for end, stack in zip(ends := os.pipe(), (ours, theirs)):
                    stack.callback(os.close, end)
                return ends
            try:
                null = os.open("/dev/null", os.O_RDONLY)
                theirs.callback(os.close, null)
                (out, their_out), (err, their_err) = pipe(), pipe()
            except OSError:
                return None
            line = self.begin(words, env, (null, their_out, their_err), timeout, actor)
            if not line:
                return None
            ours.enter_context(line)
            theirs.close()
            told, found = b"", {out: [], err: []}
            with selectors.PollSelector() as ready:
                for end in (line, out, err):
                    ready.register(end, selectors.EVENT_READ)
                while ready.get_map():
                    left = until - time.monotonic()
                    if left <= 0:
                        with contextlib.suppress(OSError):
                            line.settimeout(2)
                            line.sendall(KILL)
                            while line.recv(64):  # The helper closes the line when the process is gone.
                                pass
                        raise subprocess.TimeoutExpired(words, timeout)
                    for key, _ in ready.select(left):
                        data = line.recv(64) if key.fileobj is line else os.read(key.fd, 65536)
                        if not data:
                            ready.unregister(key.fileobj)
                        elif key.fileobj is line:
                            told += data
                        else:
                            found[key.fd].append(data)
        return subprocess.CompletedProcess(words, _status(told), *(
            b"".join(found[end]).decode().replace("\r\n", "\n").replace("\r", "\n") for end in (out, err)))


def _status(told):
    """The exit status in what the helper said after the begin."""
    if len(told) < 5:
        raise OSError("The process of the command was lost")
    return struct.unpack("<i", told[1:5])[0]


class Command:
    """What a console needs of subprocess.Popen, for a command that the helper has begun."""
    def __init__(self, line, stdout):
        self.line, self.stdout, self.returncode, self.told = line, stdout, None, b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.stdout:
            self.stdout.close()
        with self.line:
            self.wait()

    def wait(self):
        if self.returncode is None:
            while data := self.line.recv(64):
                self.told += data
            self.returncode = _status(self.told)
        return self.returncode


def _packed(words, env, actor):
    via, by = actor or ("", "")
    texts = [str(len(words)), via, by.replace("\0", ""), *words, *(f"{key}={value}" for key, value in env.items())]
    return b"\0".join(os.fsencode(text) for text in texts)


def start(console=False):
    """Give this service a helper. Call it before the service opens a socket, loads a key or starts a thread.

    The first helper is a copy of the service, so the two share the memory of what is imported by now. It loads the
    rest by itself after warm() or with the first command, which waits for it. The helper of a console loads the
    command engine too. Its model is large and the console reads it with the first line, so they share it."""
    global _helper, _wanted, _console
    _wanted, _console = True, console
    try:
        seen = _signature()
        if threading.active_count() > 1:
            raise OSError("A process with threads cannot be copied")
        if console:
            _model()
        gc.collect()
        gc.freeze()  # Otherwise the next collection writes to every page and ends the sharing.
        for stream in (sys.stdout, sys.stderr):
            stream.flush()
        control, theirs = _pair()
        pid = os.fork()
        if not pid:
            control.close()
            _serve(theirs, seen, waits=True)
        theirs.close()
        _helper = Helper(control, pid, lambda: os.waitpid(pid, 0), True)
    except Exception as exc:  # A service works without a helper too.
        print(f"No helper for commands ({type(exc).__name__}: {exc})", file=sys.stderr, flush=True)


def warm():
    """Somebody has come and will send commands: a client has connected, or a key was pressed. It does not wait."""
    helper = _helper
    if _wanted and _rest != math.inf and not (helper and helper.wake()):
        _renew(helper)


def _pair():
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)


def _launch(console=None):
    """A helper for a service that has threads by now: a program of its own."""
    control, theirs = _pair()
    with theirs:
        words = [sys.executable, "-B", os.path.abspath(__file__), "helper", str(theirs.fileno()), PROGRAM,
                 *["console"] * (_console if console is None else console)]
        process = subprocess.Popen(words, pass_fds=[theirs.fileno()], stdin=subprocess.DEVNULL)
    return Helper(control, process.pid, process.wait, False)


def _renew(old):
    """Replace a helper that is gone or has old code, unless another thread did."""
    global _helper, _rest
    with _lock:
        if _helper is not old:
            return
        if old is not None:
            old.close()
            _helper = None
            if not old.proven:
                _rest = max(_rest, time.monotonic() + REST)
        if time.monotonic() < _rest:
            return
        try:
            _helper = _launch()
        except OSError:
            _rest = time.monotonic() + REST


def popen(words, env, source=None, read=False):
    """subprocess.Popen() for the openros command of a console, on its terminal. source is a text for its input. With
    read, stdout of the result has the output."""
    with contextlib.ExitStack() as theirs:
        stdin = stdout = None
        if source is not None:
            stdin = os.memfd_create("openros-input")
            theirs.callback(os.close, stdin)
            with open(stdin, "wb", closefd=False) as file:
                file.write(source.encode(errors="replace"))
            os.lseek(stdin, 0, os.SEEK_SET)
        if _wanted:
            helper, out = _helper, None
            if helper:
                if read:
                    out, stdout = os.pipe()
                    theirs.callback(os.close, stdout)
                    out = open(out, errors="replace")
                line = None
                try:
                    line = helper.begin(words, env, [0 if stdin is None else stdin, stdout or 1, 2])
                finally:
                    if out and not line:
                        out.close()
                if line:
                    return Command(line, out)
            _renew(helper)
        return subprocess.Popen([PROGRAM, *words], env=env, stdin=stdin, stdout=subprocess.PIPE if read else None,
                                text=True, errors="replace")


def leave(words, env, streams):
    """Start an openros command that nobody waits for, with these three descriptors. The first one starts a helper for
    those that follow, with the command engine in it. Only one thread may use this and rest()."""
    global _aside, _aside_rest
    if _aside:
        line = _aside.begin(words, env, streams, 30)
        if line:
            return line.close()
        if not _aside.proven:
            _aside_rest = time.monotonic() + REST
        rest()
    if time.monotonic() >= _aside_rest:
        try:
            _aside = _launch(True)
        except OSError:
            _aside_rest = time.monotonic() + REST
    child = subprocess.Popen([PROGRAM, *words], env=env, start_new_session=True,
                             **dict(zip(("stdin", "stdout", "stderr"), streams)))
    threading.Thread(target=child.wait, daemon=True).start()


def rest():
    """End the helper of leave(). What it started goes on."""
    global _aside
    if _aside:
        _aside.close()
        _aside = None


def run(words, env, timeout, actor=None):
    """subprocess.run() for the openros command: its output as text, nothing on its input.

    actor is (way in, user) for the history. It gives no right."""
    global _ran, _wanted
    if any("\0" in word for word in words):
        raise ValueError("embedded null byte")
    if not _wanted:
        _ran += 1
        _wanted = _ran > MANY
    if _wanted:
        helper = _helper
        answer = helper and helper.ask(words, env, timeout, actor)
        if answer:
            return answer
        # This command does not wait for the new helper.
        _renew(helper)
    program = [sys.executable, "-B", os.path.abspath(__file__), "once", PROGRAM, *actor] if actor else [PROGRAM]
    return subprocess.run([*program, *words], capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL, env=env)


# ---- the helper's side ----
def _preload():
    """Import what a command imports. The registry and the model of the menus come from the image alone, so they never
    change."""
    import openros_admin
    import openros_leases
    import openros_scheduler
    import openros_script_commands
    import openros_sections
    openros_sections.registry()
    if _console:
        import openros_editor
        import openros_engine_firewall
        import openros_engine_interfaces
        import openros_engine_shell
        import openros_script_parse
        import openros_scripts
        import openros_tasks
        _model()


def _model():
    import openros_engine
    openros_engine.menus()


def _signature():
    """The state of the code on the disk. An update, or a developer, replaces it under a running service."""
    try:
        with os.scandir(os.path.dirname(os.path.abspath(__file__))) as entries:
            return {entry.name: (at.st_mtime_ns, at.st_size, at.st_ino) for entry in entries
                    if entry.name.startswith("openros") and (at := entry.stat())}
    except OSError:
        return None


def _rename():
    """Show the helper and its commands under a name of their own. The console looks for a service by its command
    line, to stop it for example, and must not find these."""
    with open("/proc/self/stat") as file:
        begin, end = (int(field) for field in file.read().rpartition(")")[2].split()[45:47])
    with open("/proc/self/mem", "r+b", 0) as memory:
        memory.seek(begin)
        memory.write(TITLE[:end - begin].ljust(end - begin, b"\0"))
    with open("/proc/self/comm", "w") as file:
        file.write("openros")


def _own(seen, code):
    """Give a command its helper, before the command changes anything in this process."""
    global _helper, _wanted, _rest
    with contextlib.suppress(OSError):
        control, theirs = _pair()
        pid = os.fork()
        if not pid:
            control.close()
            null = os.open("/dev/null", os.O_RDWR)
            for number in range(3):
                os.dup2(null, number)
            _serve(theirs, seen, code)
        theirs.close()
        # It ends with the command. The command is too short to start another one.
        _helper, _wanted, _rest = Helper(control, pid, None, True), True, math.inf


def _called(control):
    """Wait for the first word of the service and leave it where it is. False when the service is gone."""
    return bool(control.recv(1, socket.MSG_PEEK))


def _serve(control, seen, code=None, waits=False):
    """Fork a process for each request until the service is gone. This process has no threads. With waits it loads
    nothing before the service says so."""
    global _wanted
    _wanted = False
    idles = code is None  # The helper of a command ends with the command.
    # Ctrl-C on the terminal of a console is for the command that runs there. A command takes it from its first line on.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        if code is None:
            _rename()
            # Temporary files of the service, for example, are not for a command to remove at its end.
            weakref.finalize._registry.clear()
            if waits and not _called(control):
                return
            _preload()
            with open(PROGRAM, "rb") as file:
                code = compile(file.read(), PROGRAM, "exec", dont_inherit=True)
            gc.collect()
            gc.freeze()
        woken, wake = os.pipe()
        os.set_blocking(woken, False)
        os.set_blocking(wake, False)
        signal.signal(signal.SIGCHLD, lambda *_: None)
        signal.set_wakeup_fd(wake, warn_on_full_buffer=False)
        ready, children = selectors.PollSelector(), {}
        ready.register(control, selectors.EVENT_READ)
        ready.register(woken, selectors.EVENT_READ)
        hearing = True
        while hearing or children:
            found = ready.select(IDLE if idles and not children else None)
            if not found:
                # A request that comes now finds nobody. The service then starts its command another way.
                return
            for key, _ in found:
                if key.fileobj is control:
                    fds = _received(control)
                    if fds is None:
                        ready.unregister(control)
                        hearing = False
                        continue
                    if not fds:
                        continue
                    line = socket.socket(fileno=fds[0])
                    if _signature() != seen:
                        _say(line, STALE)
                        line.close()
                    elif pid := _fork():
                        children[pid] = line
                        ready.register(line, selectors.EVENT_READ, pid)
                    elif pid == 0:
                        signal.set_wakeup_fd(-1)
                        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                        for other in (control, ready, *children.values()):
                            other.close()
                        os.close(woken)
                        os.close(wake)
                        _begin(line, *fds[1:], seen, code)
                    else:
                        line.close()
                    for end in fds[1:]:
                        os.close(end)
                elif key.fileobj == woken:
                    with contextlib.suppress(BlockingIOError):
                        os.read(woken, 4096)
                    while children:
                        pid, status = os.waitpid(-1, os.WNOHANG)
                        if not pid:
                            break
                        line = children.pop(pid)
                        if line in ready.get_map():
                            ready.unregister(line)
                        _say(line, ENDED + struct.pack("<i", os.waitstatus_to_exitcode(status)))
                        line.close()
                elif children.get(key.data) is key.fileobj:
                    # Not yet waited for, so the number still belongs to this child.
                    if _heard(key.fileobj) == KILL:
                        os.kill(key.data, signal.SIGKILL)
                    else:
                        # The service is gone. The command goes on, as a program that it started would.
                        ready.unregister(key.fileobj)
    except BaseException as exc:
        with contextlib.suppress(Exception):
            print(f"The helper for commands ended ({type(exc).__name__}: {exc})", file=sys.stderr, flush=True)
    finally:
        os._exit(0)


def _received(control):
    """The descriptors of the next request, none for a WAKE, or None when the service closed its end."""
    data, fds, _, _ = socket.recv_fds(control, 1, 5)
    if data == WAKE and not fds:
        return []
    if len(fds) == 5:
        return fds
    for end in fds:
        os.close(end)
    if data:
        raise ValueError("Incomplete request")
    return None


def _fork():
    try:
        return os.fork()
    except OSError:
        return None


def _say(line, text):
    with contextlib.suppress(OSError):
        line.send(text, socket.MSG_DONTWAIT)


def _heard(line):
    try:
        return line.recv(1, socket.MSG_DONTWAIT)
    except OSError:
        return b""


def _begin(line, request, stdin, stdout, stderr, seen, code):
    """The start of a command in its own process. It does not return."""
    try:
        for number, end in enumerate((stdin, stdout, stderr)):
            os.dup2(end, number)
        # Without what the streams of a console have read ahead, and buffered as a new program would.
        for number, name in enumerate(("stdin", "stdout", "stderr")):
            old, tty = getattr(sys, name), number and os.isatty(number)
            new = open(number, "w" if number else "r", encoding=old.encoding, errors=old.errors, newline="\n",
                       closefd=False)
            new.reconfigure(line_buffering=number == 2 or bool(tty))
            setattr(sys, name, new)
            setattr(sys, f"__{name}__", new)
        with open(request, "rb", closefd=False) as file:
            file.seek(0)
            count, via, by, *texts = file.read().split(b"\0")
        count = int(count)
        os.environb.clear()
        os.environb.update(text.split(b"=", 1) for text in texts[count:])
        time.tzset()  # The clock may be set to another zone since the helper started.
        line.sendall(BEGUN)
        line.close()
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
    except BaseException:
        os._exit(1)  # Not begun, so the service takes another way.
    _own(seen, code)
    _run([os.fsdecode(text) for text in texts[:count]], os.fsdecode(via), os.fsdecode(by), code)


def _run(words, via, by, code):
    """Run the program as the interpreter would, in this process, and end the process."""
    sys.argv = [PROGRAM, *words]
    main = types.ModuleType("__main__")
    main.__file__ = PROGRAM
    sys.modules["__main__"] = main
    status = 0
    context = contextvars.Context()  # Empty, as in a new program.
    try:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
        if re.fullmatch(r"[a-z-]{1,16}", via):
            from openros_admin import ACTOR
            context.run(ACTOR.set, (via, by if len(by) <= 64 and by.isprintable() else ""))
        context.run(exec, code, main.__dict__)
    except SystemExit as end:
        status = end.code
        if status is not None and not isinstance(status, int):
            print(status, file=sys.stderr)
            status = 1
    except KeyboardInterrupt:
        print("interrupted")
    except BaseException as exc:
        rest = exc.__traceback__.tb_next
        sys.excepthook(type(exc), exc.with_traceback(rest), rest)
        status = 1
    try:
        threading._shutdown()
        atexit._run_exitfuncs()
        sys.stdout.flush()
        sys.stderr.flush()
    except BaseException:
        status = 120
    os._exit((status or 0) & 0xFF)


if __name__ == "__main__":
    # The two ways this module starts itself: "once PROGRAM WAY-IN USER WORD..." and "helper DESCRIPTOR PROGRAM
    # [console]". The commands import this module, so it has to be the same one that runs here.
    import openros_spawn as own
    if sys.argv[1] == "once":
        own.PROGRAM = sys.argv[2]
        with open(own.PROGRAM, "rb") as source:
            own._run(sys.argv[5:], *sys.argv[3:5], compile(source.read(), own.PROGRAM, "exec", dont_inherit=True))
    own.PROGRAM, own._console = sys.argv[3], sys.argv[4:] == ["console"]
    own._serve(socket.socket(fileno=int(sys.argv[2])), own._signature())
