# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Background workers that died are started again.

openros_provider.worker() starts a worker with the lock of its service, and writes the service into the lock file. A
worker that ends because nothing needs it any more, or because it was asked to, empties the file. So a file with a name in
it and without a lock belongs to a worker that died. The scheduler looks for those. A short process then asks the module
of the service whether the settings still want the worker, and nothing starts that is switched off."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

RUN = Path("/run")
VARIABLE = "OPENROS_WORKER"
# Seconds between two looks, the longest pause after a worker that dies again and again, and how long one lives that is well.
EVERY, LONGEST, STEADY = 5, 300, 60
ENDING = "-worker.lock"


# ---- in a worker ----

_mine = None


def begin():
    """Called when the program starts. Only a worker has the variable, and its own children do not get it."""
    global _mine
    number = os.environ.pop(VARIABLE, "")
    if not number.isdigit():
        return
    import atexit
    _mine = int(number), os.getpid()
    atexit.register(_ends)
    if signal.getsignal(signal.SIGTERM) is signal.SIG_DFL:
        signal.signal(signal.SIGTERM, _asked)


def done():
    """This worker ends on purpose, and nobody shall bring it back."""
    if _mine and _mine[1] == os.getpid():
        try:
            if os.readlink(f"/proc/self/fd/{_mine[0]}").endswith(ENDING):
                os.ftruncate(_mine[0], 0)
        except OSError:
            pass


def leave():
    """End at once, while the caller holds a lock."""
    done()
    os._exit(0)


def _ends():
    # Python remembers here the error that ends a program.
    if getattr(sys, "last_value", None) is None:
        done()


def _asked(number, _):
    done()
    signal.signal(number, signal.SIG_DFL)
    os.kill(os.getpid(), number)


# ---- in the scheduler ----

def held():
    """The files that are locked now, as (device, inode). Asking the kernel cannot get in the way of a start."""
    found = set()
    for line in Path("/proc/locks").read_text().splitlines():
        words = line.split()
        if "FLOCK" in words:
            major, minor, inode = words[-3].split(":")
            found.add((int(major, 16), int(minor, 16), int(inode)))
    return found


def _known(path):
    info = path.stat()
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


def _gone(owner):
    """The caches keep the process in a file of their own, which goes when they are stopped."""
    try:
        saved = json.loads(owner.read_text())
        words = Path(f"/proc/{int(saved['pid'])}/stat").read_text().rsplit(")", 1)[1].split()
        return words[19] != saved["birth"] or words[0] in "ZX"
    except (FileNotFoundError, ProcessLookupError):
        return owner.exists()
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return False


def lost(run=None):
    """The services whose worker died."""
    run = run or RUN
    named = {}
    for path in run.glob("openros-*" + ENDING):
        try:
            if path.stat().st_size:
                named[path.name[len("openros-"):-len(ENDING)]] = _known(path)
        except OSError:
            continue
    locked = held() if named else ()
    return sorted({name for name, place in named.items() if place not in locked}
                  | {name for name, folder in OWNED.items() if _gone(run / folder / "owner")})


class Keeper:
    """What the scheduler asks at every turn. It starts one process at a time, and only when something died."""

    def __init__(self):
        self.next, self.waits, self.task = 0.0, {}, None

    def poll(self, room=True):
        now = time.monotonic()
        if now < self.next or self.task and self.task.poll() is None:
            return
        self.next, self.task = now + EVERY, None
        dead = lost()
        self.waits = {name: wait for name, wait in self.waits.items() if name in dead or now - wait[0] < STEADY}
        due = [name for name in dead if name not in self.waits or now >= sum(self.waits[name])]
        if not due or not room:
            return
        self.waits.update({name: (now, min(2 * self.waits[name][1], LONGEST) if name in self.waits else EVERY) for name in due})
        self.task = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), *due], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                                     env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


# ---- in the short process ----

def _boot(module):
    module.boot()


def _start(module):
    module.start()


def _rows(module, path):
    return module.DB.load()[path]


def _accounts(module):
    import openros_access
    return module._targets(openros_access._load())


def _lists(module):
    module.carry()


def _names(module):
    import openros_network
    module.schedule(openros_network.load())


def _enrolled(module):
    import openros_crl
    module.start(openros_crl.DB.load())


def _letters(module):
    row = _rows(module, module.MAIL)[0]
    return row["enabled"] and (row["notify-netwatch"] or module._state().get("pending"))


def _speed(module):
    import openros_link_measure
    module.serve(openros_link_measure.DB.load()[openros_link_measure.SERVER][0])


def _watchdog(module):
    import openros_peripherals
    return module.active(_rows(openros_peripherals, module.WATCHDOG)[0])


def _wired(module):
    return any(module.RUN.glob("*/watch"))


# service: (module, package, what to ask it). An answer that is true starts the module as the worker. A function of a module that
# looks at its settings and starts the worker by itself answers nothing. Where boot() does more than that, this asks something else.
WORKERS = {
    "adlist-refresh": ("openros_resolver", None, _names),
    "apptraffic": ("openros_apptraffic", None, lambda m: m.DB.path.is_file() and _rows(m, m.CONFIG)[0]["enable-statistics"]),
    "bgp-vpls": ("openros_mpls_vpls_bgp", None, lambda m: m._enabled(_rows(m, m.PEER)) or any(
        row.get("lacp-all-active") for row in m._enabled(_rows(m, m.SERVICE)))),
    "capsman": ("openros_capsman", None, _boot),
    "capsman-watch": ("openros_capsman", None, _boot),
    "containers": ("openros_containers", "container", lambda m: any(map(m._watched, m._load()["tables"][m.MAIN]))),
    "crl": ("openros_crl", None, lambda m: _rows(m, m.SETTINGS)[0].get("crl-download")),
    "cwmp": ("openros_cwmp", "tr069-client", _boot),
    "detect-internet": ("openros_routing_detect", None, lambda m: m.DB.path.exists() and m._on(_rows(m, m.BASE)[0])),
    "dhcp-lists": ("openros_dhcp", None, _lists),
    "discovery": ("openros_discovery", None, lambda m: m._settings()["discovery-interface-list"] != "none"),
    "disks": ("openros_disks", None, _boot),
    "display": ("openros_display", None, _boot),
    "dns-cache": ("openros_dns_proxy", None, lambda m: m.PLAN.exists()),
    "dude": ("openros_dude", "dude", _boot),
    "dude-monitor": ("openros_dude", "dude", _boot),
    "dude-profiles": ("openros_dude", "dude", _boot),
    "enroll": ("openros_enroll", None, _enrolled),
    "eoip": ("openros_eoip", None, _boot),
    "exchange": ("openros_exchange", None, _boot),
    "fabric": ("openros_fabric", None, lambda m: any(map(m._protected, m._plans(m.DB.load()).values()))),
    "fans": ("openros_fans", None, _boot),
    "figman": ("openros_figman", None, _boot),
    "gateway": ("openros_gateway", None, lambda m: m._plan(m.DB.load())),
    "home": ("openros_home", None, _boot),
    "hotspot": ("openros_hotspot", None, lambda m: m.DB.path.is_file() and not all(row["disabled"] for row in _rows(m, m.BASE))),
    "iot": ("openros_iot", "iot", _boot),
    "iot-lora": ("openros_iot_lora", "iot", _boot),
    "iot-wiliot": ("openros_iot_wiliot", "iot", _boot),
    "keepalive": ("openros_keepalive", None, _start),
    "logging": ("openros_logging", None, _boot),
    "lte-dns": ("openros_lte", None, lambda m: m._load(m.ACTIVE).get("dns-publication")),
    "mail": ("openros_mail", None, _letters),
    "observer": ("openros_observer", None, _boot),
    "peripherals": ("openros_peripherals", None, lambda m: any(not row["disabled"] for row in _rows(m, m.UPS))),
    "radacct": ("openros_accounting", None, _accounts),
    "route-check": ("openros_route_check", None, _start),
    "rsvp": ("openros_rsvp", None, _boot),
    "scep": ("openros_scep", None, _boot),
    "serial-access": ("openros_serial_access", None, _boot),
    "socks": ("openros_socks", None, _boot),
    "sms-poll": ("openros_cellular", None, _boot),
    "speed-server": ("openros_tools_speed", None, _speed),
    "vpls": ("openros_mpls_vpls", None, _boot),
    "watchdog": ("openros_system_watchdog", None, _watchdog),
    "web-cache": ("openros_webcache", None, _boot),
    "web-proxy": ("openros_webproxy", None, _boot),
    "wifi-policy": ("openros_wifi", None, lambda m: m.ensure_policy()),
    "wired-access": ("openros_wifi_ports", None, _wired),
}
# These two have no lock of this kind.
OWNED = {"web-cache": "openros-webcache", "web-proxy": "openros-webproxy"}


def revive(service, run=None):
    """Start the worker of a service again if its settings want one. Returns whether one runs then."""
    import importlib
    import openros_packages as packages
    import openros_provider as provider
    module, package, wanted = WORKERS[service]
    note = (run or RUN) / f"openros-{service}{ENDING}"
    if service in OWNED:
        # An attempt that fails removes the file with the process. This one makes the scheduler try again.
        with open(os.open(note, os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as out:
            out.write(service + "\n")
    before = note.stat()
    if package is None or packages.enabled(package):
        module = importlib.import_module(module)
        if wanted(module):
            provider.worker(module.__file__, service)
        if service in OWNED:
            owner = (run or RUN) / OWNED[service] / "owner"
            alive = owner.exists() and not _gone(owner)
            if not alive:
                owner.unlink(missing_ok=True)
            os.truncate(note, 0)
            return alive
    after = note.stat()
    if _known(note) in held():
        return True
    if after.st_mtime_ns == before.st_mtime_ns:
        # Nothing was started, so nothing needs it.
        os.truncate(note, 0)
    return False


def main(names):
    import syslog
    syslog.openlog("openros-workers", 0, syslog.LOG_DAEMON)
    for name in names:
        # One that waits for a lock must not keep the others from coming back.
        signal.alarm(120)
        try:
            if revive(name):
                syslog.syslog(syslog.LOG_WARNING, f"The background worker {name} died and was started again")
        except Exception as exc:
            # Only the kind of the error, since its text can hold a setting.
            syslog.syslog(syslog.LOG_WARNING, f"The background worker {name} died and could not be started: {type(exc).__name__}")


if __name__ == "__main__":
    main([name for name in sys.argv[1:] if name in WORKERS])
