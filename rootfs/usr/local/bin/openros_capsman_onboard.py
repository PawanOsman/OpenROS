# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit RouterOS CAP handoff and bounded observation of the native join.

Only the initiating management operation can make remote changes. The
detached observer uses fixed print requests and can update /run snapshots
only. Neither enrollment nor observation is replayed on boot.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import openros_capsman_enrollment as cap
import openros_capsman_routeros as manager_api
import openros_provider as provider
import openros_routeros_rest as ros
from openros_network import atomic


WINDOW = 120
ATTEMPTS = 16
MAX_ACTIVE = 4
PUBLIC = ("onboarding", "step", "detail", "next-action", "attempts", "updated-at",
          "controller-interface", "observed-configuration", "controller-running")


def _path(row):
    return cap.RUN / (row[".id"][1:] + ".onboard")


def invalidate(row):
    _path(row).unlink(missing_ok=True)


def _load(row):
    try:
        job = json.loads(_path(row).read_text())
    except FileNotFoundError:
        return {}
    if job.get("owner") != hashlib.sha256(row["owner-token"].encode()).hexdigest():
        return {}
    # The initiating command holds the enrollment lock through the whole
    # handoff. A later reader observing "starting" saw an interrupted caller.
    if job.get("onboarding") == "starting":
        retry = "refresh then resume or withdraw" if row["phase"] not in ("idle", "withdrawn") else "review then onboard"
        job.update({"onboarding": "interrupted", "next-action": retry,
                    "detail": "The initiating command stopped during " + job["step"] + ". Inspect both endpoints."})
    if job.get("onboarding") == "observing" and time.monotonic() >= job["deadline"]:
        job.update({"onboarding": "timeout", "next-action": "refresh then resume",
                    "detail": "Observation expired. " + job["detail"]})
    return job


def public(row):
    job = _load(row)
    return {k: job[k] for k in PUBLIC if k in job}


def _save(row, job, state, step, detail, next_action=""):
    job.update({"onboarding": state, "step": step, "detail": detail, "next-action": next_action,
                "updated-at": time.strftime("%Y-%m-%d %H:%M:%S")})
    atomic(_path(row), json.dumps(job, sort_keys=True))


def _response(row, job):
    return {".id": row[".id"], "name": row["name"], "phase": row["phase"],
            **{k: job[k] for k in PUBLIC if k in job}}


def cancel(row):
    job = _load(row)
    if job.get("onboarding") != "observing":
        raise ValueError("No active CAP observation")
    _save(row, job, "cancelled", "observation", "Stopped observation. The RouterOS assignment remains in place.",
          "refresh then resume or withdraw")
    return _response(row, job)


def _authorized(row, manager):
    if (row["disabled"] or manager["disabled"] or not row["allow-enrollment"] or not manager["allow-provision"]
            or manager["provision-radio-mac"].lower() != row["radio-mac"]):
        raise ValueError("Enable both endpoints and authorize enrollment for this exact controller radio MAC")
    if not cap._fingerprint(row.get("controller-certificate-fingerprint")):
        raise ValueError("Onboarding requires a trusted CAPsMAN certificate SHA-256 fingerprint")


def _binding(row, manager, live):
    fields = [row["owner-token"], cap._manager_key(manager), row["radio-mac"], cap._rid(live["radio"]),
              live["ap-https-leaf"], live["controller-https-leaf"],
              cap._fingerprint(row.get("controller-certificate-fingerprint"))]
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def _free_radio(controller, manager, row):
    # A static master bound by radio MAC can override a provisioning rule.
    # Never remove, repurpose or implicitly accept such an interface.
    interfaces = manager_api._inventory(controller, manager, manager_api.INTERFACE)
    for entry in interfaces:
        if any(str(entry.get(k, "")).lower() == row["radio-mac"] for k in ("radio-mac", "mac-address")):
            raise ValueError("The controller already has an interface for this radio. Review it on RouterOS")


def _check_target(row, manager, live):
    rule, remote = live["rule"], live["remote"]
    if (not rule or cap._bool(rule["disabled"]) or live["conflict"]
            or not cap._controlled(live["cap"], row, manager)
            or not cap._bool(live["cap"].get("enabled"))):
        raise ValueError("The CAP settings or exact managed rule changed. Inspect the assignment directly")
    if (remote and remote.get("local") is not False
            or live["peer"].get("identity") not in (None, "", row["identity"])
            or live["serial"] and live["serial"] != live["peer"].get("serial")):
        raise ValueError("The controller reports a different CAP for this radio")
    if manager["family"] == "wifi" and (live["radio"].get("configuration.manager") != "capsman"
                                       or cap._bool(live["radio"].get("disabled"))):
        raise ValueError("The selected WiFi radio is no longer delegated and enabled")


def _resume_handoff(tables, row, manager, live, ap, controller):
    """Recover an interrupted handoff by inspecting each individual effect."""
    rule, radio = live["rule"], live["radio"]
    if not rule:
        raise ValueError("The tagged rule is missing. Withdraw the interrupted assignment before starting again")
    if not cap._bool(live["cap"].get("enabled")):
        # An already enabled tagged rule is checked, never patched twice.
        cap._unassigned(row, manager, {**live, "rule": None})
        _free_radio(controller, manager, row)
        cap._enroll(tables, row, manager, live, ap, controller)
        return
    if cap._bool(rule["disabled"]) or not cap._controlled(live["cap"], row, manager):
        raise ValueError("The interrupted assignment cannot be attributed to this request")
    if (manager["family"] == "wifi" and radio.get("configuration.manager") in (None, "", "local")
            and cap._bool(radio.get("disabled")) and not live["remote"]):
        # CAP mode was accepted, but the handoff of the physical radio was
        # interrupted. The operator explicitly requested this missing step.
        _free_radio(controller, manager, row)
        current, selected = cap._read_cap(ap, row, "wifi")
        if current != live["cap"] or selected != radio:
            raise ValueError("The CAP changed while resuming the handoff")
        ap.request("PATCH", cap.PATHS["wifi"][0] + "/" + cap._rid(radio),
                   {"configuration.manager": "capsman", "disabled": "false"})
    else:
        _check_target(row, manager, live)
    cap._record(tables, row, "requested")


def _handoff(tables, row, manager, live, ap, controller, job):
    phase = row["phase"]
    binding = _binding(row, manager, live)
    if row.get("workflow-binding") and binding != row["workflow-binding"]:
        raise ValueError("The trusted endpoint certificates or radio changed during onboarding")
    if phase == "requested":
        _check_target(row, manager, live)
        return
    if phase in ("staging", "enrolling") and not row.get("workflow-binding"):
        raise ValueError("Use manual withdrawal to recover an interrupted manual enrollment")
    manager_api._cache(manager).unlink(missing_ok=True)
    row["workflow-binding"] = binding
    if phase == "enrolling":
        _save(row, job, "starting", "handoff", "Reconciling the interrupted CAP assignment")
        _resume_handoff(tables, row, manager, live, ap, controller)
        return
    cap._unassigned(row, manager, live)
    _free_radio(controller, manager, row)
    if phase in ("staging", "staged") and not live["rule"]:
        raise ValueError("A previously staged rule cannot be confirmed. Withdraw before starting again")
    _save(row, job, "starting", "stage", "Confirming a disabled, exact-MAC provisioning rule")
    rule = cap._stage(tables, row, manager, live, controller)
    _save(row, job, "starting", "handoff", "Activating the verified assignment on RouterOS")
    cap._enroll(tables, row, manager, {**live, "rule": rule}, ap, controller)


def _launch(row, job):
    # Neither credentials nor network addresses appear on the command line.
    subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--observe",
                      row[".id"], job["generation"]], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True,
                     env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def start(tables, row, manager, verb):
    """Called under the controller and enrollment locks by the management API."""
    _authorized(row, manager)
    if (verb == "onboard" and row["phase"] not in ("idle", "withdrawn")
            or verb == "resume" and row["phase"] not in ("staging", "staged", "enrolling", "requested")):
        raise ValueError("Use Onboard for an unassigned CAP or Resume for a staged or requested enrollment")
    if _load(row).get("onboarding") == "observing":
        raise ValueError("This CAP is already being observed")
    if sum(_load(record).get("onboarding") == "observing" for record in tables[cap.BASE]) >= MAX_ACTIVE:
        raise ValueError("Wait for an existing CAP observation to finish or cancel it")
    old = cap._snapshot(row)
    if verb == "resume" and (not cap._fresh(old) or old["phase"] != row["phase"]
                             or old["manager"] != cap._manager_key(manager)):
        raise ValueError("Refresh and inspect the current assignment before resuming")
    job = {"owner": hashlib.sha256(row["owner-token"].encode()).hexdigest(),
           "generation": secrets.token_hex(16), "attempts": 0}
    _save(row, job, "starting", "preflight", "Reading the selected CAP, manager and certificate identities")
    cap._cache(row).unlink(missing_ok=True)
    try:
        with ros.Client(row, bind_leaf=True) as ap, ros.Client(manager, bind_leaf=True) as controller:
            live = cap._scan(row, manager, ap, controller)
            observed = cap._observe(row, manager, live)
            if verb == "resume" and observed["signature"] != old["signature"]:
                raise ValueError("The observed CAP or controller changed. Refresh before resuming")
            cap._policy(row, manager, live, ap, controller)
            job.update({"manager": cap._manager_key(manager), "binding": _binding(row, manager, live),
                        "cap-leaf": live["ap-https-leaf"], "manager-leaf": live["controller-https-leaf"]})
            _handoff(tables, row, manager, live, ap, controller, job)
        job["deadline"] = time.monotonic() + WINDOW
        _save(row, job, "observing", "registration", "Waiting for RouterOS to report the CAP and managed interface",
              "inspect status or cancel observation")
        _launch(row, job)
    except (ValueError, OSError, TypeError, KeyError) as exc:
        interrupted = row["phase"] in ("staging", "staged", "enrolling", "requested")
        message = _error(exc)
        _save(row, job, "interrupted" if interrupted else "blocked", job["step"], message,
              "refresh then resume or withdraw" if interrupted else "review settings then onboard")
        raise ValueError(message) from None
    return _response(row, job)


def _error(exc):
    if isinstance(exc, ValueError):
        text = str(exc)
        if len(text) <= 240 and text.isprintable() and text.startswith((
                "The ", "Use ", "Select ", "Specify ", "Expected ", "RouterOS ", "Missing RouterOS ",
                "Remote CAPsMAN ", "Required RouterOS ", "Unexpected RouterOS ", "Duplicate remote ",
                "A previously ", "Another WiFi ", "CAP ", "Resolve ", "Existing CAP ", "Cannot load ",
                "Could not confirm ", "An existing ", "Enable ")):
            return text
    return "The CAP operation was interrupted. Check endpoint availability, permissions and local storage."


def _inspect_session(row, manager, live, view, controller):
    """Return an evidence-backed milestone. An accepted SET cannot prove a join."""
    _check_target(row, manager, live)
    if not view["manager-enabled"]:
        return "blocked", "manager", "The selected CAPsMAN service is disabled", {}
    if view["certificate-status"] in ("expired or revoked", "manager common name mismatch",
                                     "manager fingerprint mismatch", "CAP common name mismatch"):
        return "blocked", "certificate", view["certificate-status"], {}
    if not live["remote"] or not live["peer"]:
        return "observing", "registration", "Waiting for an unambiguous CAP and radio on the manager", {}
    if view["manager-cap-serial"] and not live["serial"]:
        return "observing", "identity", "The CAP board serial could not be confirmed from the AP", {}
    if view["certificate-status"] != "names match":
        return "observing", "certificate", view["certificate-status"], {}
    if not view["peer-observed"]:
        return "observing", "identity", "Waiting for both endpoints to report this assignment", {}
    if manager["family"] == "wifi":
        try:
            address = ipaddress.ip_address(view["current-caps-man-address"])
        except ValueError:
            return "observing", "identity", "Waiting for the CAP to report a manager IP address", {}
        if address != ipaddress.ip_address(manager["address"]):
            return "blocked", "identity", "The CAP reported a different manager address", {}
    interface = live["remote"].get("interface")
    if not interface:
        return "observing", "provisioning", "The CAP is registered. Waiting for a master interface", {}
    cap._identifier(interface)
    fields = ".id,name,radio-mac,master-interface,configuration,disabled,running,bound"
    path = manager_api.PATHS[manager["family"]][manager_api.INTERFACE]
    records = [r for r in controller.print(path, fields, ["name=" + interface]) if r.get("name") == interface]
    extra = {"controller-interface": interface}
    if len(records) != 1:
        return "observing", "provisioning", "Waiting for the assigned master interface on the manager", extra
    selected = records[0]
    radio_mac = cap._text(selected.get("radio-mac", "")).lower()
    if ((radio_mac and radio_mac != row["radio-mac"])
            or selected.get("master-interface") not in (None, "", "none")):
        return "blocked", "provisioning", "The selected interface belongs to another radio or master", extra
    profile = cap._text(selected.get("configuration", ""))
    extra["observed-configuration"] = profile
    if profile and profile != row["master-configuration"]:
        return "blocked", "provisioning", "The reported configuration differs from the approved master profile", extra
    if not profile:
        return "observing", "provisioning", "The controller has not reported a profile for this interface", extra
    if "running" in selected:
        extra["controller-running"] = cap._bool(selected["running"])
    if (not extra.get("controller-running") or cap._bool(selected.get("disabled", False))
            or not cap._bool(selected.get("bound", True))):
        return "observing", "activation", "Waiting for a running controller interface with the selected profile", extra
    return "complete", "active", "Both peers and certificates match. The assigned controller interface is running.", extra


def _inspect(row, manager, job):
    # Pin both HTTPS leaves observed by the initiating operation. The
    # CAPsMAN service certificate has a separate operator-supplied pin.
    ap_target = {**row, "certificate-fingerprint": job["cap-leaf"]}
    manager_target = {**manager, "certificate-fingerprint": job["manager-leaf"]}
    with ros.Client(ap_target, bind_leaf=True) as ap, ros.Client(manager_target, bind_leaf=True) as controller:
        deadline = min(job["deadline"], time.monotonic() + 15)
        ap.deadline = controller.deadline = deadline
        live = cap._scan(row, manager, ap, controller)
        if _binding(row, manager, live) != job["binding"]:
            raise ValueError("The selected endpoints or radio identity changed while observing the CAP")
        observed = cap._observe(row, manager, live)
        result = _inspect_session(row, manager, live, observed["view"], controller)
        return observed, result


def _selection(ref, generation):
    """Read a current authorization with both database locks already held."""
    row = next((r for r in cap.DB.load()[cap.BASE] if r[".id"] == ref), None)
    if not row:
        return None
    job = _load(row)
    if job.get("generation") != generation or job.get("onboarding") != "observing":
        return None
    manager = next((r for r in manager_api.DB.load()[manager_api.BASE] if r["name"] == row["controller"]), None)
    if (not manager or row["phase"] != "requested" or job["manager"] != cap._manager_key(manager)
            or job["manager"] != row["controller-key"]
            or row.get("workflow-binding", job["binding"]) != job["binding"]):
        _save(row, job, "cancelled", "identity", "The enrollment or controller connection changed", "refresh")
        return None
    try:
        _authorized(row, manager)
    except ValueError:
        _save(row, job, "cancelled", "authorization", "Observation permission was revoked", "refresh")
        return None
    return row, manager, job


def _poll(ref, generation):
    with provider.locked(manager_api.DB.name), provider.locked(cap.DB.name):
        selected = _selection(ref, generation)
        if not selected:
            return False
        row, manager, job = selected
        started = time.monotonic()
    # Do not hold administrative locks over network waits. Cancellation,
    # disabling a peer and emergency withdrawal remain available.
    try:
        observed, result = _inspect(row, manager, job)
        state, step, message, extra = result
    except (OSError, ValueError, KeyError, TypeError) as exc:
        observed, message, extra = None, _error(exc), {}
        temporary = message.startswith(("RouterOS REST reply missing", "RouterOS management request timed out",
                                        "RouterOS REST returned HTTP 5"))
        state = "observing" if temporary else "blocked"
        step = "connection" if temporary else "verification"
    with provider.locked(manager_api.DB.name), provider.locked(cap.DB.name):
        selected = _selection(ref, generation)
        if not selected:
            return False
        row, manager, job = selected
        job["attempts"] += 1
        for key in ("controller-interface", "observed-configuration", "controller-running"):
            job.pop(key, None)
        job.update(extra)
        if observed and cap._snapshot(row).get("time", -1) < started:
            atomic(cap._cache(row), json.dumps(observed))
        if state == "observing" and job["attempts"] >= ATTEMPTS:
            state = "timeout"
        action = {"complete": "refresh for current state", "observing": "inspect status or cancel observation",
                  "blocked": "inspect both endpoints then refresh", "timeout": "refresh then resume or withdraw"}
        _save(row, job, state, step, message, action[state])
        return state == "observing"


def _watch(ref, generation):
    if not re.fullmatch(r"\*[A-F0-9]{1,8}", ref) or not re.fullmatch("[0-9a-f]{32}", generation):
        return
    # Replaced or cancelled generations cannot post a result or authorize
    # another request. This worker has no mutation or enrollment command.
    with provider.locked("cap-observer-" + ref[1:]):
        for attempt in range(ATTEMPTS):
            if attempt:
                time.sleep(min(10, 2 + attempt))
            if not _poll(ref, generation):
                break


if __name__ == "__main__" and len(sys.argv) == 4 and sys.argv[1] == "--observe":
    _watch(sys.argv[2], sys.argv[3])
