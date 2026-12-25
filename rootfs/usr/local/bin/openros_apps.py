# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS applications backed by existing managed local Podman definitions."""
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

import openros_containers as containers
import openros_extras as extras
import openros_packages as packages
import openros_provider as provider
import openros_storage as storage

APP, SETTINGS, NETWORK = "app", "app/settings", "app/network"
SINGLE = {SETTINGS}
SCHEMAS = {
    APP: ("add set remove enable disable setup cleanup start stop restart update",
          "name image description environment required-mounts #memory-max ?start-on-boot ~yaml "
          "!disabled !status !state !app-size !memory-current !swap-current !cpu-usec !cpu-usage !data-size "
          "!network-usage !update-image !update-status !auto-update !network !default-network !network-outgoing-access "
          "!variables-to-use-in-environment !configs !project-page !category !app-store-url !image-title !version !?installed"),
    SETTINGS: ("set", "#memory-max ?start-on-boot environment required-mounts update-app update-image "
               "download-path !old-download-path !assumed-download-path !assumed-media-path "
               "?auto-update ?show-in-webfig !update-status !pull-policy !network !max-running !memory-cap !disk !app-store-urls !disk-free"),
    NETWORK: ("set", "!name ?allow-outgoing-access !network !ip !status !interface !cmds !network-usage !rx-bytes !tx-bytes"),
}
HINTS = {
    APP: "Applications share the OpenROS Container definitions. Every approved image on this router that no application uses is "
         "listed as not installed. Enable or Setup installs and starts it. Add takes a pinned approved local image, or yaml "
         "with name and one service that uses an image on this router. "
         "Environment and Required Mounts are list names. Setup starts, Cleanup stops and drops temporary data. "
         "Disable pauses. Update replaces the stopped definition with the local image selected in App Settings. "
         "CPU usage is percent of one core since the last reading. Data size is charged shared memory including tmpfs.",
    SETTINGS: "RAM in MiB, boot policy and default lists apply to new apps. Set both update-app and update-image "
              "for an offline update using the exact ID from Container Layers. Auto Update stages this exact replacement "
              "at the next Setup or Start of the stopped app. Download Path selects a read-only source for pinned "
              "file mounts. Use /rw/exchange/published or a dedicated /rw/apps/NAME directory. Clear both update fields to withdraw.",
    NETWORK: "Stop the application to change outgoing access. Enabling permits IPv4 including reachable private networks. "
             "No published ports or host loopback mapping. Counters include the private loopback interface.",
}
DEFAULTS = {SETTINGS: {"memory-max": 64, "start-on-boot": False, "environment": "", "required-mounts": "",
                       "update-app": "", "update-image": ""}}
ALIASES = {"environment": "envlists", "required-mounts": "mountlists", "description": "comment"}
FIELDS = {"memory-max", "start-on-boot", *ALIASES.keys()} - {"description"}
SOURCE, REF = "update-source", "update-ref"
STORE = "/rest/container/layers"
METRICS = containers.RUN / "app-cpu.json"


def _options(row):
    return {ALIASES.get(k, k): v for k, v in row.items() if k in FIELDS}


def _download(value):
    if value and value!="/rw/exchange/published" and not re.fullmatch(r"/rw/apps/[A-Za-z][A-Za-z0-9_-]{0,31}",value):
        raise ValueError("Select /rw/exchange/published or one directory under /rw/apps")
    return Path(value or "/rw/exchange/published")


def _validate(tables):
    row = tables[SETTINGS][0]
    _download(row.get("download-path"))
    _download(row.get("old-download-path"))
    containers._normalize(containers.MAIN, _options(row))
    if row["update-app"] or row["update-image"]:
        containers._name(row["update-app"])
        containers._digest(row["update-image"])
    elif row.get("auto-update"):
        raise ValueError("Select an application and approved local replacement before enabling automatic updates")
    else:
        row.pop(SOURCE, None)
        row.pop(REF, None)
    if SOURCE in row or REF in row:
        if (not row["update-app"] or not re.fullmatch(r"\*[A-F0-9]{16}", row.get(REF, ""))
                or not re.fullmatch(r"[a-f0-9]{64}", row.get(SOURCE, ""))):
            raise ValueError("Invalid offline update binding")


# Internal staging fields pin an approval to the original immutable definition
# and source image. Neither field is writable through the public settings form.
PRIVATE = {SETTINGS: {SOURCE, REF}}
DB = provider.Database("apps", {**SCHEMAS, SETTINGS: ("set", SCHEMAS[SETTINGS][1].replace("!old-download-path","old-download-path")+" update-source update-ref")},
                       DEFAULTS, SINGLE, _validate, secrets_map=PRIVATE)
validate_settings = DB.validate_settings


def _approve(tables, old):
    cfg = tables[SETTINGS][0]
    before = old[SETTINGS][0]
    if _download(cfg.get("download-path"))!=_download(before.get("download-path")):
        cfg["old-download-path"] = str(_download(before.get("download-path")))
    with containers._locked():
        existing = containers._load()["tables"]
        if _options(cfg) != _options(before):
            # The same list validation applies when the container is created.
            options = containers._normalize(containers.MAIN, _options(cfg))
            if len(containers._selected(options, existing, containers.ENV)) > 32:
                raise ValueError("Use at most 32 default environment entries")
            mounts = containers._selected(options, existing, containers.MOUNTS)
            if (len(mounts) > 8 or sum(r["size"] for r in mounts) > options["memory-max"] // 2
                    or len(mounts) > 1 and any(r["dst"] == "/data" for r in mounts)):
                raise ValueError("Default temporary mounts overlap or exceed the memory allowance")
        if not cfg["update-app"]:
            cfg.pop(SOURCE, None)
            cfg.pop(REF, None)
            cfg["auto-update"] = False
        elif (not cfg.get(REF) or any(cfg.get(k) != before.get(k) for k in ("update-app", "update-image"))
              or cfg.get("auto-update") and not before.get("auto-update")):
            current = next((r for r in existing[containers.MAIN] if r["name"] == cfg["update-app"]), None)
            if not current:
                raise ValueError("Select a managed application by name")
            if containers._digest(cfg["update-image"]) not in containers._approved():
                raise ValueError("Select an approved local image ID from Container Layers")
            cfg[REF], cfg[SOURCE] = current[".id"], current["image"]


def _stage(settings, row):
    if not settings["update-app"]:
        return "none"
    if not row or settings["update-app"] != row["name"] or settings.get(REF, row[".id"]) != row[".id"]:
        return "definition changed"
    if containers._digest(settings["update-image"]) == row["image"]:
        return "current"
    if not settings.get(REF):
        return "manual only"
    if settings.get(SOURCE) != row["image"]:
        return "source changed"
    return "staged"


def boot():
    # Container owns the sole boot replay. Never launch instances from these defaults.
    DB.read(SETTINGS)


def change(path, verb, attrs):
    packages.require("container")
    if path == NETWORK:
        if verb != "set" or set(attrs) != {".id", "allow-outgoing-access"}:
            raise ValueError("Select a stopped application and choose Allow Outgoing Access")
        with provider.locked("apps"), containers._locked():
            data = containers._load()
            changed = containers._edit(containers.MAIN, "set", dict(attrs), data)
            return {k: changed[k] for k in (".id", "name", "allow-outgoing-access")}
    if path == SETTINGS:
        if PRIVATE[SETTINGS].intersection(attrs) or "old-download-path" in attrs:
            raise ValueError("Update bindings are managed internally")
        if verb == "set" and attrs.get("update-app") == "" and attrs.get("update-image") == "":
            # Withdrawing the candidate also withdraws the automatic update.
            attrs = dict(attrs, **{"auto-update": False})
        return DB.change(path, verb, attrs, apply=_approve)
    if path != APP or verb not in SCHEMAS[APP][0].split():
        raise ValueError("Unsupported application operation")
    # Retain both locks through selection and mutation. In particular, the
    # external opt-in pause/resume facility must never be reachable via Apps.
    with provider.locked("apps"), containers._locked():
        defaults = DB.load()[SETTINGS][0]
        state = containers._load()
        rows = state["tables"][containers.MAIN]
        ref = attrs.get(".id")
        row = next((r for r in rows if r[".id"] == ref), None)
        if verb != "add" and row is None:
            offer = next((r for r in _offers(rows) if r[".id"] == ref), None)
            if offer is None:
                raise ValueError("Select a managed application")
            if verb not in ("enable", "setup", "start") or attrs.keys() != {".id"}:
                raise ValueError("This app is not installed. Enable it first")
            title = _metadata({offer["image"]}).get(offer["image"], {}).get("image-title")
            new = containers._edit(containers.MAIN, "add", {**_options(defaults), "name": offer["name"], "image": offer["image"],
                                                            **({"comment": title} if title else {})}, state)
            row = next(r for r in rows if r[".id"] == new[".id"])
            verb, ref, attrs = "setup", row[".id"], {".id": row[".id"]}
        options = {ALIASES.get(k, k): v for k, v in attrs.items()}
        previous_image = None
        if verb in ("add", "set") and options.get("yaml"):
            described = _definition(options.pop("yaml"))
            if verb == "set":
                # What the definition leaves out goes back to its default.
                missing = {k: "" for k in containers.OPTIONS & row.keys() if k not in described}
                image = {"remote-image": described.pop("remote-image", "")}
                if image["remote-image"] not in ("", row["image"]):
                    containers._image(image)
                    if image["image"] != row["image"]:
                        described["image"] = image["image"]
                if described.get("name") == row["name"]:
                    del described["name"]
                described = {**missing, **described}
            options = {**described, **options}
        options.pop("yaml", None)
        if verb == "add" and not options.get("name"):
            raise ValueError("Enter a name and an image, or a definition as yaml")
        if verb == "add":
            options = {**_options(defaults), **options}
        if (verb in ("start", "setup") and defaults.get("auto-update") and row["name"] == defaults["update-app"]
                and _stage(defaults, row) != "current"):
            if options.keys() != {".id"} or _stage(defaults, row) != "staged":
                raise ValueError("Offline update no longer matches. Select the stopped app and replacement again")
            # Check the candidate before committing it. The previous definition
            # remains untouched if the image or runtime prerequisites are missing.
            candidate = {**row, "image": containers._digest(defaults["update-image"])}
            live, _ = containers._instances(state["tables"])
            if ref in live:
                raise ValueError("Use Cleanup before applying a staged update")
            previous_image = row["image"]
            containers._preflight(candidate, state["tables"], live)
            containers._edit(containers.MAIN, "set", {".id": ref, "image": candidate["image"]}, state)
            containers._event(row, "Applied staged local image")
        if verb == "update":
            if options.keys() - {".id", "image"}:
                raise ValueError("Select just an application and an approved image")
            if "image" not in options:
                if _stage(defaults, row) not in ("staged", "manual only", "current"):
                    raise ValueError("Select an offline update for this app in App Settings first")
                options["image"] = defaults["update-image"]
            if containers._digest(options["image"]) == row["image"]:
                raise ValueError("The selected image is already current")
        operation = {"setup": "start", "cleanup": "stop", "update": "set"}.get(verb, verb)
        try:
            changed = containers._edit(containers.MAIN, operation, options, state)
        except (ValueError, OSError) as failure:
            if previous_image is None:
                raise
            # Never replace a definition if the engine might have started
            # the replacement despite a timeout. Inspect before reverting.
            try:
                active, _ = containers._instances(state["tables"])
                if ref in active:
                    raise ValueError("Candidate instance exists")
                containers._edit(containers.MAIN, "set", {".id": ref, "image": previous_image}, state)
                containers._event(row, "Restored previous image after start failed")
            except (ValueError, OSError):
                raise ValueError("Updated app start failed. Check the instance before changing its image") from failure
            raise ValueError("Updated app start failed. The previous stopped definition was restored") from failure
        return _public(changed)


def _public(row):
    fields = {value: key for key, value in ALIASES.items()}
    return {fields.get(k, k): v for k, v in containers._public(containers.MAIN, row).items() if k != "env"}


def _document(text):
    """Read an application definition. Only plain values are accepted: no tags, no references."""
    import yaml
    if len(text.encode()) > 32768:
        raise ValueError("The application definition is too long")
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "tag", None):
                raise ValueError("Tags and references are not supported in an application definition")
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError):
        raise ValueError("The application definition is not valid YAML") from None
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or len(data["services"]) != 1:
        raise ValueError("An application definition needs a name and one service")
    name, service = next(iter(data["services"].items()))
    if not isinstance(service, dict):
        raise ValueError("Describe the service with its image and options")
    return data, str(name), service


def _pairs(value):
    items = [f"{k}={'' if v is None else v}" for k, v in value.items()] if isinstance(value, dict) else value
    if not isinstance(items, list) or not all(isinstance(v, (str, int, float)) for v in items):
        raise ValueError("Expected a list in the application definition")
    return [str(v) for v in items]


def _megabytes(value):
    match = re.fullmatch(r"(\d{1,12})([bkmg]?)b?", str(value).lower())
    if not match:
        raise ValueError("Expected a size such as 64m in the application definition")
    size = int(match[1]) * {"": 1, "b": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[match[2]]
    return -(-size >> 20)


SERVICE = {"image": "remote-image", "hostname": "hostname", "domainname": "domain-name", "working_dir": "workdir",
           "stop_signal": "stop-signal", "cpuset": "cpu-list"}
SIZES = {"mem_limit": "memory-max", "shm_size": "shm-size"}


def _definition(text):
    """Container properties of an application definition."""
    data, name, service = _document(text)
    if data.keys() - {"name", "descr", "services", "page", "category"}:
        raise ValueError("Not supported in an application definition: " + ", ".join(sorted(map(str, data.keys() - {
            "name", "descr", "services", "page", "category"})))[:120])
    options = {"name": str(data.get("name") or name)}
    if data.get("descr"):
        options["comment"] = str(data["descr"])
    for key, value in service.items():
        if key in SERVICE:
            options[SERVICE[key]] = str(value)
        elif key in SIZES:
            options[SIZES[key]] = _megabytes(value)
        elif key == "environment":
            options["env"] = "\n".join(_pairs(value))
        elif key in ("extra_hosts", "dns", "tmpfs"):
            items = _pairs([value] if isinstance(value, str) else value)
            if key == "tmpfs":
                # path, or path:size=8m,mode=0700
                items = [_scratch(item) for item in items]
            options["hosts" if key == "extra_hosts" else key] = ",".join(items)
        elif key == "stop_grace_period":
            options["stop-time"] = str(value).removesuffix("s")
        elif key == "restart":
            policy, _, limit = str(value).partition(":")
            policy = {"unless-stopped": "always", "False": "no", "True": "always"}.get(policy, policy)
            options.update({"restart-policy": policy, **({"restart-max-count": limit} if limit else {})})
        elif key == "network_mode" and value in ("none", "slirp4netns"):
            options["allow-outgoing-access"] = value != "none"
        else:
            raise ValueError(f"OpenROS does not support {str(key)[:40]} in an application definition"
                             + (". Containers have no published ports" if key == "ports" else ""))
    return options


def _scratch(item):
    path, _, options = item.partition(":")
    given = dict(part.partition("=")[::2] for part in options.split(",") if part)
    if given.keys() - {"size", "mode"}:
        raise ValueError("Temporary storage takes a size and a mode")
    return f"{path}:{_megabytes(given.get('size', '8m'))}:{given.get('mode', '')}".rstrip(":")


def _written(row, labels, tag):
    """The definition of an existing application. Environment values stay private."""
    import yaml
    service = {"image": tag or row["image"], "mem_limit": f"{row['memory-max']}m",
               "network_mode": "slirp4netns" if row.get("allow-outgoing-access") else "none"}
    service.update({key: row[name] for key, name in SERVICE.items() if key != "image" and row.get(name)})
    if row.get("shm-size"):
        service["shm_size"] = f"{row['shm-size']}m"
    if row.get("env"):
        service["environment"] = [line.partition("=")[0] + "=" for line in row["env"].split("\n")]
    if row.get("hosts"):
        service["extra_hosts"] = row["hosts"].split(",")
    if row.get("dns"):
        service["dns"] = row["dns"].split(",")
    if row.get("tmpfs"):
        service["tmpfs"] = [f"{m['dst']}:size={m['size']}m,mode={m['mode']}" for m in containers._tmpfs(row)]
    if "stop-time" in row:
        service["stop_grace_period"] = f"{row['stop-time']}s"
    policy = row.get("restart-policy", "no")
    if policy != "no":
        service["restart"] = policy + (f":{row['restart-max-count']}" if policy == "on-failure" and row.get("restart-max-count") else "")
    data = {"name": row["name"], **({"descr": row["comment"]} if row.get("comment") else {}),
            **({"page": labels["project-page"]} if labels.get("project-page") else {}),
            **({"category": labels["category"]} if labels.get("category") else {}), "services": {row["name"]: service}}
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def _counters(cid, pid, mode):
    # Only return selected numeric cgroup values from an identity-bound path.
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid):
        return {}
    for line in extras._text(Path("/proc") / pid / "cgroup").splitlines():
        if not line.startswith("0::/"):
            continue
        parts = line[4:].split("/")
        if (any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]*", item) for item in parts)
                or parts[-1] not in (cid, "libpod-" + cid, "libpod-" + cid + ".scope")):
            continue
        path = Path("/sys/fs/cgroup").joinpath(*parts)
        metrics = {}
        for attr, key in (("memory.current", "memory-current"), ("memory.swap.current", "swap-current")):
            raw = extras._text(path / attr)
            if raw.isdecimal():
                metrics[key] = int(raw)
        usage = re.search(r"(?m)^usage_usec (\d+)$", extras._text(path / "cpu.stat"))
        if usage:
            metrics["cpu-usec"] = int(usage[1])
        shmem = re.search(r"(?m)^shmem (\d+)$", extras._text(path / "memory.stat"))
        if shmem:
            metrics["data-size"] = int(shmem[1])
        if mode in ("none", "slirp4netns"):
            try:
                proc = Path("/proc") / pid
                namespace = os.readlink(proc / "ns/net")
                if namespace != os.readlink("/proc/self/ns/net"):
                    raw = extras._text(proc / "net/dev")
                    trie = extras._text(proc / "net/fib_trie") if mode != "none" else ""
                    links = [s.partition(":")[2].split() for s in raw.splitlines() if ":" in s]
                    if (links and all(len(v) >= 16 and v[0].isdecimal() and v[8].isdecimal() for v in links)
                            and namespace == os.readlink(proc / "ns/net")
                            and line in extras._text(proc / "cgroup").splitlines()):
                        rx, tx = sum(int(v[0]) for v in links), sum(int(v[8]) for v in links)
                        metrics.update({"rx-bytes": rx, "tx-bytes": tx, "network-usage": rx+tx})
                        if mode != "none":
                            names = [v.split(":")[0].strip() for v in raw.splitlines()
                                     if ":" in v and v.split(":")[0].strip() != "lo"]
                            addresses = set(re.findall(r"(?m)^\s*\|-- (\d+(?:\.\d+){3})\s*\n\s*/32 host LOCAL", trie))
                            metrics["interface"] = ",".join(sorted(n for n in names if re.fullmatch(r"[\w.-]{1,15}", n)))
                            metrics["ip"] = ",".join(sorted(a for a in addresses if not a.startswith("127.")))
            except OSError:
                pass
        return metrics
    return {}


def _instance(instance):
    if not instance:
        return "none", {}
    cid, state = instance
    try:
        data = containers._podman("container", "inspect", "--format", "{{.HostConfig.NetworkMode}} {{.State.Pid}}", cid)
        mode, _, pid = data.partition(" ")
        mode = mode.partition(":")[0]
        metrics = _counters(cid, pid, mode) if state in ("running", "paused") else {}
        return extras._clean(mode) or "unverified", metrics
    except (OSError, ValueError):
        return "unverified", {}


def _usage(cache, cid, metrics):
    if "cpu-usec" not in metrics:
        return
    now = time.monotonic()
    stamp, old = cache.get(cid, (0, 0))
    if stamp and 0 <= now-stamp < .25:
        return
    current = metrics["cpu-usec"]
    if stamp and .25 <= now-stamp <= 3600 and current >= old:
        metrics["cpu-usage"] = round((current-old) / (10000 * (now-stamp)), 2)
    cache[cid] = [now, current]


def _metadata(images):
    if not images:
        return {}
    # Ask only for explicitly public OCI labels, never image configuration,
    # command lines, arbitrary labels or environment values.
    fields = {"image-title":"org.opencontainers.image.title", "version":"org.opencontainers.image.version",
              "category":"io.openros.category", "project-page":"org.opencontainers.image.url"}
    template = "\t".join(['{{.ID}}'] + ['{{json (index .Labels "' + label + '")}}' for label in fields.values()])
    result = {}
    try:
        raw = containers._podman("image", "inspect", "--format", template, *sorted(images))
        for line in raw.splitlines():
            values = line.split("\t")
            if len(values) != 1+len(fields):
                continue
            digest = containers._digest(values[0])
            if digest not in images:
                continue
            public = {}
            for key, value in zip(fields, values[1:]):
                text = json.loads(value)
                if not isinstance(text, str) or not text or not text.isprintable():
                    continue
                if key == "project-page":
                    parsed = urlsplit(text)
                    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                            or parsed.query or parsed.fragment or len(text) > 255):
                        continue
                public[key] = text[:255]
            result[digest] = public
    except (ValueError, OSError, RecursionError):
        pass
    return result


def _offers(rows, images=None):
    """Images on this router that can become an app: approved ones that no definition uses, named after their tag."""
    names, found = {row["name"].lower() for row in rows}, []
    used = {row["image"] for row in rows}
    for image in containers._images({containers.MAIN: rows}) if images is None else images:
        name = image["tag"].rsplit("/", 1)[-1].partition(":")[0].partition("@")[0]
        name = re.sub(r"[^A-Za-z0-9_-]", "-", name)[:32]
        if not image["approved"] or image["name"] in used or not re.match("[A-Za-z]", name) or name.lower() in names:
            continue
        names.add(name.lower())
        found.append({".id": "*" + image["name"][:16].upper(), "name": name, "image": image["name"]})
    return found


def _manifest(row, tables):
    selected = containers._selected(row,tables,containers.MOUNTS)
    mounts = [{"dst":m["dst"],"size-mib":m["size"]} for m in selected if m.get("src","tmpfs")=="tmpfs"]
    files = [{"dst":m["dst"],"src":m["src"],"sha256":m["sha256"]} for m in selected if m.get("src","tmpfs")!="tmpfs"]
    keys = sorted(e["key"] for e in containers._selected(row, tables, containers.ENV))
    spec = {"image": row["image"], "memory-mib": row["memory-max"], "start-on-boot": row["start-on-boot"],
            "network": "slirp4netns" if row.get("allow-outgoing-access") else "none",
            "user": "65534:65534", "read-only": True, "tmpfs": mounts, "read-only-files":files, "environment-keys": keys}
    return {"variables-to-use-in-environment": ",".join(keys), "configs": json.dumps(spec, separators=(",", ":"))}


def _settings(settings):
    with containers._locked():
        tables = containers._load()["tables"]
        target = next((row for row in tables[containers.MAIN] if row["name"] == settings["update-app"]), None)
        status = _stage(settings, target)
        data = {**DB.public(SETTINGS, settings), "pull-policy": "never", "auto-update": settings.get("auto-update", False),
                "show-in-webfig":settings.get("show-in-webfig",True),
                "download-path":str(_download(settings.get("download-path"))),
                "assumed-download-path":str(_download(None)),"assumed-media-path":"/rw/public-media",
                "update-status": status, "app-store-urls": STORE, "network": "none", "max-running": containers.MAX_ACTIVE,
                "memory-cap": containers.MAX_MEMORY}
        try:
            root = containers._podman("info", "--format", "{{.Store.GraphRoot}}")
            if re.fullmatch(r"/[A-Za-z0-9_./-]{1,256}", root) and ".." not in Path(root).parts:
                space = os.statvfs(root)
                data["disk"] = root
                data["disk-free"] = space.f_bavail * space.f_frsize
        except (ValueError, OSError):
            pass
        return [data]


def read(path):
    packages.require("container")
    with provider.locked("apps"):
        settings = DB.load()[SETTINGS][0]
    if path == SETTINGS:
        return _settings(settings)
    if path not in (APP, NETWORK):
        raise ValueError("Unknown application view")
    with containers._locked():
        tables = containers._load()["tables"]
        if path == NETWORK and not tables[containers.MAIN]:
            return []
        live = containers._instances(tables)[0] if tables[containers.MAIN] else {}
        images = [r for r in containers._images(tables) if r["approved"]] if path == APP else []
        sizes, tags = {r["name"]: r["size"] for r in images}, {r["name"]: r["tag"] for r in images}
        offers = _offers(tables[containers.MAIN], images)
        labels = _metadata({r["image"] for r in (*tables[containers.MAIN], *offers)} & sizes.keys())
        try:
            values = json.loads(storage._read(METRICS, 4096))
            cache = {cid: values[cid] for cid, _ in live.values() if cid in values}
        except (OSError, ValueError):
            cache = {}
        result = []
        for definition in tables[containers.MAIN]:
            ref = definition[".id"]
            state = live.get(ref, ("", "stopped"))[1]
            mode, metrics = _instance(live.get(ref))
            outgoing = definition.get("allow-outgoing-access", False)
            planned = "slirp4netns" if outgoing else "none"
            if ref not in live:
                mode = planned
            if path == NETWORK:
                status = ("stopped" if ref not in live else "check network mode" if mode != planned
                          else "isolated" if not outgoing else state)
                row = {".id": ref, "name": definition["name"], "network": mode, "status": status,
                       "allow-outgoing-access": outgoing, "ip": "", "interface": "",
                       "cmds": "--network=slirp4netns:allow_host_loopback=false,enable_ipv6=false" if outgoing else "--network=none"}
                row.update({k: metrics[k] for k in ("network-usage", "rx-bytes", "tx-bytes", "ip", "interface") if k in metrics})
            else:
                stage = _stage(settings, definition) if definition["name"] == settings["update-app"] else "none"
                candidate = settings["update-image"] if stage in ("staged", "manual only") else ""
                if candidate and containers._digest(candidate) not in sizes:
                    stage = "image unavailable"
                if ref in live:
                    _usage(cache, live[ref][0], metrics)
                row = {**_public(definition), "state": state, "status": state, "disabled": state == "paused", "installed": True,
                       "network": mode, "update-image": candidate, "app-size": sizes.get(definition["image"], ""),
                       "update-status": stage, "auto-update": bool(stage == "staged" and settings.get("auto-update")),
                       "default-network": "none", "app-store-url": STORE, **_manifest(definition, tables),
                       **labels.get(definition["image"], {}), **{k:v for k, v in metrics.items() if k not in ("rx-bytes", "tx-bytes")}}
                row["network-outgoing-access"] = outgoing
                row["yaml"] = _written(definition, labels.get(definition["image"], {}), tags.get(definition["image"]))
            result.append(row)
        for offer in offers:
            public = labels.get(offer["image"], {})
            result.append({**offer, "description": public.get("image-title", ""), "state": "stopped", "status": "not installed",
                           "disabled": True, "installed": False, "app-size": sizes[offer["image"]], "app-store-url": STORE,
                           "network": "none", "network-outgoing-access": False, "memory-max": settings["memory-max"],
                           "yaml": _written({**offer, "memory-max": settings["memory-max"]}, public, tags[offer["image"]]), **public})
        if path == APP and tables[containers.MAIN]:
            try:
                storage._write(METRICS, json.dumps(cache).encode())
            except OSError:
                pass
        return result
