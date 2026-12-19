# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Produce the offline inventory inside the assembled full root filesystem."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def main(version, kernel):
    columns = ("Package", "Version", "Installed-Size", "Architecture", "db:Status-Status")
    fields = r"\t".join("$" + "{" + key + "}" for key in columns) + r"\n"
    data = subprocess.check_output(["/usr/bin/dpkg-query", "-W", "-f", fields], text=True)
    components = {}
    for line in data.splitlines():
        package, release, size, arch, state = line.split("\t")
        if state == "installed":
            components[package] = {"version": release, "architecture": arch, "size_kb": int(size or 0)}
    paths = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib/nut", "/usr/local/bin")
    programs = sorted({path.name for folder in paths if Path(folder).is_dir()
                       for path in Path(folder).iterdir() if path.is_file() and os.access(path, os.X_OK)})
    # Keep the reference on the read-only image. Hash the selected executable
    # at its resolved location and the provider modules, never /etc or /rw.
    sys.path.insert(0,"/usr/local/bin")
    from openros_packages import MODULES, WEB_FILES
    targets = {prog for spec in MODULES.values() for prog in spec.programs.split()}
    targets.update(WEB_FILES)
    targets.update(p.name for p in Path("/usr/local/bin").glob("openros*") if p.is_file())
    artifacts = {}
    for name in sorted(targets):
        folders = ("/www",) if name in WEB_FILES else ("/usr/local/bin","/usr/sbin","/usr/bin","/sbin","/bin","/usr/lib/nut")
        for folder in folders:
            item = Path(folder)/name
            if not item.is_file() or not (name in WEB_FILES or name.endswith((".py",".json")) or os.access(item,os.X_OK)):
                continue
            digest = hashlib.sha256()
            with item.open("rb") as stream:
                for chunk in iter(lambda:stream.read(131072),b""):
                    digest.update(chunk)
            artifacts[name] = {"path":str(item),"target":str(item.resolve(strict=True)),
                               "size":item.stat().st_size,"sha256":digest.hexdigest()}
            break
    when = datetime.now(timezone.utc)
    if "SOURCE_DATE_EPOCH" in os.environ:
        when = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), tz=timezone.utc)
    manifest = {"version": version, "kernel": kernel, "build-time": when.strftime("%Y-%m-%d %H:%M:%S"),
                "architecture": "x86_64", "components": components, "programs": programs,"artifacts":artifacts}
    output = Path("/usr/share/openros/package-index.json")
    output.parent.mkdir(exist_ok=True, parents=True)
    output.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n")
    output.chmod(0o644)


if __name__ == "__main__":
    main(*sys.argv[1:])
