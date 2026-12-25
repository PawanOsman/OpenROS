# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What each command takes, for every client that sends the words of a command: the console, Telnet, the API and REST.

A group of /user group holds policies, and a command needs some of them. The table has one entry for each command of
the model and of OpenROS itself. A command without one needs every policy, and the tests name it. WinBox and the web
interface send messages instead of words. openros_system_accounts.refusal() has the needs of those.
"""
import openros_system_accounts as accounts

REFUSED = "not enough permissions (9)"
# What a command can need. The other policies of a group are the ways to sign in.
EVERY = accounts.ALL - {"winbox"}
NONE = frozenset()


def _table(text):
    """{word: policies} of lines with the policies, a colon and the words that need them."""
    found = {}
    for line in filter(None, map(str.strip, text.splitlines())):
        policies, _, words = line.partition(":")
        policies = EVERY if policies == "every" else frozenset(policies.split())
        for word in words.split():
            assert word not in found and policies <= EVERY, word
            found[word] = policies
    return found


# The commands that need the same in every menu.
COMMANDS = _table("""
    read: print get getall find export recursive-print listen get-contents
    read: monitor monitor-traffic monitor-slaves monitor-peers monitor-data
    read: allowed-channels country-info country-list default-scan-list scan-list possible-channels hw-info reg-info esim-id
    read: show-capabilities smart-info decode-ad qkd-get-status rpki-check rpki-query test-as-path-regexp dump-dot
    read: check-gateway preview verify display info
    test: snoop flat-snoop frequency-monitor frequency-scan spectral-scan spectral-history cell-monitor scan
    test: blink cable-test test-audio
    write: add set remove enable disable comment unset move reset edit
    write: reset-counters reset-counters-all reset-all-counters reset-mac-address reset-html reset-alert reset-devices
    write: reset-servers reset-freq-drift reset-drift reset-status reset-tr069-config reset-configuration
    write: clear clear-cache flush flush-cache refresh refresh-profile-list reload cleanup defaults
    write: activate deactivate activate-user-profile add-batch-users add-device remove-device replace-device replace-cancel
    write: balance-start balance-cancel scrub scrub-start scrub-cancel raid-scrub raid-scrub-cancel
    write: format repair trim eject eject-drive nvme-discover copy check test
    write: apply-changes uninstall unschedule check-for-updates cancel force-check
    write: download download-all update upgrade firmware-upgrade
    write: start stop restart run kill repull pause resume terminate
    write: connect disconnect subscribe unsubscribe publish write write-no-resp transceive read-holding-registers send
    write: provision set-identity reselect-channel liberate roam devel wps-client wps-push-button setup-repeater at-chat
    write: set-nickname send-notifications delete renew release make-static make-binding check-status send-reconfigure
    write: login close-session kill-connections resend reoptimize sync filter-wizard discourse dump-saved-advertisements
    write: generate generate-key generate-report generate-voucher generate-id import import-key export-public-key export-pub-key
    write: output setup optimize-db vacuum-db send-trap authorize usb-power-reset rtc self-test beep save
    write: backlight recalibrate enroll onboard withdraw stage discard lock-manager unlock-manager commit pair forget
    write: accept-upload discard-upload upload send-email force-update expire-password
    write: add-acme acme-renew add-scep scep-renew card-reinstall card-verify create-certificate-request sign issued-revoke
    write: sign-certificate-request enable-ssl-certificate export-certificate grant revoke
    write: export-host-key import-host-key regenerate-host-key
""")

# The commands of one menu that need something else, by their whole path.
SPECIAL = _table("""
    reboot: system/reboot system/shutdown
    write reboot: system/check-disk system/package/apply-changes system/package/install system/package/downgrade
    write reboot: system/package/update/install system/package/uninstall
    write policy reboot: system/reset-configuration system/device-mode/update partition/activate
    read write policy reboot: system/backup/load partition/restore-config-from partition/restore-previous
    read write policy: system/backup/save system/backup/cloud/upload-file system/backup/cloud/download-file
    read write policy: system/backup/cloud/remove-file partition/copy-to partition/save-config-to
    every: system/shell system/ssh system/ssh-exec system/telnet system/serial-terminal container/shell
    every: tool/mac-telnet tool/romon/ssh system/figman/store/copy-to
    read: system/check-installation console/inspect ip/route/check file/read file/head file/tail
    read: system/script/run system/script/run-file task/next iot/bluetooth/connections/read
    read write: system/sup-output
    write: console/clear-history interface/wireless/reset-configuration disk/scan
    write: log/info log/warning log/error log/debug
    write: safe-mode/take safe-mode/release safe-mode/toggle safe-mode/unroll
    test: tool/ping tool/traceroute tool/bandwidth-test tool/speed-test tool/ping-speed tool/flood-ping tool/ip-scan
    test: tool/mac-scan tool/torch tool/snmp-get tool/snmp-walk tool/dns-update tool/wol tool/wol/wake-on-lan tool/fetch
    test: tool/romon/ping tool/romon/discover interface/mesh/traceroute tool/e-mail/send tool/e-mail/send-email tool/sms/send
    read test: tool/profile
    write test: tool/traffic-generator/start tool/traffic-generator/quick tool/traffic-generator/inject
    write test: tool/traffic-generator/inject-pcap
    test: tool/sniffer/start tool/sniffer/stop tool/sniffer/quick
    test sniff: interface/wifi/sniffer interface/wireless/sniffer/sniff
    write policy: user-manager/database/save user-manager/database/load user-manager/database/migrate-legacy-db
    write policy: dude/export-db dude/import-db
    read policy: interface/wireguard/peers/show-client-config
    read policy: system/keymat-provider/qkd-get-key system/keymat-provider/qkd-get-key-with-ids
    read write policy: interface/wireguard/wg-export interface/ovpn-server/server/export-client-configuration
    read write policy: interface/ovpn-client/import-ovpn-configuration
    write: interface/wireguard/wg-import
""")

# The commands of the console itself. What a script does with its own values needs nothing, and neither does the start
# of a script: the commands in it need what they need anywhere else.
ROOT = _table("""
    : break continue convert delay deserialize do error execute exit find for foreach global grep if jobname len local lock
    : nothing onerror parse pick put quit range retry return rndnum rndstr serialize set time timestamp toarray tobool tocrlf
    : toid toip toip6 tolf tonsec tonum tostr totime typeof while environment get terminal tobase64 tolower toupper
    read: export recursive-print import
    write: undo redo output-file
    test: beep resolve ping
    password: password
""")

# Changes in these menus reach further than settings, and need "policy" too: users, keys, certificates, scripts, backups.
PRIVATE = ("user", "ip/ssh", "certificate", "system/script", "system/scheduler", "environment", "task", "special-login",
           "system/backup", "ip/cloud", "file/cloud-backup", "system/reset-configuration", "system/figman",
           "system/cmr-client", "partition")
# Settings like any other, though they are below one of those.
PLAIN = ("ip/cloud/back-to-home-user", "ip/cloud/back-to-home-file")
# Everything about these needs "sniff": they hold what was said on the network.
CAPTURES = ("tool/sniffer", "interface/wireless/sniffer", "interface/wireless/wireless-sniffer-settings",
            "interface/wireless/wireless-sniffer-packet")
# Arguments that name a file a command writes, where the command itself only reads or tests.
FILES = ("file", "save-file", "save-file-name", "pcap-file", "output-to-file")


def inside(menu, places):
    return any(menu == place or menu.startswith(place + "/") for place in places)


def known(menu):
    import openros_engine as engine
    if menu in engine.menus() or menu in engine.above():
        return True
    from openros_sections import registry
    from openros_script_commands import EXTRA, LINKS
    return menu in registry() or menu in LINKS or menu in EXTRA


def _pairs(given):
    return given.items() if isinstance(given, dict) else [word.partition("=")[::2] for word in given]


def needs(menu, verb, given=()):
    """The policies a command takes. None for one that nobody classified. given: its words, or its values by name."""
    place = f"{menu}/{verb}" if menu else verb
    if menu in ("", "terminal"):
        found = ROOT.get(verb, NONE if menu else None)
    elif place in SPECIAL:
        found = SPECIAL[place]
    else:
        found = COMMANDS.get(verb) if known(menu) else None
    if found is None:
        return None
    pairs = _pairs(given)
    if place == "tool/fetch":
        found = found | _fetches(dict(pairs))
    elif menu == "tool/e-mail":
        # The files of a message are read, not written.
        found = found | ({"read"} if any(key and "file".startswith(key) and value for key, value in pairs) else NONE)
    elif menu != "file" and "write" not in found and any(
            key and any(name.startswith(key) for name in FILES) and (value or isinstance(given, dict)) for key, value in pairs):
        # A name that is cut short counts too.
        found = found | {"write"}
    if "write" in found and inside(menu, PRIVATE) and not inside(menu, PLAIN):
        found = found | {"policy"}
    if inside(menu, CAPTURES):
        found = found | {"sniff"}
    return found


def _fetches(values):
    """A transfer writes the file it brings, unless it says that it keeps none."""
    if values.get("upload") in ("yes", "true"):
        return {"read"}
    if values.get("output") in ("none", "user", "user-with-headers") or (
            "output" not in values and values.get("keep-result") in ("no", "false")):
        return NONE
    return {"write"}


def of(words):
    """(menu, command, the words behind) of a command as a script or a console sends it. Raises for one that is wrong."""
    import openros_engine as engine
    from openros_script_commands import READ, SAMPLE, WRITE
    if words[0].startswith(":"):
        name = words[0][1:]
        return ("log", words[1], words[2:]) if name == "log" and words[1:] else ("", name, words[1:])
    found = engine.follow(words)
    if found:
        return found
    # A command that only OpenROS has. This follows it as openros_script_commands.command() does.
    path = []
    for at, word in enumerate(words):
        if "=" in word:
            break
        for part in filter(None, word.split("/")):
            if part in READ | WRITE | SAMPLE:
                return "/".join(path), part, words[at + 1:]
            path.append(part)
    for end in range(len(path) - 1, 0, -1):
        if known("/".join(path[:end])):
            return "/".join(path[:end]), path[end], words
    return "", path[0] if path else "", words


def limits():
    """The policies of the account that a command runs for. None when it may do everything."""
    name = accounts.acting()
    if name == accounts.ADMIN:
        return None
    allowed = EVERY & accounts.held(name)
    return None if allowed == EVERY else allowed


def check(menu, verb, given=()):
    """Refuse a command that needs more than the account has."""
    allowed = limits()
    if allowed is None:
        return
    wanted = needs(menu, verb, given)
    if (EVERY if wanted is None else wanted) - allowed:
        raise ValueError(REFUSED)


def check_words(words, script=None):
    """The same for a command of a script or a console. script: the record of the job that sends it."""
    allowed = None if script and script.get("free") else limits()
    held = script["policy"].split(",") if script else ()
    event = script["all"].split(",") if script and script.get("event") else None
    narrow = bool(script) and ("policy" not in held or event is not None)
    if allowed is None and not narrow:
        return
    try:
        menu, verb, args = of(words)
    except ValueError:
        if allowed is None:
            return  # The command says itself what is wrong with it.
        raise
    wanted = needs(menu, verb, args)
    if allowed is not None and (EVERY if wanted is None else wanted) - allowed:
        raise ValueError(REFUSED)
    # The other policies of a script are checked where its commands run.
    if event is not None:
        _event(menu, verb, args, wanted, event)
    elif narrow and wanted and "policy" in wanted and "policy" not in held:
        raise ValueError("script policy denies this command")


def _event(menu, verb, args, wanted, held):
    """The same for the script of an event, which can hold any of the policies. A script or a schedule that it stores gets
    no more than it has itself, so it needs no more than for other settings."""
    if wanted is None:
        wanted = EVERY
    if inside(menu, ("system/script", "system/scheduler", "environment", "task")):
        wanted = wanted - {"policy"}
    if (menu, verb) == ("tool", "torch"):
        wanted = wanted | {"sniff"}
    elif (menu, verb) in (("tool/romon", "ping"), ("tool/romon", "discover")):
        wanted = wanted | {"romon"}
    fetch = (menu, verb) == ("tool", "fetch")
    if wanted - set(held) - ({"write"} if fetch else NONE):
        raise ValueError(REFUSED)
    if "ftp" not in held and (fetch and "write" in wanted or not fetch and verb != "add" and menu != "file" and any(
            key and any(name.startswith(key) for name in FILES) and value for key, value in _pairs(args))):
        raise ValueError("failure: cannot open file: permission denied" if fetch else REFUSED)


def everything():
    """Refuse what only an account with every policy may do."""
    if limits() is not None:
        raise ValueError(REFUSED)


# ---- scripts and schedules ----
def grantable(script=None):
    """What the account can give a script. The administrator has it all, and the script of an event only its own policies.
    script: the record of the job that asks."""
    name = accounts.acting()
    mine = accounts.SCRIPTS if name == accounts.ADMIN else accounts.SCRIPTS & accounts.held(name)
    return mine & set(script["all"].split(",")) if script and script.get("event") else mine


def beyond(policies, unbound=False, script=None):
    """The policies of a script that its writer, or who starts it, does not have."""
    mine = grantable(script)
    more = {name for name in policies.split(",") if name} - mine
    return more or (accounts.SCRIPTS - mine if unbound else set())
