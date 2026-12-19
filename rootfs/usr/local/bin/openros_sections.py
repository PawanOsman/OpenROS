# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS menu registry shared by the CLI, WinBox, WebFig and both APIs.

The catalog contains functional names and field vocabulary from the user's
x86 media. Nothing in it is executable. Only the bindings below can provide a
live action. Configuration-only entries never dispatch generic CLI strings.
"""
import fcntl
import json
from functools import lru_cache
from pathlib import Path
import re
import secrets
from contextlib import contextmanager

from openros_network import atomic
import openros_packages as packages

STORE = Path("/etc/openros/sections.json")
CATALOG = Path(__file__).with_name("openros_catalog.json")
MAX_BYTES = 2 * 1024 * 1024
BOOL = {"true": True, "false": False, "yes": True, "no": False, "on": True, "off": False}
CUSTOM = {"make-static", "check-status", "reset-alert", "install", "uninstall", "unschedule", "move",
          "get-contents", "renew", "release", "start", "stop", "restart", "connect", "disconnect",
          "publish", "send", "deactivate", "clear", "provision", "blink", "reset-counters", "reset-mac-address", "reset", "refresh",
          "reoptimize", "commit", "discard", "stage", "enroll", "withdraw", "lock-manager", "unlock-manager",
          "onboard", "resume", "cancel", "pause", "reload", "activate", "flush-cache", "wake-on-lan",
          "setup", "cleanup", "update", "display", "backlight", "send-email", "generate", "generate-id", "pair",
          "forget", "upload", "download", "close-session", "reset-status", "force-update",
          "save-config-to", "restore-config-from", "generate-key", "import-key", "export-public-key", "copy-to", "restore-previous", "verify", "clear-cache", "reset-html", "save", "load", "reset-all-counters", "grant", "recalibrate", "flush", "accept-upload", "discard-upload", "revoke", "preview", "beep"}
GLOBAL_ACTIONS = {("ip/dns/cache", "flush-cache"), ("iot/bluetooth/advertising-reports", "clear"),
                  ("certificate/crl","generate"),
                  ("tool/ip-scan", "refresh"), ("tool/romon/discovery", "refresh"),
                  ("interface/wifi/scan", "refresh"), ("interface/wifi/flat-snoop", "refresh"),
                  ("caps-man/caps-scanner", "refresh"), ("interface/wireless/scanner", "refresh"),
                  ("interface/wireless/wireless-snooper", "refresh"),
                  ("interface/lte-cell-monitor", "refresh"), ("interface/lte-scanner", "refresh"),
                  ("interface/lte/esim", "refresh"), ("ppp/ppp-scanner", "refresh"),
                  ("interface/lte/esim", "provision"),
                  ("iot/lora/traffic", "clear"), ("iot/wiliot", "clear"),
                  ("iot/wiliot/bluetooth-traffic", "clear"), ("iot/wiliot/mqtt-traffic", "clear"),
                  ("ip/proxy/access", "reset-all-counters"), ("ip/proxy/cache", "reset-all-counters"),
                  ("ip/proxy/direct", "reset-all-counters"),
                  ("tool/apptraffic/applications", "clear"), ("tool/apptraffic/categories", "clear")}
# Providers already implemented by the native management adapters. ! read-only,
# ? boolean, # unsigned integer, * required on creation, + creation only.
NATIVE = {
    "interface": ("set enable disable", "!name !type #mtu !mac-address !state ?disabled"),
    "interface/bridge": ("add remove", "*name !running !mtu ?disabled"),
    "interface/bridge/port": ("add remove", "*interface *bridge"),
    "interface/vlan": ("add remove", "*name *#vlan-id *interface !running ?disabled"),
    "interface/wireguard": ("add remove", "*name #listen-port !public-key ?disabled"),
    "interface/wireguard/peers": ("add remove", "*interface *allowed-address endpoint *public-key #persistent-keepalive"),
    "ip/address": ("add remove", "*address !network *interface !dynamic"),
    "ipv6/address": ("add remove", "*address *interface !dynamic"),
    "ip/route": ("add set remove enable disable", "*dst-address gateway interface routing-table pref-source #distance #metric ?blackhole ?disabled comment !immediate-gateway !scope !belongs-to !afi !?dynamic !?active !?managed !detail !status !vrf-interface !nexthops !weight !local-address"),
    "ipv6/route": ("add set remove enable disable", "*dst-address gateway interface routing-table pref-source #distance #metric ?blackhole ?disabled comment !immediate-gateway !scope !belongs-to !afi !?dynamic !?active !?managed !detail !status !vrf-interface !nexthops !weight !local-address"),
    "ip/dns": ("set", "servers ?allow-remote-requests"),
    "ip/neighbor": ("", "!interface !address !mac-address !identity !version !platform !board-name !interface-name !age !uptime !discovered-by !ip-address !ipv6-address !software-id"),
    "ip/pool": ("add remove", "*name *ranges"),
    "ip/firewall/address-list": ("add set enable disable remove", "*list *address ?disabled comment"),
    "ip/service": ("", "!service !state"),
    "ip/dhcp-client": ("add set remove enable disable renew release",
        "*+interface name ?add-default-route #default-route-distance ?use-peer-dns use-broadcast dhcp-options ~script "
        "?disabled comment !status !address !gateway !dhcp-server !expires-after !primary-dns !secondary-dns "
        "!primary-ntp !secondary-ntp"),
    "ip/dhcp-client/option": ("add set remove", "*name *#code *value !raw-value !preset comment"),
    "ip/dhcp-server": ("add set remove enable disable",
        "*name *+interface *address-pool lease-time gateway dns dhcp-option dhcp-option-set "
        "?always-broadcast authoritative ?conflict-detection ~lease-script ?disabled comment !status !running"),
    "ip/dhcp-server/setup": ("add", "*interface *ranges gateway dns name address-pool lease-time ?disabled comment"),
    "ip/dhcp-server/config": ("set", "store-leases-disk !last-stored !status"),
    "ip/dhcp-server/network": ("add set remove",
        "*+address gateway dns domain #netmask ?no-dns ?no-ntp wins-server ntp-server caps-manager "
        "next-server boot-file-name dhcp-option dhcp-option-set comment"),
    "ip/dhcp-server/lease": ("add set remove enable disable make-static check-status",
        "*address *+mac-address client-id server !active-address !active-mac-address !active-host-name "
        "agent-circuit-id agent-remote-id !active-agent-circuit-id !active-agent-remote-id !active-class-id !age !last-seen "
        "!active-client-id !active-server !expires-after !status !host-name !dynamic lease-time "
        "?block-access ?always-broadcast dhcp-option dhcp-option-set ?disabled comment"),
    "ip/dhcp-server/option": ("add set remove", "*name *#code *value !raw-value ?force comment"),
    "ip/dhcp-server/option/sets": ("add set remove", "*name *options comment"),
    "ip/dhcp-server/matcher": ("add set remove enable disable",
        "*name server *#code *value matching-type option-set address-pool ?disabled comment"),
    "ip/dhcp-server/alert": ("add set remove enable disable reset-alert",
        "*+interface valid-server alert-timeout !unknown-server !status on-alert ?disabled comment"),
    "ip/dns/static": ("add set remove enable disable", "*name address type forward-to ?match-subdomain ttl ?disabled comment"),
    "system/identity": ("set", "*name"),
    "system/resource": ("", "!uptime !version !board-name !cpu !memory !storage"),
    "system/script": ("add set remove run", "*name !owner policy !run-count !last-started !dont-require-permissions *~source comment"),
    "system/scheduler": ("add set remove enable disable run", "*name *~on-event interval start-date start-time days "
                          "policy ?disabled !next-run !run-count !last-status comment"),
    "system/package": ("enable disable install uninstall unschedule verify",
        "!name !version !source-package !build-time !installed !size !scheduled !status !disabled "
        "!available !required !dependencies !missing !description !error !integrity !checked-at !checked-files !file-errors"),
    "user": ("", "!name !uid"),
    "log": ("", "!time !topics !message !action"),
}
RULE = "*chain *action protocol src-address dst-address src-port dst-port in-interface out-interface " \
       "connection-state src-address-list dst-address-list comment"
NATIVE["ip/firewall/filter"] = ("add set enable disable remove move", RULE + " ?disabled")
NATIVE["ip/firewall/nat"] = ("add set enable disable remove move", RULE + " to-addresses to-ports ?disabled")
FILES = {
    "file": ("add set remove get-contents", "*name !type !size !creation-time !last-modified ~contents"),
    "system/sup-output": ("add", "name !size !creation-time !format"),
    "system/resource/cpu": ("", "!cpu !name !load !frequency !irq !disk"),
    "system/resource/hardware": ("", "!name !type !vendor !device !driver"),
}
for bus in ("pci", "usb"):
    FILES["system/resource/" + bus] = FILES["system/resource/hardware"]
PACKAGE_VIEWS = {
    "system/package/bundles": ("", "!name !default !bundled !status !description !components !missing"),
    "system/package/components": ("", "!name !module !version !size_kb"),
    "system/package/update": ("", "!installed-version !channel !status"),
}
CATALOG_VIEW = {
    "system/sections": ("", "!group !menu !tab !path !package !module !status !actions !unbound-fields !unbound-actions !hint"),
    "system/sections/drafts": ("remove", "!path !record !settings !status !~review"),
}
_PREVIOUS = {}
REFERENCES = {
    "system/ptp/port": {"ptp": "system/ptp"},
    "routing/bgp/vpn": {"instance": "routing/bgp/instance", "vrf": "ip/vrf"},
    "interface/vpls": {"bridge": "interface/bridge"},
    "interface/vpls/ldp": {"bridge": "interface/bridge"},
    "interface/wifi/capsman/routeros/cap": {"controller":"interface/wifi/capsman/routeros"},
    "interface/wifi/capsman/routeros/ap": {"configuration":"interface/wifi/configuration"},
    "interface/vpls/bgp-vpls": {"bridge":"interface/bridge","multihoming-peer":"interface/vpls/bgp-vpls/peer"},
    "mpls/traffic-eng/tunnel": {"primary-path":"mpls/traffic-eng/tunnel-path",
                                "bypass-tunnel":"mpls/traffic-eng/tunnel",
                                "incoming-interface":{"path":"mpls/traffic-eng/interface","key":"interface"}},
    "interface/l2tp-ether": {"bridge": "interface/bridge"},
    **{"interface/ethernet/switch/" + key: {"switch": "interface/ethernet/switch"}
       for key in ("acl", "rule", "host", "vlan", "fdb/unicast-fdb", "fdb/multicast-fdb")},
    "ip/hotspot": {"profile": "ip/hotspot/profile"},
    "ip/hotspot/profile": {"ssl-certificate": "certificate"},
    "ip/reverse-proxy": {"certificate": "certificate", "interface": "interface"},
    "ip/upnp/interfaces": {"interface": "interface"},
    "ip/nat-pmp/interfaces": {"interface": "interface"},
    "ip/media": {"interface": "interface"},
    "ip/proxy": {"interface": "interface", "certificate": "certificate"},
    "ip/proxy/access": {"layer7-protocol": "ip/firewall/layer7-protocol"},
    "ip/proxy/direct": {"layer7-protocol": "ip/firewall/layer7-protocol"},
    "ip/proxy/cache": {"layer7-protocol": "ip/firewall/layer7-protocol"},
    "interface/l2tp-client": {"ipsec-peer": "ip/ipsec/peer", "profile": "ppp/profile"},
    "interface/l2tp-server/server": {"ipsec-peer": "ip/ipsec/peer", "default-profile": "ppp/profile"},
    "interface/ppp-client": {"profile": "ppp/profile"},
    "interface/ppp-server": {"profile": "ppp/profile"},
    "ip/cloud": {"interface": "interface"},
    "ip/cloud/back-to-home-file": {"user": "ip/cloud/back-to-home-user"},
    "system/figman/local": {"store": "system/figman/store"},
    "system/figman/remote": {"store": "system/figman/store"},
    "system/cmr-client": {"connection": "system/figman/connect"},
    "file/cloud-backup": {"connection": "system/figman/connect"},
    "tool/bandwidth-test": {"connection": "system/figman/connect"},
    "tool/ping-speed": {"connection": "system/figman/connect"},
    "tool/romon/ping": {"board": "system/routerboard/peer", "target": "system/routerboard/peer"},
    "tool/speed-test": {"connection": "system/figman/connect"},
    "certificate/crl": {"certificate": "certificate"},
    "certificate/scep-server": {"authority": "certificate/scep-ra", "certificate": "certificate",
                                "ca-certificate":"certificate","next-ca-certificate":"certificate"},
    "certificate/otp": {"authority": "certificate/scep-server"},
    "interface/ovpn-client": {"ca-certificate": "certificate", "certificate": "certificate", "profile": "ppp/profile"},
    "interface/ovpn-server/server": {"ca-certificate": "certificate", "certificate": "certificate", "default-profile": "ppp/profile"},
    "interface/ovpn-server": {"server": "interface/ovpn-server/server"},
    "ip/hotspot/user": {"profile": "ip/hotspot/user/profile"},
    "ip/ipsec/peer": {"profile": "ip/ipsec/profile", "proposal": "ip/ipsec/proposal"},
    "ip/ipsec/identity": {"peer": "ip/ipsec/peer", "policy-template-group": "ip/ipsec/policy/group",
                          "mode-configuration": "ip/ipsec/mode-config", "key": "ip/ipsec/key",
                          "remote-key": "ip/ipsec/key", "keymat-provider": "system/keymat-provider"},
    "system/keymat-provider": {"certificate": "certificate", "ca-certificate": "certificate"},
    "ppp/pppoe-scan": {"interface": "interface"},
    "ip/ipsec/policy/group": {"proposal": "ip/ipsec/proposal"},
    "interface/wifi/configuration": {"channel": "interface/wifi/channel", "security": "interface/wifi/security",
                                     "datapath": "interface/wifi/datapath", "rate": "caps-man/rates"},
    "caps-man/configuration": {"channel": "caps-man/channel", "security": "caps-man/security",
                                "datapath": "caps-man/datapath", "rate": "caps-man/rates"},
    "interface/wifi": {"configuration": "interface/wifi/configuration"},
    "interface/wireless": {"configuration": "interface/wifi/configuration"},
    "interface/wifi/provisioning": {"master-configuration": "interface/wifi/configuration"},
    "caps-man/provisioning": {"master-configuration": "caps-man/configuration"},
    "container": {"image": "container/layers", "envlists": {"path": "container/envs", "key": "list"},
                  "mountlists": {"path": "container/mounts", "key": "list"}},
    "routing/bgp/connection": {"instance": "routing/bgp/instance", "template": "routing/bgp/template",
                               "input-filter": {"path": "routing/filter/rule", "key": "chain"},
                               "output-filter": {"path": "routing/filter/rule", "key": "chain"}},
    "routing/ospf/area": {"instance": "routing/ospf/instance"},
    "routing/ospf/area/range": {"area": "routing/ospf/area"},
    "routing/ospf/interface-template": {"area": "routing/ospf/area"},
    "routing/ospf/static-neighbor": {"interface": "interface"},
    "routing/rip/static-neighbor": {"instance": "routing/rip/instance"},
    "routing/rip/interface-template": {"instance": "routing/rip/instance"},
    "ppp/secret": {"profile": "ppp/profile"},
    "port/remote-access": {"port": "port", "interface": "interface/wireguard"},
    "ip/socks/access": {"user": "ip/socks/users"},
    "ip/socksify": {"socks5-user": "ip/socks/users"},
    "tool/netwatch": {"up-script":"system/script","down-script":"system/script","test-script":"system/script",
                      "certificate":"certificate"},
    "special-login": {"port": "port"},
    "interface/sstp-server/server": {"default-profile": "ppp/profile", "certificate": "certificate", "ca-certificate": "certificate"},
    "interface/sstp-client": {"profile": "ppp/profile"},
    "interface/pppoe-server/server": {"default-profile": "ppp/profile"},
    "tool/traffic-generator/packet-template": {"port": "tool/traffic-generator/port"},
    "tool/traffic-generator/raw-packet-template": {"port": "tool/traffic-generator/port"},
    "tool/traffic-generator/stream": {"port": "tool/traffic-generator/port"},
    "interface/pptp-server/server": {"default-profile": "ppp/profile"},
    "interface/sstp-server": {"user": "ppp/secret"},
    "interface/pptp-server": {"user": "ppp/secret"},
    "interface/l2tp-server": {"user": "ppp/secret"},
    "interface/pppoe-server": {"user": "ppp/secret"},
    "queue/tree": {"parent": "queue/tree", "queue-type": {"path": "queue/type", "key": "type-name"}},
    "ipv6/dhcp-server": {"address-pool": "ipv6/pool", "prefix-pool": "ipv6/pool"},
    "system/logging": {"action": "system/logging/action"},
    "iot/mqtt/subscriptions": {"broker": "iot/mqtt/brokers"},
    "openflow/port": {"switch": "openflow/switch"},
    "dude/charts/chart-line": {"chart": "dude/charts/chart", "data-source": "dude/charts/data-source"},
    "dude/probes": {"data-source": "dude/charts/data-source"},
    "dude/network-maps/network-map-elements": {"network-map": "dude/network-maps/network-map"},
    "dude/network-maps/discoveries": {"network-map": "dude/network-maps/network-map"},
    "interface/wifi/security/multi-passphrase": {"security": "interface/wifi/security"},
    "interface/wireless/connect-list": {"security-profile": "interface/wireless/security-profiles"},
    "interface/dot1x/server": {"aaa": "interface/wifi/aaa"},
    "user-manager/user": {"group": "user-manager/user/group"},
    "user-manager": {"ttls-certificate":"certificate"},
    "tr069-client": {"client-certificate":"certificate"},
    "interface/macsec": {"profile": "interface/macsec/profile", "interface": "interface"},
    "interface/pppoe-client": {"interfaces": "interface", "profile": "ppp/profile"},
    "ip/port-mapping": {"interface": "interface"},
    "interface/lte": {"apn-profile": "interface/lte/apn"},
    "interface/lte/settings": {"apn-profile": "interface/lte/apn", "interface": "interface"},
    "interface/ethernet/switch/qos/qos-dscp-map": {"qos-group": "interface/ethernet/switch/qos/qos-groups"},
    "interface/ethernet/switch/acl/policer": {"color-map": "interface/ethernet/switch/qos/policer-qos-map"},
    "interface/ethernet/switch/fdb/reserved-fdb": {"qos-group": "interface/ethernet/switch/qos/qos-groups"},
    "tool/wol": {"interface": "interface"},
    "tool/e-mail": {"ca-certificate": "certificate", "vrf": "ip/vrf"},
    "user-manager/user-profile": {"user": "user-manager/user", "profile": "user-manager/profile"},
    "user-manager/profile-limitation": {"profile": "user-manager/profile", "limitation": "user-manager/limitation"},
    "ip/kid-control/device": {"user": "ip/kid-control"},
    "ip/dns/static": {"forward-to": "ip/dns/forwarders"},
    "file/sync": {"connection": "system/figman/connect"},
}
for _path in ("interface/wifi/configuration", "caps-man/configuration"):
    REFERENCES[_path].update({key: "interface/wifi/" + key for key in ("aaa", "steering", "interworking")})
REFERENCES["interface/wifi/network"] = REFERENCES["interface/wifi/configuration"]
CHOICES = {
    "user/skin": {"client": ["all","webfig","winbox"]},
    "user/aaa": {"default-group": ["read", "health"]},
    "interface/ppp-client": {"modem-init": ["ATE0","ATZ"], "dial-command": ["ATD","ATDT"]},
    "interface/ppp-server": {"modem-init": ["ATE0","ATZ"]},
    "interface/l2tp-client": {"allow": ["mschap2","chap","chap,mschap2"]},
    "system/ptp": {"transport": ["ipv4", "ipv6", "l2"], "delay-mode": ["e2e", "p2p"]},
    "caps-man/provisioning": {"action": ["create-enabled", "create-dynamic-enabled", "create-disabled", "none"]},
    "interface/wifi/provisioning": {"action": ["create-enabled", "create-dynamic-enabled", "create-disabled", "none"]},
    "interface/wifi/capsman/routeros": {"family":["wifi","wireless"]},
    "interface/wifi/capsman/routeros/cap": {"discovery":["address","dhcp","dns"]},
    "interface/wifi/capsman/routeros/ap": {"family":["wifi","wireless"]},
    "interface/vpls/bgp-vpls": {"bundle-mode":["access","aggregator"]},
    "tool/traffic-monitor": {"traffic":["received","transmitted"],"trigger":["above","below","always"],
                             "policy":["read","read,write"]},
    "mpls/traffic-eng/tunnel": {"role":["ingress","transit","egress"]},
    "mpls/traffic-eng/tunnel-path": {"topology-source":["manual","ospf"]},
    "system/routerboard/settings": {"cpu-mode":["regular","power-save"],"boot-protocol":["bootp","dhcp"],
                                     "enter-setup-on":["any-key","delete-key"]},
    "system/routerboard/peer/poe": {"poe-out":["off","auto-on"]},
    "system/routerboard/peer/switch-port": {"vlan-mode":["disabled","fallback","check","secure"],
                                            "vlan-header":["leave-as-is","always-strip","add-if-missing"]},
    "system/routerboard/peer/fans": {"fan-mode":["auto"],"fan-switch":["auto","on"]},
    "system/routerboard/peer/settings": {"cpu-mode":["regular","power-save"],"boot-protocol":["bootp","dhcp"],
                                          "enter-setup-on":["any-key","delete-key"]},
    "caps-man/security": {"authentication-types": ["wpa2-psk", "wpa3-psk", "wpa2-psk,wpa3-psk", "wpa2-eap"]},
    "mpls/mangle": {"chain": ["prerouting", "postrouting"], "exp": list(range(8)), "set-exp": list(range(8))},
    "system/routerboard/usb": {"power-control": ["auto", "on"]},
    "port": {"baud-rate": [1200,2400,4800,9600,19200,38400,57600,115200,230400,460800,921600],
             "data-bits": [5, 6, 7, 8], "parity": ["none", "odd", "even"], "stop-bits": [1, 2],
             "flow-control": ["none", "hardware", "software"]},
    "ip/neighbor/discovery-settings": {"mode": ["tx-and-rx", "rx-only", "tx-only"], "protocol": ["mndp"]},
    "interface/l2tp-ether": {"encapsulation": ["udp", "ip"]},
    "interface/ethernet": {"duplex": ["full", "half"], "wake-on-lan": ["disabled", "magic"],
                           "fec-mode": ["auto", "off", "rs", "baser", "llrs"],
                           "rx-flow-control": ["off", "on"], "tx-flow-control": ["off", "on"]},
    "interface/ethernet/switch/acl": {"mac-protocol": ["ip", "ipv6", "arp"],
                                      "ip-protocol": ["tcp", "udp", "icmp", "ipv6-icmp"],
                                      "action": ["accept", "drop", "trap", "police", "goto"]},
    "interface/ethernet/switch/rule": {"mac-protocol": ["ip", "ipv6", "arp"], "action": ["accept", "drop"]},
    "interface/ethernet/switch/qos/port": {"trust-l2":["ignore","trust","keep"], "trust-l3":["ignore","trust","keep"]},
    "interface/ethernet/switch/qos/tx-queue": {"schedule":["strict-priority","low-priority-group","high-priority-group"]},
    "ip/hotspot/ip-binding": {"type": ["blocked", "bypassed"]},
    "interface/dot1x/client": {"eap-methods": ["eap-tls", "eap-peap", "eap-ttls"]},
    "interface/wifi/security": {"authentication-types": ["wpa2-psk", "wpa3-psk", "wpa2-psk,wpa3-psk", "wpa2-eap"],
                                "eap-methods": ["eap-tls", "eap-peap", "eap-ttls"]},
    "interface/wireless/security-profiles": {"authentication-types": ["wpa2-psk", "wpa3-psk", "wpa2-psk,wpa3-psk", "wpa2-eap"],
                                             "eap-methods": ["eap-tls", "eap-peap", "eap-ttls"]},
    "ipv6/dhcp-client": {"request": ["info", "address", "prefix", "address,prefix"]},
    "snmp/community": {"security": ["none", "private"]},
    "system/logging/action": {"type": ["memory", "remote"]},
    "system/gps": {"coordinate-format": ["dd","ddmm","dm","dms"]},
    "system/ups": {"alarm-setting":["immediate","delayed","low-battery","none"]},
    "user-manager/user/group": {"outer-auths":["pap","chap","pap,chap","eap-ttls","pap,eap-ttls","chap,eap-ttls","pap,chap,eap-ttls"],
                                "inner-auths":["pap","chap","pap,chap"]},
    "container/mounts":{"mode":["rw","ro"]},
    "openflow/switch":{"version":["1.3","1.4","1.5"]},
    "user-manager/attribute":{"value-type":["string","integer","ipaddr"],"packet-types":["Access-Accept"]},
    "routing/ospf/instance": {"version": [2, 3]},
    "routing/ospf/area": {"type": ["default", "stub", "nssa"]},
    "routing/rip/instance": {"afi": ["ipv4", "ipv6"]},
    "queue/type": {"kind": ["pfifo", "sfq", "fq-codel"]},
    "iot/mqtt/brokers": {"qos": [0, 1, 2], "will-message-qos": [0, 1, 2]},
    "iot/mqtt/subscriptions": {"qos": [0, 1, 2]},
    "dude/probes": {"condition": ["above", "below"]},
    "ip/port-mapping": {"protocol": ["tcp", "udp"]},
    "ip/upnp/interfaces": {"type": ["internal", "external"]},
    "ip/nat-pmp/interfaces": {"type": ["internal", "external"]},
    "tool/e-mail": {"tls": ["yes", "start-tls"], "certificate-verification": ["yes without crl", "yes"]},
    "system/figman/accept": {"action": ["read", "backup", "sync-read", "sync-write"]},
    "tool/bandwidth-test": {"direction": ["both", "transmit", "receive"]},
    "ip/traffic-flow": {"tracking-level": ["full", "proto", "ip"]},
    "port/remote-access": {"protocol": ["rfc2217", "raw"]},
    "ip/socks": {"authentication-method": ["password"], "version": ["5"], "vrf": ["main"]},
    "ip/socks/access": {"action": ["allow", "deny"]},
    "iot/bluetooth/scanners": {"filter-duplicates": ["off", "keep-newest", "keep-oldest", "keep-unique", "recent"]},
    "interface/macsec": {"hardware-offload": ["off", "phy", "mac"]},
    "interface/macsec/profile": {"cipher": ["gcm-aes-128", "gcm-aes-256"]},
    "system/keymat-provider": {"type": ["qkd"], "hkdf-hash": ["none", "sha256", "sha384", "sha512"]},
    "tool/sniffer": {"direction": ["any", "rx", "tx"], "filter-operation": ["and", "or"]},
    "certificate": {"usage": ["tls-server", "tls-client","scep-ca"]},
    "certificate/crl": {"reason": ["key-compromise","superseded","cessation-of-operation","affiliation-changed"]},
    "dude/network-maps/discoveries": {"mode": ["passive","leases","combined"]},
    "dude/links/link-type": {"style":["solid","dashed","dotted"]},
    "dude/snmp-profiles": {"version":["2c","3"]},
    "ip/traffic-flow/target": {"version": ["1", "5", "9", "ipfix", "10"]},
    "ip/dns/static": {"type": ["A", "AAAA", "FWD"]},
    "tool/netwatch": {"script-policy":["read","read,write"],
                      "type": ["simple", "icmp", "tcp-conn", "http-get", "https-get", "dns"],
                      "record-type": ["A", "AAAA", "NS", "MX"]},
    "lcd": {"color-scheme": ["dark", "light"]},
    "ipv6/nd/settings": {"ra-ignored-options": ["none", "mtu", "dns", "dns,mtu"]},
    "interface/lte/apn": {"ip-type": ["ipv4", "ipv6", "ipv4v6"], "authentication": ["none","pap","chap","mschapv2"]},
    "ip/ipsec/key": {"algorithm": ["ecdsa-p256", "ecdsa-p384", "rsa"]},
    "certificate/settings": {"crl-store": ["system", "ram"], "builtin-trust-store-group": ["default", "all", "custom", "untrusted"]},
    "certificate/scep-ra": {"fingerprint-algorithm": ["sha256", "sha384", "sha512"]},
    "ip/cloud/back-to-home-user": {"file-access-mode": ["none", "read", "read-write"]},
    "interface/ovpn-client": {"protocol": ["udp", "tcp"], "mode": ["ip", "ethernet"],
                              "cipher": ["aes256-gcm", "aes128-gcm", "aes192-gcm", "chacha20-poly1305"],
                              "auth": ["sha256", "sha384", "sha512"], "tls-version": ["any", "only-1.2", "only-1.3"]},
    "interface/ovpn-server/server": {"protocol": ["udp", "tcp"], "mode": ["ip", "ethernet"],
                                     "cipher": ["aes256-gcm", "aes128-gcm", "aes192-gcm", "chacha20-poly1305"],
                                     "user-authentication-method": ["certificate", "pap"],
                                     "tls-version": ["any", "only-1.2", "only-1.3"],
                                     "authentication": ["sha256", "sha384", "sha512"],
                                     "redirect-gateway": ["disabled", "def1", "ipv6", "both"]},
    "interface/ethernet/switch/fdb/reserved-fdb": {"action": ["mark", "drop"]},
    "interface/ethernet/switch/acl/policer": {"yellow-action": ["pass", "mark", "drop"], "red-action": ["pass", "mark", "drop"]},
    "interface/ethernet/switch/vlan/protocol-based-vlan": {"protocol": ["ip", "ipv6", "arp"]},
}
JOBS = {
    "system/script/job": ("remove", "!script !owner !started !policy !status !background !depth"),
    "system/script/environment": ("remove", "!name !type !value !user"),
}
SINGLE = {"system/identity", "system/clock", "system/resource", "ip/dns", "system/package/update",
          "ip/dhcp-server/config"}
# Public action schemas. Never expose destructive shell maintenance via a
# generated action. Local-console-only operations retain their own handlers.
LOCAL = {
    "password", "user/password", "system/reboot", "system/shutdown", "system/reset-configuration",
    "tool/telnet", "terminal", "system/package/source", "system/package/mirror",
    "system/package/local-update", "system/license",
}
ACRONYMS = {x.lower(): x for x in "IP IPv6 IPv4 MAC DNS DHCP VRF NTP MTU ID CPU NAT BGP TCP UDP VLAN ARP VPN IRQ PPP LDP AAA MPLS SNMP TLS USB LTE VRRP RPS SSH DHCPv6 MACsec SSID RADIUS".split()}


def caption(key):
    return " ".join(ACRONYMS.get(part, part.capitalize()) for part in key.replace("_", "-").split("-"))


def fields(spec):
    result = []
    for token in spec.split():
        key = token.lstrip("!?*#+~")
        flags = token[:len(token)-len(key)]
        entry = {"key": key, "label": caption(key), "ro": "!" in flags,
                 "type": "bool" if "?" in flags else "number" if "#" in flags else
                         "multilinestring" if "~" in flags else "string"}
        if "*" in flags:
            entry["required"] = True
        if "+" in flags:
            entry["addOnly"] = True
        result.append(entry)
    return result


@lru_cache(maxsize=1)
def registry():
    import openros_runtime as runtime
    bindings = {**NATIVE, **FILES, **PACKAGE_VIEWS, **CATALOG_VIEW, **JOBS, **runtime.SCHEMAS}
    result = {}
    for group, menu, priority, icon, tabs in json.loads(CATALOG.read_text()):
        if any(t[1] == "interface/vpls" for t in tabs):
            tabs.append(["LDP VPLS", "interface/vpls/ldp", "routeros", "table", "", {}, []])
        if any(t[1] == "interface/ethernet/switch" for t in tabs):
            tabs.append(["Port Mirroring", "interface/ethernet/switch/mirror", "routeros", "table", "", {}, []])
            tabs.extend([[title,"interface/ethernet/switch/devlink/"+suffix,"routeros","table","",{},[]]
                         for title,suffix in (("ASIC Traps","trap"),("Trap Groups","group"),("Trap Policers","policer"),
                                              ("Buffer Pools","pool"),("Port Buffers","port-pool"),("Class Buffers","tc-bind"))])
        if any(t[1] == "interface/ethernet/switch/qos/port" for t in tabs):
            tabs.append(["Local DCB", "interface/ethernet/switch/qos/dcb", "routeros", "table", "", {}, []])
        if any(t[1] == "interface/vpls/bgp-vpls" for t in tabs):
            tabs.extend([[title,"interface/vpls/bgp-vpls/"+suffix,"routeros","table","",{},[]]
                         for title,suffix in (("BGP Peers","peer"),("BGP Routes","route"),("LACP Members","lag"))])
        if any(t[1] == "mpls/traffic-eng/tunnel" for t in tabs):
            tabs.append(["CSPF Topology", "mpls/traffic-eng/topology", "routeros", "table", "", {}, []])
            tabs.append(["OSPF TE Links", "mpls/traffic-eng/ospf", "routeros", "view", "", {}, []])
        if any(t[1] == "interface/wifi/capsman" for t in tabs):
            tabs.extend([[title,"interface/wifi/capsman/routeros"+suffix,"routeros","table","",{},[]]
                         for title,suffix in (("RouterOS Controllers",""),("RouterOS CAPs","/remote-cap"),
                                              ("RouterOS Radios","/radio"),("RouterOS Provisioning","/provisioning"),
                                              ("Managed Interfaces","/interface"),("Managed Stations","/registration-table"),
                                              ("CAP Enrollment","/cap"),("RouterOS APs","/ap"),
                                              ("RouterOS AP Stations","/ap/registration-table"))])
        if any(t[1] == "system/routerboard" for t in tabs):
            tabs.extend([[title,"system/routerboard/peer"+suffix,"routeros","table","",{},[]]
                         for title,suffix in (("Remote Boards",""),("Remote Settings","/settings"),
                                              ("Remote PoE","/poe"),("Remote Health","/health"),
                                              ("Remote Fans","/fans"),("Remote Switches","/switch"),
                                              ("Remote ASIC Rules","/switch-rule"),("Remote Isolation","/port-isolation"),
                                              ("Remote Switch Ports","/switch-port"),("Remote L3HW","/l3hw-settings"))])
        if any(t[1] == "system/about" for t in tabs):
            tabs.append(["Section Coverage", "system/sections", "routeros", "view", "", {}, []])
            tabs.append(["Previous Drafts", "system/sections/drafts", "routeros", "view", "", {}, []])
        if any(t[1] == "disk" for t in tabs):
            tabs.extend([[name, "disk/" + name.lower(), "rose-storage", "view", "", {}, []]
                         for name in ("RAID", "NVMe", "Mounts")])
            tabs.append(["RAID Members", "disk/raid/member", "rose-storage", "view", "", {}, []])
            tabs.append(["Partitions", "disk/partition", "routeros", "view", "", {}, []])
        if any(t[1] == "disk/btrfs" for t in tabs):
            tabs.append(["Devices", "disk/btrfs/device", "routeros", "view", "", {}, []])
        if any(t[1] == "ip/dhcp-server" for t in tabs):
            tabs.append(["DHCP Setup", "ip/dhcp-server/setup", "routeros", "table", "", {}, []])
        if any(t[1] == "system/resource" for t in tabs):
            tabs.extend([[name, "system/resource/" + name.lower(), "routeros", "view", "", {}, []]
                         for name in ("PCI", "USB")])
        if any(t[1] == "system/package" for t in tabs):
            tabs.extend([[name, "system/package/" + name.lower(), "routeros", "view", "", {}, []]
                         for name in ("Bundles", "Components")])
        if any(t[1].startswith("routing/rip/") for t in tabs):
            tabs.append(["Routes", "routing/rip/route", "routeros", "view", "", {}, []])
        if any(t[1] == "routing/settings" for t in tabs):
            tabs.append(["FRR", "routing/frr", "routeros", "view", "", {}, []])
        if any(t[1] == "dude/charts/chart" for t in tabs):
            tabs.append(["History", "dude/charts/history", "dude", "view", "", {}, []])
        if any(t[1] == "system/ups" for t in tabs):
            tabs = [[t[0], t[1], "ups", *t[3:]] if t[1] in ("system/ups", "system/ups/usb-port")
                    else t for t in tabs]
        for tab, path, pkg, kind, spec, panes, operations, *metadata in tabs:
            if path in result:
                continue
            page = {"path": path, "group": group, "menu": menu, "tab": tab,
                    "priority": priority, "icon": icon, "package": pkg, "panes": panes,
                    "sourceActions": operations, "sourceFields": [f["key"] for f in fields(spec)]}
            if metadata:
                page["_wire"] = metadata[0]
            page["module"] = metadata[1] if len(metadata) > 1 else "openros"
            single = kind in ("info", "settings")
            if path in bindings:
                if path not in runtime.PERSIST and kind in ("settings", "table"):
                    _PREVIOUS[path] = {"fields": fields(spec), "single": single}
                verbs, spec = bindings[path]
                actions = ["print", *verbs.split()]
                single = path in SINGLE or path in runtime.SINGLE
                page["status"] = "managed" if verbs else "read-only"
                if path in runtime.HINTS:
                    page["hint"] = runtime.HINTS[path]
                if path == "system/sup-output":
                    page["hint"] = "Creates a sanitized OpenROS support report in JSON format."
                if path == "system/sections/drafts":
                    page["hint"] = "Settings saved before a provider was implemented. These records are never applied."
                if path == "ip/dhcp-server/setup":
                    page["hint"] = ("Create a pool, network and server together on a LAN with an existing static "
                                    "IPv4 address. Supply a start-end range. The server starts disabled by default.")
                if path == "ip/dhcp-client":
                    page["hint"] = "Use broadcast mode both or always. Peer DNS is opt-in. Peer NTP servers are reported only."
                if path == "ip/dhcp-server/config":
                    page["hint"] = "Save current IPv4 leases to the persistent data disk. Choose never or an interval from 1m to 1d."
                if path == "system/package":
                    page["hint"] = "Changes to bundled OpenROS components take effect after reboot."
            elif path not in LOCAL and kind in ("table", "settings") and any(
                    not f["ro"] for f in fields(spec)):
                actions = ["print", "set"] if single else ["print", "add", "set", "remove"]
                if not single and "?disabled" in spec.split():
                    actions += ["enable", "disable"]
                page["status"] = "configuration-only"
                page["hint"] = "Saved as an OpenROS configuration draft. No service applies these settings."
                spec = "!application " + spec
            else:
                actions = []
                page["status"] = "unavailable"
                page["hint"] = ("Use the local administration console for this operation."
                                if path in LOCAL else "This provider is unavailable in OpenROS.")
                spec = "!status !reason"
                single = True
            page.update(single=single, actions=actions, fields=fields(spec))
            private = runtime.SECRET_FIELDS.get(path, ())
            for entry in page["fields"]:
                key = entry["key"]
                if not entry["ro"] and page["status"] == "managed":
                    if key in REFERENCES.get(path, {}):
                        entry["reference"] = REFERENCES[path][key]
                    elif key in ("upstream-interface", "downstream-interface"):
                        entry["reference"] = "interface"
                    elif key == "server" and path.startswith("ip/hotspot/"):
                        entry["reference"] = "ip/hotspot"
                    if key in CHOICES.get(path, {}):
                        entry["choices"] = CHOICES[path][key]
                if entry["key"] in private:
                    entry["secret"] = True
                if path == "iot/mqtt/brokers" and entry["key"] in runtime.mqtt.ACTION_FIELDS:
                    entry["actionOnly"] = "publish"
                if path == "tool/sms" and entry["key"] in ("phone", "message", "accept-charges"):
                    entry["actionOnly"] = "send"
                if path == "tool/e-mail" and entry["key"] in ("subject","body"):
                    entry["actionOnly"] = "send-email"
                if path == "interface/lte/esim" and entry["key"] in ("activation-code", "expected-eid", "accept-charges"):
                    entry["actionOnly"] = "provision"
                if path in ("partition", "system/figman/store") and entry["key"] == "destination":
                    entry["actionOnly"] = "copy-to"
                if path == "file/cloud-backup" and entry["key"] == "secret-download-key":
                    entry.update(secret=True,actionOnly="download")
                if path=="certificate/crl" and key in ("serial-number","reason","days-valid"):
                    entry["actionOnly"] = "generate" if key=="days-valid" else "revoke"
                if path=="system/figman/generate-id" and key=="days-valid":
                    entry["actionOnly"] = "generate-id"
                if path=="ip/cloud/back-to-home-file" and key=="expected-sha256":
                    entry["actionOnly"] = "accept-upload"
            if path == "ip/dhcp-server/lease":
                page["columns"] = ("address mac-address client-id server active-address active-mac-address "
                                   "active-client-id active-host-name active-class-id active-server expires-after status").split()
            result[path] = page
    return result


def sections(client="all"):
    from openros_presentation import preferences
    omitted, compact = preferences(client)
    if client=="webfig":
        import openros_apps as apps
        if apps.DB.path.exists() and not apps.DB.load()[apps.SETTINGS][0].get("show-in-webfig",True):
            omitted.update((apps.APP,apps.NETWORK))
    inactive = {r["source-package"] for r in packages.rows() if r["disabled"] and not r["required"]}
    pages = []
    for spec in registry().values():
        page = {k: v for k, v in spec.items() if not k.startswith("_")}
        if page["path"] in omitted:
            page["hiddenInMenu"] = True
        if compact:
            page["compact"] = True
        if page["package"] in inactive:
            page.update(status="unavailable", hint="Package inactive. See System → Packages.", actions=[])
        pages.append(page)
    return pages


def inventory():
    keys = ("group", "menu", "tab", "path", "package", "module", "status", "actions", "hint")
    result = []
    for page in sections():
        row = {k: page.get(k, "") for k in keys}
        bound = page["status"] in ("managed", "read-only")
        exposed = {f["key"] for f in page["fields"]} if bound else set()
        row["unbound-fields"] = ", ".join(k for k in page["sourceFields"] if k not in exposed)
        row["unbound-actions"] = ", ".join(k for k in page["sourceActions"]
                                          if not bound or k.lower().replace(" ", "-") not in page["actions"])
        result.append(row)
    return result


def require(path):
    p = registry().get(path)
    if not p:
        raise ValueError("Unknown section")
    if p["package"] != "routeros":
        packages.require(p["package"])
    return p


def _validate(page, values, *, creating=False):
    options = {f["key"]: f for f in page["fields"] if not f["ro"]}
    if set(values) - options.keys():
        raise ValueError("Unknown or read-only setting")
    if creating and any(f.get("required") and values.get(k) in ("", None) for k, f in options.items()):
        raise ValueError("Required value missing")
    clean = {}
    for key, val in values.items():
        field = options[key]
        if not isinstance(val, (str, int, bool)):
            raise ValueError("Expected a scalar")
        val = str(val)
        if len(val.encode()) > (32768 if field["type"] == "multilinestring" else 1024):
            raise ValueError("Property too long")
        if any(not c.isprintable() and not (field["type"] == "multilinestring" and c in "\r\n\t") for c in val):
            raise ValueError("Invalid character")
        if field["type"] == "bool":
            if val.lower() not in BOOL:
                raise ValueError("Expected yes or no")
            val = BOOL[val.lower()]
        elif field["type"] == "number":
            if not re.fullmatch("[0-9]{1,10}", val) or int(val) > 0xffffffff:
                raise ValueError("Expected unsigned number")
            val = int(val)
        clean[key] = val
    return clean


def validate_settings(data):
    if not isinstance(data, dict) or set(data) != {"schema", "tables"} or data["schema"] != 1:
        raise ValueError("Invalid OpenROS section settings")
    if not isinstance(data["tables"], dict) or len(json.dumps(data).encode()) > MAX_BYTES:
        raise ValueError("Section settings exceed limits")
    import openros_runtime as runtime
    for path, rows in data["tables"].items():
        p = registry().get(path)
        if path in _PREVIOUS:
            p = dict(_PREVIOUS[path], status="configuration-only")
        if not p or (p["status"] != "configuration-only" and path not in runtime.PERSIST):
            raise ValueError("Unexpected section in backup")
        if not isinstance(rows, list) or len(rows) > (1 if p["single"] else 512):
            raise ValueError("Invalid section length")
        ids = set()
        for row in rows:
            if not isinstance(row, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(row.get(".id", ""))):
                raise ValueError("Invalid section object")
            if row[".id"] in ids:
                raise ValueError("Duplicate section object")
            ids.add(row[".id"])
            _validate(p, {k: v for k, v in row.items() if k != ".id"}, creating=True)
    runtime.validate(data["tables"])


def _load():
    if not STORE.exists():
        return {"schema": 1, "tables": {}}
    data = json.loads(STORE.read_text())
    validate_settings(data)
    return data


@contextmanager
def _exclusive():
    with Path("/run/openros-sections.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _stored(path, page, verb, attrs):
    import openros_runtime as runtime
    with _exclusive():
        state = _load()
        rows = state["tables"].setdefault(path, [])
        attrs = attrs.copy()
        ref = attrs.pop(".id", "")
        before = next((r for r in rows if r[".id"] == ref), None)
        if page["single"] and rows:
            before = rows[0]
        if before is None and verb != "add" and not (page["single"] and verb == "set"):
            raise ValueError("Entry missing")
        if verb == "add" and ref:
            raise ValueError("Unexpected object selector")
        if verb in ("remove", "enable", "disable") and attrs:
            raise ValueError("Unexpected properties")
        if verb in ("enable", "disable"):
            attrs = {"disabled": verb == "disable"}
        if verb == "remove":
            rows.remove(before)
            after = None
        else:
            if not attrs:
                raise ValueError("No changes")
            after = {**(before or {}), **_validate(page, attrs, creating=before is None)}
            if before:
                rows[rows.index(before)] = after
            else:
                after[".id"] = "*" + secrets.token_hex(4).upper()
                rows.append(after)
            if any(row is not after and after.get("name") and row.get("name") == after["name"] for row in rows):
                raise ValueError("Duplicate name")
        validate_settings(state)
        if path in runtime.PERSIST:
            sysctl_snapshot = runtime.apply(path, before, after, state["tables"])
        try:
            atomic(STORE, json.dumps(state, sort_keys=True) + "\n")
        except OSError:
            if path in runtime.SYSCTLS:
                for file, value in reversed(sysctl_snapshot.items()):
                    file.write_text(value + "\n")
            elif path in runtime.PERSIST:
                runtime.apply(path, after, before, state["tables"])
            raise
        return after or {}


def _review_values(path, row):
    # Older drafts may contain fields that have since become credentials.
    # Export only narrowly typed, non-executable hints. A page gaining a
    # new field must never implicitly opt its old contents into this view.
    page = registry()[path]
    if page["single"] or not {"add", "disable", "enable"}.issubset(page["actions"]):
        return ""
    allowed = {"name", "interface", "bridge", "switch", "profile", "server", "protocol",
               "port", "address", "ip-address", "mac-address", "vlan-id", "max-mtu", "max-mru",
               "src-address", "dst-address", "to-address", "to-port", "customer-vid", "service-vid",
               "new-customer-vid", "priority", "mtu", "band", "frequency", "type", "channel"}
    keys = {f["key"] for f in page["fields"] if not f["ro"] and not f.get("secret") and not f.get("actionOnly")}
    if "disabled" not in keys:
        return ""
    values = {}
    for key in sorted(allowed & keys & row.keys()):
        value = row[key]
        if type(value) not in (str, int) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./:-]{0,62}", str(value)):
            continue
        try:
            values.update(_validate(page, {key: value}))
        except ValueError:
            continue
    return json.dumps(values, separators=(",", ":")) if values else ""


def _previous(state):
    import hashlib
    from openros_runtime import SECRET_FIELDS
    for path, rows in state["tables"].items():
        if path not in _PREVIOUS:
            continue
        for row in rows:
            token = hashlib.sha256((path + row[".id"]).encode()).hexdigest()[:12].upper()
            # The original draft may predate a provider's secret designations.
            keys = [key for key in row if key != ".id" and key not in SECRET_FIELDS.get(path, ())]
            yield {".id": "*" + token, "path": path, "record": row[".id"], "status": "Inactive draft",
                   "settings": ", ".join(sorted(keys)), "review": _review_values(path, row)}


def read(path):
    import openros_runtime as runtime
    p = require(path)
    if path == "system/sections/drafts":
        return list(_previous(_load()))
    if path in CATALOG_VIEW:
        return inventory()
    if path in FILES:
        import openros_files
        return openros_files.read(path)
    if path in PACKAGE_VIEWS:
        return packages.command([path.rsplit("/", 1)[1], "print"])
    if path in JOBS:
        from openros_scripts import jobs, environment
        return (jobs if path.endswith("/job") else environment)(["print"])
    if path in runtime.SCHEMAS:
        rows = runtime.read(path, _load()["tables"] if path in runtime.PERSIST else {})
        if path in runtime.SECRET_FIELDS:
            return [{k:v for k,v in r.items() if k not in runtime.SECRET_FIELDS[path]} for r in rows]
        return rows
    if p["status"] == "configuration-only":
        rows = _load()["tables"].get(path, [])
        return [dict(row, application="Configuration only") for row in rows or ([{}] if p["single"] else [])]
    return [{"status": "Unavailable", "reason": p.get("hint", "No provider")}]


def change(path, verb, attrs):
    result = _change(path, verb, attrs)
    if verb != "get-contents":
        from openros_admin import record
        record(path, verb, "management")
    return result


def _change(path, verb, attrs):
    import openros_runtime as runtime
    from openros_safemode import guard
    page = require(path)
    if verb not in page["actions"] or verb == "print":
        raise ValueError("Operation unavailable for this section")
    operation = [*path.split("/"), verb]
    if path == "interface/ethernet" and verb == "set" and attrs.keys() - {".id", "mtu", "disabled"}:
        # The Safe Mode network snapshot covers MTU and state only.
        operation = ["hardware", "set"]
    with guard(operation):
        if path == "system/sections/drafts":
            with _exclusive():
                state = _load()
                old = next((r for r in _previous(state) if r[".id"] == attrs.get(".id")), None)
                if not old or set(attrs) != {".id"} or verb != "remove":
                    raise ValueError("Select one previous draft")
                rows = state["tables"][old["path"]]
                rows[:] = [r for r in rows if r[".id"] != old["record"]]
                if not rows:
                    del state["tables"][old["path"]]
                atomic(STORE, json.dumps(state, sort_keys=True) + "\n")
                return {".id": old[".id"], "removed": True}
        if path in FILES:
            import openros_files
            return openros_files.change(path, "get" if verb == "get-contents" else verb, attrs)
        if path in JOBS:
            from openros_scripts import jobs, environment
            if verb != "remove" or set(attrs) != {".id"}:
                raise ValueError("Select one script job or environment entry")
            fn = jobs if path.endswith("/job") else environment
            return fn(["remove", attrs[".id"]]) or {".id": attrs[".id"], "removed": True}
        if path == "system/package":
            if set(attrs) not in ({".id"}, {"name"}):
                raise ValueError("Select one package")
            return packages.command([verb, next(iter(attrs.values()))])
        if page["status"] == "configuration-only" or path in runtime.PERSIST:
            return _stored(path, page, verb, attrs)
        if path in runtime.SCHEMAS:
            if verb == "move":
                if set(attrs) != {".id", "destination"}:
                    raise ValueError("Select a rule and a destination or end")
                return runtime.change(path, verb, attrs)
            clean = _validate(page, {k: v for k, v in attrs.items() if k != ".id"}, creating=verb == "add")
            if ".id" in attrs:
                clean[".id"] = attrs[".id"]
            result = runtime.change(path, verb, clean)
            if path in runtime.SECRET_FIELDS and isinstance(result, dict):
                result = {k:v for k,v in result.items() if k not in runtime.SECRET_FIELDS[path]}
            return result
        raise ValueError("Unsupported section")


def boot():
    import openros_runtime as runtime
    with _exclusive():
        runtime.boot(_load()["tables"])


def remember_native(args):
    """Match only known menu names and operations. Omit free-form arguments."""
    for length in range(min(6, len(args) - 1), 0, -1):
        path = "/".join(args[:length])
        if path not in NATIVE:
            continue
        verb = args[length]
        if verb in NATIVE[path][0].split() and verb not in ("check-status", "run"):
            from openros_admin import record
            record(path, verb, "console")
        break


def dispatch(raw):
    """Claim only a complete registered path. Preserve native CLI handlers."""
    if not raw:
        return False
    args = [a for a in raw if a not in ("--json", "--as-value")]
    if args[:3] == ["interface", "bonding", "monitor-slaves"]:
        from openros_switching import monitor
        print(json.dumps(monitor(args[3:])))
        return True
    if args[:2] == ["system", "sections"] and args[2:3] != ["drafts"]:
        if args[2:] and args[2] != "print":
            raise ValueError("Expected system sections print")
        from openros_script_commands import command
        print(json.dumps(command(["system", "sections", "print", *args[3:]], write=False), default=str))
        return True
    for n in range(min(len(args), 7), 0, -1):
        path = "/".join(args[:n])
        if path in registry():
            break
    else:
        return False
    p = registry()[path]
    if path == "system/clock" and args[n:] in ([], ["print"]):
        return False
    if path in NATIVE or path in LOCAL or not p["actions"]:
        return False
    if any("/" in s or " " in s for s in args[:n]):
        raise ValueError("Invalid section path")
    tail = args[n:]
    verb = tail.pop(0) if tail else "print"
    if path == "interface/pppoe-client" and verb == "remove" and len(tail) == 1 and "=" not in tail[0]:
        from openros_access import clients
        if any(item["interface"] == tail[0] for item in clients()):
            return False
    if path == "certificate" and verb == "add" and tail and "=" not in tail[0]:
        tail[0] = "name=" + tail[0]
    if path == "certificate" and verb == "add":
        tail = ["days-valid=" + a[5:] if a.startswith("days=") else a for a in tail]
    # These paths have pre-existing local forms with positional arguments.
    if ((path in ("interface/bonding", "interface/macvlan", "interface/veth", "ip/vrf",
                  "queue/simple") and verb in ("add", "remove", "set", "enable", "disable")
         and not any(t.startswith(("*", ".id=", "numbers=")) for t in tail) and
         not (path == "queue/simple" and verb in ("set", "remove"))) or
            (path == "system/note" and verb in ("set", "clear") and not any(t.startswith("note=") for t in tail))):
        return False
    if verb in ("print", "get", "find") and "print" in p["actions"]:
        from openros_script_commands import project
        # Keep the provider's original print representation. Resolve generated
        # selectors only for queries that require the management ID mapping.
        if verb == "print" and not any(s.startswith("from=") or ".id" in s for s in tail):
            rows = read(path)
        else:
            from openros_management import rows_for
            rows = rows_for(path)
        result = project(rows, verb, tail, single=p["single"])
        print(json.dumps(result, default=str))
        return True
    if verb not in p["actions"]:
        return False
    attrs = {}
    for token in tail:
        k, eq, value = token.partition("=")
        if not eq:
            k, value = ".id", k
        if k == "numbers":
            k = ".id"
        if k in attrs:
            raise ValueError("Duplicate attribute")
        attrs[k] = value
    if path == "interface/ethernet" and "name" in attrs and ".id" not in attrs:
        attrs[".id"] = attrs.pop("name")
    # Accept a prompt marker only. Subscriber credentials must stay out of
    # argv, script files, shell history, process lists and diagnostic output.
    for field in p["fields"]:
        key = field["key"]
        if not field.get("secret"):
            continue
        if key in attrs and attrs[key] != "?":
            raise ValueError("Omit credentials on add or use " + key + "=? to prompt")
        if key in attrs or (verb == "add" and field.get("required")):
            import sys
            import getpass
            if not sys.stdin.isatty():
                raise ValueError("Use the console prompt or an encrypted management session")
            attrs[key] = getpass.getpass(field["label"] + ": ")
    if ".id" in attrs and not attrs[".id"].startswith("*"):
        from openros_management import rows_for
        rows = rows_for(path)
        ref = attrs[".id"]
        if ref.isdecimal() and int(ref) < len(rows):
            attrs[".id"] = rows[int(ref)][".id"]
        else:
            matches = [r[".id"] for r in rows if r.get("name") == ref]
            if len(matches) != 1:
                raise ValueError("Select one entry")
            attrs[".id"] = matches[0]
    print(json.dumps(change(path, verb, attrs), default=str))
    return True
