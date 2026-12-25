# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Fixed service entry points for optional boot replay and offline backup validation."""
import importlib
import sys
import openros_packages as packages

# Names and code locations never come from a restored data disk.
PROVIDERS = {
    "openros/hotspot.json": ("openros_hotspot", None),
    "openros/dhcp-edge.json": ("openros_dhcp_edge", None),
    "openros/redundancy.json": ("openros_redundancy", None),
    "openros/cwmp.json": ("openros_cwmp", "tr069-client"),
    "openros/qos.json": ("openros_qos", None),
    "openros/mqtt.json": ("openros_mqtt", "iot"),
    "openros/containers.json": ("openros_containers", "container"),
    "openros/snmp.json": ("openros_snmp", None),
    "openros/logging.json": ("openros_logging", None),
    "openros/peripherals.json": ("openros_peripherals", None),
    "openros/dude.json": ("openros_dude", "dude"),
    "openros/pppoe.json": ("openros_pppoe", None),
    "openros/eoip.json": ("openros_eoip", None),
    "openros/mpls.json": ("openros_mpls", None),
    "openros/mpls-mangle.json": ("openros_mpls_mangle", None),
    "openros/hardware.json": ("openros_hardware", None),
    "openros/switch-chip.json": ("openros_switch_chip", None),
    "openros/switch-dcb.json": ("openros_switch_dcb", None),
    "openros/switch-mirror.json": ("openros_switch_mirror", None),
    "openros/discovery.json": ("openros_discovery", None),
    "openros/capsman.json": ("openros_capsman", None),
    "openros/disks.json": ("openros_disks", None),
    "openros/l2tp.json": ("openros_l2tp", None),
    "openros/ptp.json": ("openros_ptp", None),
    "openros/rsvp.json": ("openros_rsvp", None),
    "openros/capsman-routeros.json": ("openros_capsman_routeros", None),
    "openros/board-peer.json": ("openros_board_peer", None),
    "openros/bgp-vpls.json": ("openros_mpls_vpls_bgp", None),
    "openros/capsman-enrollment.json": ("openros_capsman_enrollment", None),
    "openros/capsman-ap.json": ("openros_capsman_ap", None),
    "openros/script-events.json": ("openros_script_events", None),
    "openros/observer.json": ("openros_observer", None),
    "openros/iot.json": ("openros_iot", "iot"),
    "openros/lines.json": ("openros_lines", None),
    "openros/apps.json": ("openros_apps", "container"),
    "openros/exchange.json": ("openros_exchange", None),
    "openros/fabric.json": ("openros_fabric", None),
    "openros/shares.json": ("openros_shares", None),
    "openros/display.json": ("openros_display", None),
    "openros/reverse.json": ("openros_reverse", None),
    "openros/ovpn.json": ("openros_ovpn", None),
    "openros/crl.json": ("openros_crl", None),
    "openros/mail.json": ("openros_mail", None),
    "openros/figman.json": ("openros_figman", None),
    "openros/presentation.json": ("openros_presentation", None),
    "openros/link-measure.json": ("openros_link_measure", None),
    "openros/scep.json": ("openros_scep", None),
    "openros/routing-sstp.json": ("openros_routing_sstp", None),
    "openros/home.json": ("openros_home", None),
    "openros/fans.json": ("openros_fans", None),
    "openros/webcache.json": ("openros_webcache", None),
    "openros/webproxy.json": ("openros_webproxy", None),
    "openros/routing-switch.json": ("openros_routing_switch", None),
    "openros/routing-l2tp.json": ("openros_routing_l2tp", None),
    "openros/iot-lora.json": ("openros_iot_lora", "iot"),
    "openros/iot-wiliot.json": ("openros_iot_wiliot", "iot"),
    "openros/apptraffic.json": ("openros_apptraffic", None),
    "openros/media.json": ("openros_media", None),
    "openros/gateway.json": ("openros_gateway", None),
    "openros/flow.json": ("openros_flow", None),
    "openros/lte.json": ("openros_lte", None),
    "openros/sms.json": ("openros_cellular", None),
    "openros/socks.json": ("openros_socks", None),
    "openros/traces.json": ("openros_traces", None),
    "openros/lab.json": ("openros_lab", None),
    "openros/keymat.json": ("openros_keymat", None),
    "openros/serial-access.json": ("openros_serial_access", None),
    "openros/radio-observations.json": ("openros_wireless_status", None),
    "openros/ppp-tunnels.json": ("openros_ppp_tunnels", None),
    "openros/switch-rules.json": ("openros_switch_rules", None),
    "openros/detect-internet.json": ("openros_routing_detect", None),
    "openros/site.json": ("openros_site", None),
    "openros/policy.json": ("openros_policy", None),
}


def validate(name, data):
    module, _ = PROVIDERS[name]
    importlib.import_module(module).validate_settings(data)


def boot():
    failed = False
    from pathlib import Path
    for name, (module, package) in PROVIDERS.items():
        if module in ("openros_hotspot", "openros_mpls", "openros_mpls_mangle", "openros_switch_chip",
                      "openros_discovery", "openros_l2tp", "openros_capsman_routeros", "openros_board_peer",
                      "openros_mpls_vpls_bgp", "openros_capsman_enrollment", "openros_capsman_ap",
                      "openros_script_events", "openros_site", "openros_policy", "openros_routing_detect",
                      "openros_switch_rules", "openros_lte"):
            continue  # Early policy/network replay or supervised discovery launcher.
        # The watchdog runs on a router that nobody has set up yet.
        if module != "openros_peripherals" and not (Path("/etc") / name).is_file():
            continue
        try:
            if package is None or packages.enabled(package):
                importlib.import_module(module).boot()
        except Exception as exc:
            # Log the failing component only. Daemon errors may contain credentials.
            print(module, "replay failed", type(exc).__name__, file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(boot())
