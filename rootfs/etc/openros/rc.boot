#!/bin/busybox sh
# PID 1 has mounted /run, /dev, /proc, /sys, and the trusted data volume.
# Never route unfiltered traffic while loading the policy.
set -e
echo 0 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
# Preserve secondary addresses when removing the primary on their subnet.
echo 1 > /proc/sys/net/ipv4/conf/all/promote_secondaries
# Linux drops the IPv6 addresses of an interface that is turned off. The configuration still has them.
[ ! -w /proc/sys/net/ipv6/conf/all/keep_addr_on_down ] || echo 1 > /proc/sys/net/ipv6/conf/all/keep_addr_on_down
/bin/busybox dmesg -n 4 2>/dev/null || true
[ ! -w /proc/sys/kernel/randomize_va_space ] || echo 2 > /proc/sys/kernel/randomize_va_space
if [ -x /usr/bin/python3 ]; then
    # Ports get their names before anything refers to one.
    /usr/bin/python3 -B /usr/local/bin/openros_ports.py boot || echo "OpenROS could not name every Ethernet port."
    if ! /usr/bin/python3 -B /usr/local/bin/openros_packages.py boot; then
        echo "OpenROS package activation failed. Only core services will start."
        echo '{"active":["openros"],"errors":{"openros":"Package activation failed"}}' >/run/openros-packages.json
    fi
    # Restore managed virtual ports before assigning addresses or routes.
    (umask 077
     /etc/openros/services.d/openvswitch >/run/openros-openvswitch.log 2>&1) \
        || echo "OpenROS virtual switching unavailable. See /run/openros-openvswitch.log."
    /usr/bin/python3 -B /usr/local/bin/openros_network.py boot
    # Apply the requested forwarding state only after both policy providers
    # and saved section settings have completed. Never enable it on failure.
    if ! (umask 077
          /usr/bin/python3 -B -c '
import sys
sys.path.insert(0, "/usr/local/bin")
import openros_ipv6, openros_sections, openros_runtime, openros_hotspot, openros_ipsec
openros_ipv6.boot(include_bridge=False)
openros_sections.boot()
openros_hotspot.boot()
openros_ipsec.protect()
import openros_l2tp
openros_l2tp.boot()
import openros_policy
openros_policy.boot()
openros_runtime.forwarding()
' >/run/openros-sections.log 2>&1); then
        echo 0 > /proc/sys/net/ipv4/ip_forward
        echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
        echo "OpenROS section replay incomplete. See /run/openros-sections.log."
        exit 1
    fi
    # Never launch optional network services before the policy is loaded.
    # Hardware and optional daemons may be absent on this boot.
    (umask 077
     /usr/bin/python3 -B /usr/local/bin/openros_access.py replay >/run/openros-access.log 2>&1) \
        || echo "OpenROS subscriber settings unavailable. See /run/openros-access.log."
    (umask 077
     /usr/bin/python3 -B /usr/local/bin/openros_ipsec.py replay >/run/openros-ipsec.log 2>&1) \
        || echo "OpenROS IPsec configuration unavailable. See /run/openros-ipsec.log."
    (umask 077
     /usr/bin/python3 -B /usr/local/bin/openros_time.py replay >/run/openros-time.log 2>&1) \
        || echo "OpenROS clock settings unavailable. See /run/openros-time.log."
    (umask 077
     /usr/bin/python3 -B /usr/local/bin/openros_wifi.py replay >/run/openros-wifi.log 2>&1) \
        || echo "OpenROS wireless replay incomplete. See /run/openros-wifi.log."
    (umask 077
     /usr/bin/python3 -B -c '
import sys
sys.path.insert(0, "/usr/local/bin")
import openros_dhcp6
openros_dhcp6.boot()
' >/run/openros-dhcp6.log 2>&1) \
        || echo "OpenROS DHCPv6 replay incomplete. See /run/openros-dhcp6.log."
    (umask 077
     /usr/bin/python3 -B /usr/local/bin/openros_services.py >/run/openros-providers.log 2>&1) \
        || echo "OpenROS optional service replay incomplete. See /run/openros-providers.log."
    /usr/bin/python3 -B /usr/local/bin/openros_safemode.py watch >/run/openros-safe.log 2>&1 &
fi
