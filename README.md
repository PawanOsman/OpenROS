# OpenROS

> **Status: experimental and under active development.** OpenROS is an independent attempt to recreate MikroTik RouterOS. It is not affiliated with or endorsed by MikroTik. Expect missing features, breaking changes and bugs. Do not use it in production.

![OpenROS screenshot](assets/screenshot.jpg)

The working tree includes an **unreleased, untested implementation** targeting RouterOS **7.24.8** compatibility. The new source distinguishes managed features, read-only views, configuration drafts and unavailable providers. Full RouterOS compatibility remains incomplete.

The 0.4 image predates this work. The source changes have not been built into a new image.

New source covers CAP management with HTTPS registration and controller-assisted onboarding, BGP VPLS with site discovery, single-active multihoming and LACP, RSVP-TE path replacement, bandwidth adaptation and local repair, local switch ACLs and buffers, and scripting with imports, exports and DHCP, PPP and traffic hooks. Old configuration drafts remain inactive until an administrator configures the new provider. Optional switch firmware is disabled by default. Enabling MFA2 archives can cause a persistent hardware update at boot.

## Existing 0.4 release

OpenROS is an x86-64 Linux router with a RouterOS-style console, an OpenROS web dashboard and a subset of the RouterOS management protocols. It boots from a BIOS or UEFI ISO. The kernel is Linux 6.12.122 with built-in drivers. The Ubuntu 26.04 root filesystem is read-only with a temporary overlay.

**Use an isolated lab for this release.** The local setup console has full system access. Forwarding is enabled after successful network setup and the initial filter policy accepts traffic. Define your perimeter policy before connecting untrusted networks.

## Run a persistent router

Use Linux or WSL2 with QEMU, qemu-utils and e2fsprogs. Run the following from the repository root. The data disk helper refuses to overwrite existing files. Run it once per appliance.

```bash
(cd oss/build && sha256sum -c SHA256SUMS)
bash oss/tools/create-data-disk.sh "$HOME/openros-data.qcow2"
```

Use one writable disk per VM. The 128 MiB virtual disk holds configuration and backups. Keep the ISO attached for every boot.

From the full workspace, `bash run_live_vm.sh --disk "$HOME/openros-data.qcow2"` launches the serial console. Add `--forward` to reserve localhost ports for HTTPS (18443), WinBox (18291), API TLS (18729) and SSH (12222). The guest still needs a configured management address and credentials. The equivalent isolated launch without forwarding is shown below.

```bash
qemu-system-x86_64 -machine pc,accel=kvm:tcg -m 1024 -smp 2 -boot order=d \
  -cdrom oss/build/openros-0.4-x86_64.iso \
  -drive if=virtio,format=qcow2,file="$HOME/openros-data.qcow2" \
  -nic user,restrict=on,model=virtio-net-pci \
  -display none -monitor none -serial stdio
```

This VM has a single isolated WAN adapter. At the local prompt, check that `persistent` is true, then create a password of at least 12 characters and test a reboot.

```text
system storage
password
/system identity set name=lab-router
/ip dhcp-client print
system reboot
```

After logging in, run `system identity print`. No administrator password or SSH host key is shared across fresh instances. The first available physical interface normally requests a DHCP lease.

The default boot looks for an ext4 volume labelled `OPENROS-DATA`. **Without that disk, a fresh live session loses its changes at reboot.** For mandatory persistence, set the kernel parameter `persist=UUID=<filesystem-uuid>`. Protect the data disk as trusted system storage. Active data is unencrypted.

## Configure an isolated LAN

This example requires a second adapter attached to a private client network. Check names with `interface print`. Here `eth0` is WAN and `eth1` is LAN. The rules allow return traffic, block other forwarding from WAN and provide IPv4 masquerading. They leave the router's input policy unchanged.

```text
/interface set eth1 up
/ip address add interface=eth1 address=192.168.88.1/24
/ip pool add name=lan-pool ranges=192.168.88.100-192.168.88.199
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
/ip dhcp-server add name=lan interface=eth1 address-pool=lan-pool
/ip dhcp-server lease add server=lan mac-address=02:00:00:00:00:55 address=192.168.88.55
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=forward connection-state=established,related action=accept
/ip firewall filter add chain=forward in-interface=eth0 action=drop
/ip firewall nat add chain=srcnat out-interface=eth0 action=masquerade
/ip dhcp-server lease print
/ip firewall print
```

DNS answers local requests by default. Enabling remote requests adds interfaces with active DHCP servers. The firewall manages its own nftables tables. See [the rule translator](rootfs/usr/local/bin/openros_firewall.py) for supported match fields and actions.

## Configure WireGuard

The first command generates a private key. Copy the public key from `print` to the other peer. Replace the placeholder below with that peer's actual public key. Configure the other end with its own tunnel address and an endpoint that can reach UDP port 51820.

```text
/interface wireguard add name=wg0 listen-port=51820
/interface wireguard print
/ip address add interface=wg0 address=10.60.0.1/24
/interface wireguard peers add interface=wg0 public-key=<peer-public-key> allowed-address=10.60.0.2/32
/interface wireguard peers print
```

Use `endpoint-address`, `endpoint-port` and `persistent-keepalive` for a peer that requires them. Add routes for additional remote networks separately. Peer address ranges must be disjoint on a given interface.

## Manage the router

| Service | Default and provisioning |
|---|---|
| Local console | Full administrator access during setup. Run `password` to protect subsequent logins. |
| Web dashboard and REST | Loopback TCP 80, HTTP Basic as `root`. HTTPS uses TCP 443 with `/etc/openros/certs/web.crt` and `web.key`. Use `X-OpenROS-Request: 1` on writes. |
| RouterOS-style API | Loopback TCP 8728, modern login as `root`. TLS uses TCP 8729 with `/etc/openros/certs/api.crt` and `api.key`. |
| WinBox protocol | Loopback TCP 8291. Login as `admin` with the same password. Use the [WinBox lab setup](#connect-with-winbox) below. OpenROS generates the menu model on the router. |
| SSH | Loopback TCP 22. Provision a public key in `/etc/openros/authorized_keys` for root. Password login is disabled. |
| MNDP | Disabled. Requires `OPENROS_MNDP=1` and a specific management address. |

For remote administration, provision the keys and certificates, configure a static management IPv4 address, and restrict inbound traffic to trusted hosts first. Set `OPENROS_LISTEN` in `/etc/openros/management.conf` to that address and reboot with the persistent disk. This setting is shared by management services. Without TLS material, the external web and API listeners stay closed by default. Keep `OPENROS_ALLOW_INSECURE_LAN=0`. The [management dispatcher](rootfs/usr/local/bin/openros_management.py) lists permitted reads and changes.

## Connect with WinBox

Use a **fresh isolated QEMU VM** with a private data disk and one NIC. On the host, run `bash run_live_vm.sh --disk "$HOME/openros-data.qcow2" --forward`. The launcher restricts the virtual network and forwards ports only on host loopback.

Run `password` at the local console. Verify that `ip dhcp-client print` shows `10.0.2.15` on `eth0` and `system storage` reports persistent storage. These next commands are specific to this QEMU lab. They replace its dynamic address with a static address. They also change the shared management address. Avoid using this recipe on a physical WAN.

```text
/ip dhcp-client disable interface=eth0
/interface set eth0 up
/ip address add interface=eth0 address=10.0.2.15/24
!sed -i 's/^OPENROS_LISTEN=.*/OPENROS_LISTEN=10.0.2.15/' /etc/openros/management.conf
system reboot
```

After boot, connect from the QEMU host to **127.0.0.1:18291** as `admin` with the password you set. Use an IP connection. The WinBox client is a separate download from [MikroTik](https://mikrotik.com/download/winbox).

Open **New Terminal**. Press Tab to complete a menu or type `?` for help. The terminal accepts management commands and scripts. The Linux shell is available only through separate administrative access. To try a reversible change, run the following commands from the same terminal.

```text
safe-mode take
/system identity set name=temporary
/system identity print
safe-mode rollback
/system identity print
```

Ctrl-X or F4 takes Safe Mode and pressing it again commits. Ctrl-D on an empty line cancels a terminal-owned transaction. The toolbar switch can also take and commit a transaction. **Ignore any RouterOS upgrade offer in WinBox.** OpenROS boots its own ISO. Its package status view is read-only.

## Use the web dashboard

With a trusted web certificate, key and management address configured as above, open `https://<management-host>/webfig/` as `root` using the console password. For the forwarded VM use `https://localhost:18443/webfig/` with a certificate valid for localhost. The HTTP listener on guest loopback is intended for local access. The dashboard also loads at `/`.

Choose a menu to list resources, search rows and make supported changes. **System → Scripts** lets you edit source and view run output. While another client holds Safe Mode, the dashboard can still read the configuration. Wait for the owner to finish before editing.

## Run a script

Enter the following at the OpenROS console. The first line prints `10`. The stored script prints your router's name. WinBox also lets you edit it under **System → Scripts** and run it with **Run Script**. Check **Run Count** there. Use the console for printed output.

```text
:local total 0; :for i from=1 to=4 do={ :set total ($total + $i) }; :put $total
/system script add name=sample source={:put [/system identity get name]}
/system script run sample
/system script print
```

An event can name a script or contain script source. This example creates a daily task and shows the next run. Remove the task when you finish testing.

```text
/system scheduler add name=daily interval=1d on-event=sample
/system scheduler print
/system scheduler remove daily
```

Scripts and schedules persist on the data disk and in encrypted backups. Globals and counters reset on reboot. OpenROS implements a subset of the RouterOS scripting language. Only import trusted code. The administrator can see stored source, including any credentials embedded in it.

## Save and transfer settings

```text
system backup save name=baseline
system backup verify name=baseline
/export file=lab
/import file-name=lab.rsc dry-run
```

Use `system backup load name=baseline` followed by `system reboot` to restore a verified snapshot on a persistent router. The default encrypted backup needs the device key on the same disk. For replacement hardware, make a portable backup with a separate passphrase and keep a copy away from the appliance. OpenROS uses its own binary format.

The text export writes `/rw/lab.rsc`. It includes supported network commands and omits private keys, passwords, scripts and schedules. For network exports a dry run checks statement syntax and allowed menus. For scripts it checks syntax without executing commands. On a fresh target, transfer the file to `/rw` and run `/import file-name=lab.rsc`. Commands apply in order. A runtime failure leaves earlier changes in place. An imported WireGuard interface generates a fresh key. Use a backup to preserve its identity.

## Build and test

Use a Linux filesystem for the build cache. From Ubuntu or WSL2 with root privileges for the build, run the following. The build can install missing dependencies. A fresh kernel and base image require downloads.

```bash
sudo bash oss/build.sh
bash oss/tests/check_image.sh
python3 -B -m unittest discover -s oss/tests -p 'test_*.py'
```

A changed [kernel fragment](config/kernel.config) invalidates the cached kernel. Use `--rebuild-kernel` or `--rebuild-rootfs` to force either stage. The kernel, boot files, compressed filesystem, ISO and checksums are written to `build/`. The [disk helper](tools/create-data-disk.sh) creates data disks separately.

The [feature map](config/features.conf) also lists proposed implementations. A mapped entry may lack a working command.

OpenROS project sources use the [project license](LICENSE). The kernel, Ubuntu packages and other bundled components have their own licenses.
