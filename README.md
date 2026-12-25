# OpenROS

> **Status: experimental and under active development.** OpenROS is an independent attempt to recreate MikroTik RouterOS. It is not affiliated with or endorsed by MikroTik. Expect missing features, breaking changes and bugs. Do not use it in production.

![OpenROS: the web page with live interface traffic, the firewall on a phone, and the terminal](assets/hero.png)

<p align="center">
  <a href="https://github.com/PawanOsman/OpenROS/releases/download/v0.5/openros-0.5-x86_64.iso"><img src="https://img.shields.io/badge/Download-OpenROS_0.5_ISO-2f8f76?style=for-the-badge&labelColor=0b1413" alt="Download the OpenROS 0.5 ISO"></a>
  <a href="#run-a-persistent-router"><img src="https://img.shields.io/badge/Get_started-3a6fe0?style=for-the-badge" alt="Get started"></a>
  <a href="#use-the-web-page"><img src="https://img.shields.io/badge/Web_page-3a6fe0?style=for-the-badge" alt="Web page"></a>
  <a href="#connect-with-winbox"><img src="https://img.shields.io/badge/WinBox-3a6fe0?style=for-the-badge" alt="WinBox"></a>
</p>

<p align="center">
  <a href="https://github.com/PawanOsman/OpenROS/releases/latest"><img src="https://img.shields.io/github/v/release/PawanOsman/OpenROS?label=release&color=2f8f76" alt="Latest release"></a>
  <a href="https://github.com/PawanOsman/OpenROS/releases"><img src="https://img.shields.io/github/downloads/PawanOsman/OpenROS/total?color=2f8f76" alt="Downloads"></a>
  <a href="https://github.com/PawanOsman/OpenROS"><img src="https://img.shields.io/github/stars/PawanOsman/OpenROS?style=flat&color=2f8f76" alt="Stars"></a>
  <a href="https://github.com/PawanOsman/OpenROS/issues"><img src="https://img.shields.io/github/issues/PawanOsman/OpenROS?color=2f8f76" alt="Open issues"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f8f76" alt="MIT license"></a>
</p>

OpenROS 0.5 targets RouterOS **7.24.8** compatibility. It distinguishes managed features, read-only views, configuration drafts and unavailable providers. Full RouterOS compatibility remains incomplete.

The 0.5 image contains this work and passes its automated image checks. Most of the new features have not been run against a peer, a radio or switch hardware. **If you have a data disk or scripts of an earlier build, read [Update from an earlier build](#update-from-an-earlier-build) first.**

Every menu that the console of RouterOS 7.24.8 has on x86 runs on one [command engine](rootfs/usr/local/bin/openros_engine.py) for the console, the WinBox terminal, scripts, imports, the API and REST. Listings, exports and answers have the layout and the names of RouterOS 7.24.8, names may be cut short as in `/ip po pr`, Tab completes and F1 helps, and a property that OpenROS cannot apply is refused with its reason.

New in 0.5: CAP management with HTTPS registration and controller-assisted onboarding, BGP VPLS with site discovery, single-active multihoming and LACP, RSVP-TE path replacement, bandwidth adaptation and local repair, local switch ACLs and buffers, and scripting with imports, exports and DHCP, PPP and traffic hooks. Old configuration drafts remain inactive until an administrator configures the new provider. Optional switch firmware is disabled by default. Enabling MFA2 archives can cause a persistent hardware update at boot.

## The 0.5 release

OpenROS is a Linux router with a RouterOS-style console, a web page laid out like WebFig and the RouterOS management protocols WinBox, API and REST. The 0.5 image is built for x86-64 and boots from a BIOS or UEFI ISO. The kernel is Linux 6.12.122 with built-in drivers. The Ubuntu 26.04 root filesystem is read-only with a temporary overlay.

**Use an isolated lab for this release.** The local setup console has full system access. Forwarding is enabled after successful network setup and the initial filter policy accepts traffic. Define your perimeter policy before connecting untrusted networks.

## Run a persistent router

Use Linux or WSL2 with QEMU. You do not need to clone or build anything. Download the image, an empty data disk and their checksums from the [0.5 release](https://github.com/PawanOsman/OpenROS/releases/tag/v0.5) into one folder:

```bash
mkdir -p openros && cd openros
base=https://github.com/PawanOsman/OpenROS/releases/download/v0.5
curl -fLO "$base/openros-0.5-x86_64.iso" -fLO "$base/openros-data-blank.qcow2" -fLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS
[ -e openros-data.qcow2 ] || cp openros-data-blank.qcow2 openros-data.qcow2
```

Start the router from the same folder:

```bash
qemu-system-x86_64 -machine pc,accel=kvm:tcg -cpu max -m 1024 -smp 2 -boot order=d \
  -cdrom openros-0.5-x86_64.iso \
  -drive if=virtio,format=qcow2,file=openros-data.qcow2 \
  -nic user,restrict=on,model=virtio-net-pci \
  -display none -monitor none -serial stdio
```

The console opens in the same terminal. Give a router **1 GB of memory**. A new router or a small setup also runs with 384 MB. With 256 MB, commands run into their time limit. Use a separate copy of the data disk for each VM. The 128 MiB virtual disk holds configuration and backups. Keep the ISO attached for every boot.

This VM has a single isolated WAN adapter. At the local prompt, check that `persistent` is true, then create a password of at least 12 characters and test a reboot.

```text
system storage
password
/system identity set name=lab-router
/ip dhcp-client print
system reboot
```

Answer `y` when it asks to restart. After logging in, run `system identity print`. No administrator password or SSH host key is shared across fresh instances. The first available physical interface normally requests a DHCP lease.

The default boot looks for an ext4 volume labelled `OPENROS-DATA`. **Without that disk, a fresh live session loses its changes at reboot.** For mandatory persistence, set the kernel parameter `persist=UUID=<filesystem-uuid>`. Protect the data disk as trusted system storage. Active data is unencrypted.

## Update from an earlier build

Make a backup and keep the old image. An earlier build cannot read everything that 0.5 writes, so going back means restoring the backup. Then check these changes:

- Ethernet ports are named `ether1`, `ether2` and so on instead of `eth0`, `eth1`. Settings on the data disk are converted at the first start.
- Every Ethernet port is switched on. Disable the ports that should stay off.
- Scripts, the API and REST get numbers, times, booleans and lists instead of texts. Look through scripts that compare or cut texts.
- The policies of a `/user` group apply everywhere, so an account may lose access or gain it.
- Interface lists in firewall rules now follow `include` and `exclude`.
- `redistribute=static` now announces static routes, and a routing filter chain that does not exist rejects every route.
- New L2TP servers and clients run without IPsec, and new SSTP and OpenVPN clients do not check the server's certificate. Saved ones keep their protection. Set `use-ipsec` and `verify-server-certificate` on new ones.
- PPTP and SSTP servers listen on every IPv4 address once enabled. Limit who can reach them with firewall rules.

## Configure an isolated LAN

This example requires a second adapter attached to a private client network. Check names with `interface print`. Here `ether1` is WAN and `ether2` is LAN. Ports are named `ether1`, `ether2` and so on, and keep their names when another card is added. A data disk or backup from an earlier build that says `eth0` is converted when it is first used. The rules allow return traffic, block other forwarding from WAN and provide IPv4 masquerading. They leave the router's input policy unchanged.

```text
/interface enable ether2
/ip address add interface=ether2 address=192.168.88.1/24
/ip pool add name=lan-pool ranges=192.168.88.100-192.168.88.199
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
/ip dhcp-server add name=lan interface=ether2 address-pool=lan-pool
/ip dhcp-server lease add server=lan mac-address=02:00:00:00:00:55 address=192.168.88.55
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=forward connection-state=established,related action=accept
/ip firewall filter add chain=forward in-interface=ether1 action=drop
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
/ip dhcp-server lease print
/ip firewall print
```

DNS answers local requests by default. `/ip dns set allow-remote-requests=yes` answers on every interface, so filter port 53 where nobody should ask. The firewall manages its own nftables tables. See [the rule translator](rootfs/usr/local/bin/openros_firewall.py) for supported match fields and actions.

## Configure WireGuard

The first command generates a private key. Copy the public key from `print` to the other peer. Replace the placeholder below with that peer's actual public key. Configure the other end with its own tunnel address and an endpoint that can reach UDP port 51820.

```text
/interface wireguard add name=wg0 listen-port=51820
/interface wireguard print
/ip address add interface=wg0 address=10.60.0.1/24
/interface wireguard peers add interface=wg0 public-key="<peer-public-key>" allowed-address=10.60.0.2/32
/interface wireguard peers print
```

Use `endpoint-address`, `endpoint-port` and `persistent-keepalive` for a peer that requires them. Add routes for additional remote networks separately. Peer address ranges must be disjoint on a given interface.

## Manage the router

| Service | Default and provisioning |
|---|---|
| Local console | Full administrator access during setup. Run `password` to protect subsequent logins. |
| Web page and REST | Loopback TCP 80, HTTP Basic as `admin` or another account of `/user` with the policy `web` or `rest-api`. HTTPS uses TCP 443 with `/etc/openros/certs/web.crt` and `web.key`. A program that signs in with each request needs no other header. A page of a browser needs `X-OpenROS-Request: 1`. |
| RouterOS-style API | Loopback TCP 8728, modern login as `admin` or another account with the policy `api`. TLS uses TCP 8729 with `/etc/openros/certs/api.crt` and `api.key`. |
| WinBox protocol | Loopback TCP 8291. Login as `admin` with the same password, or as another account with the policy `winbox`. Use the [WinBox lab setup](#connect-with-winbox) below. OpenROS generates the menu model on the router. |
| SSH | Loopback TCP 22. Provision a public key in `/etc/openros/authorized_keys` for root. Password login is disabled. |
| MNDP | Disabled. Requires `OPENROS_MNDP=1` and a specific management address. |

Each account of `/user` can do in every client what its group allows. `root` still works as another name of `admin` for the web, the API and Telnet.

For remote administration, provision the keys and certificates, configure a static management IPv4 address, and restrict inbound traffic to trusted hosts first. Set `OPENROS_LISTEN` in `/etc/openros/management.conf` to that address and reboot with the persistent disk. This setting is shared by management services. Without TLS material, the external web and API listeners stay closed by default. Keep `OPENROS_ALLOW_INSECURE_LAN=0`. The [management dispatcher](rootfs/usr/local/bin/openros_management.py) lists permitted reads and changes.

## Connect with WinBox

Use a **fresh isolated QEMU VM** with a private data disk and one NIC. Follow [Run a persistent router](#run-a-persistent-router) to get the files, and start the VM with this command instead:

```bash
qemu-system-x86_64 -machine pc,accel=kvm:tcg -cpu max -m 1024 -smp 2 -boot order=d \
  -cdrom openros-0.5-x86_64.iso \
  -drive if=virtio,format=qcow2,file=openros-data.qcow2 \
  -netdev user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:18291-:8291,hostfwd=tcp:127.0.0.1:18443-:443,hostfwd=tcp:127.0.0.1:18729-:8729,hostfwd=tcp:127.0.0.1:12222-:22 \
  -device virtio-net-pci,netdev=n0 \
  -display none -monitor none -serial stdio
```

It restricts the virtual network and forwards these ports on host loopback only: WinBox (18291), HTTPS (18443), API TLS (18729) and SSH (12222). HTTPS, API TLS and SSH need [certificates or keys](#manage-the-router) first.

Run `password` at the local console. Verify that `ip dhcp-client print` shows `10.0.2.15` on `ether1` and `system storage` reports persistent storage. These next commands are specific to this QEMU lab. They replace its dynamic address with a static address. They also change the shared management address. Avoid using this recipe on a physical WAN.

```text
/ip dhcp-client disable [find interface=ether1]
/interface enable ether1
/ip address add interface=ether1 address=10.0.2.15/24
!sed -i 's/^OPENROS_LISTEN=.*/OPENROS_LISTEN=10.0.2.15/' /etc/openros/management.conf
system reboot
```

Answer `y` when it asks to restart. After boot, connect from the QEMU host to **127.0.0.1:18291** as `admin` with the password you set. Use an IP connection. The WinBox client is a separate download from [MikroTik](https://mikrotik.com/download/winbox).

Open **New Terminal**. Press Tab to complete a name, and F1 or `?` on an empty line for help. The terminal accepts management commands and scripts. The Linux shell is available only through separate administrative access. To try a reversible change, run the following commands from the same terminal.

```text
safe-mode take
/system identity set name=temporary
/system identity print
safe-mode rollback
/system identity print
```

Ctrl-X or F4 takes Safe Mode and pressing it again saves the changes. Ctrl-D on an empty line undoes them. The toolbar switch takes and releases it too. Safe Mode covers the changes of every session and can be taken over by another one. **Ignore any RouterOS upgrade offer in WinBox.** OpenROS boots its own ISO. Its package status view is read-only.

## Use the web page

With a trusted web certificate, key and management address configured as above, open `https://<management-host>/webfig/` as `admin` using the console password. For the forwarded VM use `https://localhost:18443/webfig/` with a certificate valid for localhost. The HTTP listener on guest loopback is intended for local access. The front page `/` leads to it.

The page has the menus, tabs, tables and forms that WinBox shows, a terminal, Quick Set, files and graphs. Its code, style and icons are OpenROS's own. A new item opens with the values that RouterOS starts it with, except where OpenROS has a safer one. **System → Scripts** lets you edit source and view run output. While another client has Safe Mode, what you change goes back with its changes unless they are kept. The Safe Mode button offers to take it over.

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

Scripts and schedules persist on the data disk and in encrypted backups. Globals and counters reset on reboot. A script reads numbers, times, booleans and lists as RouterOS gives them, so one that was written for OpenROS 0.4 and compares texts may need a change. Only import trusted code. The administrator can see stored source, including any credentials embedded in it.

## Save and transfer settings

```text
system backup save name=baseline
system backup verify name=baseline
/export file=lab
/import file-name=lab.rsc verbose=yes dry-run
```

Use `system backup load name=baseline` followed by `system reboot` to restore a verified snapshot on a persistent router. The default encrypted backup needs the device key on the same disk. For replacement hardware, make a portable backup with a separate passphrase and keep a copy away from the appliance. OpenROS uses its own binary format.

The text export writes `lab.rsc` to the files of the router, in the form of a RouterOS export. It covers every menu, scripts and schedules included, and always leaves out users, private keys, passwords and shared secrets, with `show-sensitive` too. Enter those again after an import. A dry run checks the file without executing it. On a fresh target, upload the file, remove the DHCP client that a new router starts with (`/ip dhcp-client remove [find interface=ether1]`) and run `/import file-name=lab.rsc`. As in RouterOS, an import stops at an entry that exists already. Commands apply in order. A runtime failure leaves earlier changes in place. An imported WireGuard interface generates a fresh key. Use a backup to preserve its identity.

## Build and test

Use a Linux filesystem for the build cache. From Ubuntu or WSL2 with root privileges for the build, run the following. The build can install missing dependencies. A fresh kernel and base image require downloads.

```bash
git clone https://github.com/PawanOsman/OpenROS.git && cd OpenROS
sudo bash build.sh
bash tests/check_image.sh
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

`test_engine.py` and `test_engine_layouts.py` also need recorded RouterOS data that is not in this repository. Without it they report a missing `docs/reference` file.

A changed [kernel fragment](config/kernel.config) invalidates the cached kernel. Use `--rebuild-kernel` or `--rebuild-rootfs` to force either stage. The kernel, boot files, compressed filesystem, ISO and checksums are written to `build/`. The [disk helper](tools/create-data-disk.sh) creates data disks separately: `bash tools/create-data-disk.sh openros-data.qcow2`. It needs qemu-utils and e2fsprogs.

The [feature map](config/features.conf) says for each area what OpenROS has, and marks what is only a candidate or missing.

OpenROS project sources use the [project license](LICENSE). The kernel, Ubuntu packages and other bundled components have their own licenses.
