#   OpenWrt Builder for TP-Link TL-WR840N v6.x

Cheapie doesn't have to mean crappy.
And when no official OpenWrt build is available
for the lowly TP-Link TL-WR840N v6.x,
we can always compile it ourselves.

This repo provides only the builder for the original work:
<https://github.com/IcedShake/openwrt-19.07-tl-wr840n-v6.x>.
All credits should go to the original authors.

#   How-to

>   [!WARNING]
>   Do with your own risks!
>
>   Tested only on v6.2 router.
>
>   Wrong option can brick your router.

##  v6.2

### Easy

Simply run `make` and wait.

### Custom

1.  Run `make container`.

2.  Run `make config` to edit build config.

    Select **Exit** then **Yes** to save config.

3.  Run `make openwrt` and wait.

##  v6.1 + v6.0

1.  Run `make container`.

2.  Run `make config`.

3.  Set **Target Profile** to `TP-Link TL-WR840N v6`.

4.  Optionally, edit other config.

    Select **Exit** then **Yes** to save config.

5.  Run `make openwrt` and wait.

##  Bandwidth shaper build (v6.2)

This tree also contains an optional Phase 2 build with per-device (per-MAC)
download/upload limits:

- `.config.shaper` — baseline config plus `tc`, `kmod-sched-core`,
  `kmod-sched-flower`, `libelf` and `zlib` (`firewall`, `iptables` and
  `kmod-ipt-core` are already part of the baseline).
- `files/` — shaper init script, mark helper, firewall include, default UCI
  config, uci-defaults helpers (ucitrack, firewall include, static-lease
  repair) and the LuCI page (Services → Bandwidth Shaper).
- `.github/workflows/build-shaper.yml` — builds and publishes a
  `shaper-<run>` release; the baseline `.config` and `build.yml` are untouched.

Download is shaped in Router/NAT mode on both wireless egress (`wlan*`) and
wired LAN bridge ports (`eth0.1`) by destination MAC, with a `prio 1` bypass
for local LAN/router traffic (`src_ip $LAN_CIDR`) so LuCI, SSH, and local
transfers stay at full 100 Mbit/s. Upload is shaped on WAN egress (supports
DHCP, Static and PPPoE via `network_get_device`) using a deterministic
per-source-MAC iptables mark (`0x53000000 + last 3 MAC bytes`) that survives
NAT; in AP/bridge mode upload falls back to shaping on the wired bridge uplink
by source MAC and download shaping applies to wireless only. Wired LAN-to-LAN
traffic between switch ports stays hardware-switched at 100 Mbit/s. Hotplug
hooks in `/etc/hotplug.d/net/95-shaper` and `/etc/hotplug.d/iface/95-shaper`
automatically restore shaping after Wi-Fi restarts or WAN reconnects.

The boot helper `92-shaper-dhcp-fix` also repairs static DHCP leases that were
saved inside the dynamic DHCP pool (or collide with the router or another
reservation / fall outside the LAN subnet): it moves each to the first free
address outside the pool (preferring `.50`). Existing clients may keep their
old address until they renew DHCP or are rebooted.

Flash the resulting `*sysupgrade.bin` through
LuCI → System → Backup / Flash Firmware, keeping settings. The baseline-5
release remains available; **shaper-4** is the fallback for the quota test image.

### Monthly traffic quotas

Services → Bandwidth Shaper displays a live summary dashboard (status, mode,
billing period, active quotas, blocked count and monthly total with in-place
Refresh), a connected-device MAC picker populated from DHCP leases and ARP,
optional friendly device names, a per-device Enable toggle, and color-coded
usage progress bars. Edit a device to set **Quota (GB/month)**, view combined
upload + download usage and remaining bytes, or **Reset** only that MAC. Save &
Apply commits quota changes. Changing a quota, including temporarily setting it
to zero, preserves existing monthly usage; traffic while unlimited/disabled is
not counted. A lower quota can block a device immediately; raising it restores
access when its retained usage is below the new quota. Reset does not change
the configured speed or quota, and does not reset another device.

The displayed GB uses 1024 MiB (1 GiB). Both routed **IPv4 uploads and
downloads** consume the same per-device quota, measured as IP packet bytes
including headers. Uploads therefore also count downloaded replies such as TCP
ACKs, and an upload-only client can exhaust its quota on its own. When the
quota runs out, forwarded internet traffic in both directions stops; LAN
traffic and the router's LuCI remain accessible. Usage is refreshed when the
page is reloaded. Quotas also run when all speed limits are zero. The global
Enable shaper switch disables both features.

The kernel receives at most one **64 MiB** reservation at a time. Each block
is saved atomically to `/etc/shaper-quota.state` and synced before it is made
available. The daemon refills depleted blocks every two seconds, so a block
boundary can briefly pause transfers for about two seconds. RAM counters and
`/var/run/shaper-quota.status` track live usage between reservations. There
are no periodic or per-packet flash writes: the persistent file changes on
reservations, quota edits, Reset and monthly renewal. A fully consumed 10 GiB
quota needs at most about 160 block reservations per month whether consumed by
downloads, uploads or both. Each atomic replacement
can cause multiple underlying flash operations; this is not a flash-lifetime
guarantee.

After reboot or power loss, any unused portion of the last reserved block is
charged as used, at most 64 MiB per device. Very small quotas can therefore be
fully consumed by a reboot. Live reloads preserve exact counters; a firewall
flush restores the latest RAM snapshot (normally at most two seconds old).
The state file is included in settings-preserving sysupgrade backups.

Renewal follows the router's local calendar month, checked about every 30
seconds, and persists the new period before resetting counters. Pre-NTP dates
before 2024, invalid dates and backward month changes do not reset usage.
The first valid clock establishes a period without erasing earlier usage.
An incorrect clock that jumps forward to a valid future month cannot be
distinguished from real renewal; keep NTP and timezone configured correctly.

Flow Offloading is disabled by `93-shaper-no-flowoffload`; leave both software
and hardware offloading disabled. Quotas require Router/NAT mode. AP/bridge
mode and IPv6 quota enforcement are unsupported. WAN-initiated/port-forwarded
packets that arrive before the client sends a reply have no LAN source-MAC
connection mark; full accounting of WAN-initiated flows is not guaranteed.
A device changing/spoofing its MAC is treated as another device.
MAC addresses sharing their last three octets collide in the compact rule
identifier; the first configured address is used and the collision is logged.
If a state write or rule installation fails, a temporary download guard stays
in place and the daemon retries applying the configuration. LuCI remains
reachable from the LAN during recovery.

### Quota validation and build

The workflow runs `python3 tests/test_quota.py`, repeats it under BusyBox ash,
and runs `node tests/test_luci.js`. The tests use stateful firewall/counter
mocks to verify reservation order, independent counters/Reset, quota edits,
clock changes, reboot restore, firewall reload and failure paths. They cannot
verify the router kernel's packet path or actual module behavior.

Build with GitHub Actions → Build shaper firmware and leave **create_release**
off for testing. The workflow verifies quota/conntrack packages, modules and
overlay files, and refuses to upload or publish firmware if sysupgrade exceeds
**3584 KiB**. Download the firmware artifact from the completed run. Keep
shaper-4 until the test image passes actual upload+download accounting,
upload-only exhaustion, exhaustion blocking with LAN/LuCI access, independent
Reset, quota edits, monthly renewal, reboot restore and the existing speed-limit
checks.
For a short blocking test use a quota below 64 MiB, and reset it after reboot.
Do not publish the new image as validated until these checks pass on Kernel
4.14.

##  Finally

The resulting `.bin` files will be available under `bin` directory.

Flash the `*sysupgrade.bin` file to the router
using wired instead of wireless for more stable connection
and prevent bricking.

Enjoy freedom!

And when you no longer do,
revert the router to its original firmware:
<https://www.tp-link.com/us/support/download/tl-wr840n/>.

