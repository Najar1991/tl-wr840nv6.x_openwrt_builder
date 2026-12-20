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

Download is shaped on wireless egress by destination MAC. Upload is shaped on
WAN egress in Router/NAT mode using a per-source-MAC iptables mark that
survives NAT/NAT masquerade; in AP/bridge mode it falls back to shaping on the
bridge uplink by source MAC. Clients connected to wired LAN ports are switched
directly for LAN-to-LAN traffic and are not download-shaped.

The boot helper `92-shaper-dhcp-fix` also repairs static DHCP leases that were
saved inside the dynamic DHCP pool (or collide with the router or another
reservation / fall outside the LAN subnet): it moves each to the first free
address outside the pool (preferring `.50`). Existing clients may keep their
old address until they renew DHCP or are rebooted.

Flash the resulting `*sysupgrade.bin` through
LuCI → System → Backup / Flash Firmware, keeping settings. The baseline-5
release remains available as a fallback.

##  Finally

The resulting `.bin` files will be available under `bin` directory.

Flash the `*sysupgrade.bin` file to the router
using wired instead of wireless for more stable connection
and prevent bricking.

Enjoy freedom!

And when you no longer do,
revert the router to its original firmware:
<https://www.tp-link.com/us/support/download/tl-wr840n/>.

