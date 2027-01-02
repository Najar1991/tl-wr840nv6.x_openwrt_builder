# TL-WR840N v6.2 quota & shaper runtime checks

Keep a known-good fallback sysupgrade image available before flashing. The test
image must be at most 3584 KiB. Use Router/NAT mode, software/hardware Flow
Offloading off, and LAN-initiated IPv4 connections. The host tests simulate
iptables and tc; these checks establish whether the real Kernel 4.14 packet
path behaves as expected.

1. In **Shaper** (top-level tab, or `Services → Bandwidth Shaper` alias), add
   two clients with their actual MACs (or click **+ Limit** on unmanaged online
   clients). Set a small quota such as **0.03125 GB** (32 MiB) for the first,
   a larger quota for the second, and leave their speed limits at zero
   initially. Save & Apply. Reload the page to refresh usage.
2. Download a file with the first client. Its usage should increase; the
   other client's usage should remain unchanged while idle. Quota counts
   IP headers, so it can exceed the file payload size slightly.
3. Upload from the second client. The uploaded payload should consume quota
   too, plus downloaded replies/ACKs. Compare the usage increase with the
   uploaded file size: it should be on the same order as the upload, not tiny.
   With a small quota, an upload-only client should exhaust the quota and stop
   both directions.
4. Exhaust the first client's quota. Its IPv4 internet upload/download should
   stop, including existing connections. It should still open
   `http://192.168.0.1/` and reach other LAN devices. The second client's
   internet access should still work.
5. Reset the first client. Its usage should become zero and internet access
   should resume. The second client's usage and both quota/speed settings
   should remain unchanged.
6. Consume some data, then increase the quota. Usage should stay the same.
   Lower it below usage: access should stop. Increase it again: access
   should resume with the old usage. Temporarily set zero/unlimited and
   restore the original quota; earlier usage should remain recorded.
7. With a quota larger than 32 MiB, transfer more than one block in either
   direction. A short pause at the boundary is expected. If shell access is
   available, stopping the quota daemon should prevent spending beyond the
   current reservation.
8. Verify piggyback coalescing: with two active clients (> 64 MiB quota),
   consume ~26 MiB on the second client (<= 8 MiB left in its block), then
   exhaust the first client's 32 MiB block. Both counters should refill to
   32 MiB in a single flash update (`/etc/shaper-quota.state` mtime changes once).
9. Reload the firewall, then refresh usage. It should restore the recent
   RAM snapshot; any discrepancy should be limited to traffic since the
   previous snapshot. Normal shaper Save & Apply should preserve live usage.
10. Reboot after using part of a block. Usage should advance to the saved
    reservation boundary, by at most 32 MiB per client. Small test quotas
    may be fully consumed by this; Reset restores access.
11. Test month rollover using an isolated test clock, if shell access is
    available. Moving to the next month should reset each device once;
    a second check in that month must retain subsequent usage. A backward
    or pre-NTP clock must not grant another reset. Restore NTP afterward.
12. Reapply download/upload speed limits on both a Wi-Fi client and a wired
    LAN client (in Router/NAT mode) and verify HTB + FQ-CoDel limit both while
    LuCI (`http://192.168.0.1/`) stays fast (via priority bypass class `1:3`).
    Run `wifi reload` and verify `hotplug.d/net/95-shaper` restores HTB rules
    on `wlan0`. Bounce WAN (`ifdown wan; ifup wan`) and verify
    `hotplug.d/iface/95-shaper` restores upload HTB rules on WAN egress.
    Repeat a quota-only test with every speed limit zero to confirm quota
    enforcement remains active.
13. Verify **Dashboard** (`admin/dashboard`), Light/Dark theme toggle, mobile
    layout, search/filter chips, and post-sysupgrade `uci-defaults` invariants
    (Flow Offloading disabled in `firewall.@defaults[0]`, static DHCP leases
    outside dynamic pool).

Optional read-only diagnostics from the router:

```sh
uname -r
cat /etc/shaper-quota.state
cat /var/run/shaper-quota.status
ls /proc/net/xt_quota
iptables -t filter -S FORWARD
iptables -t filter -S SHAPER_QUOTA
iptables -t mangle -S SHAPER_Q_MARK
iptables -t mangle -S SHAPER_MARK
tc -s qdisc show
tc -s class show dev wlan0
logread -e shaper
```

Status rows start with `dev MAC total used remaining blocked`; the last two
fields are the current reservation endpoint and whether its counter is live.
All amounts are bytes. The persistent `charged` value is reserved consumption
after power loss, not an exact live usage reading.
