# DPI-Bypass

A one-click Windows deployer that defeats SNI-based TLS filtering on campus,
hostel, and office Wi-Fi networks, at **zero added latency** — no VPN, no
proxy, traffic still goes direct to the real servers.

Built around [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS,
with auto-tuning, hands-off install, and a full post-mortem of how the
underlying network block was reverse-engineered.

Tested in production on `KIIT-WIFI-DU` — see
[`KIIT-wifi-bypass-report.md`](KIIT-wifi-bypass-report.md) for the full
measurement-backed analysis of the network's filtering mechanisms.

---

## What it unblocks

Verified end-to-end: TCP connects → TLS completes → page renders in a real
browser (headless Edge/Chrome).

| Platform | Unblocked by this tool |
|---|---|
| Steam (store, community, API) | yes |
| Riot / Valorant (incl. friends list + party) | yes |
| Epic Games | yes |
| Battle.net | yes |
| Roblox | yes |
| Minecraft services | yes |
| EA gateway | yes |
| Ubisoft Connect | yes |
| Discord | **no — IP null-routed, needs a tunnel** |

Discord on many Indian campus networks is killed at the IP layer, not at the
SNI layer, and no DPI tool can fix that. The deployer detects it and reports
it separately.

---

## How it works, in one paragraph

Campus DPI reads the hostname out of the TLS ClientHello and kills matching
flows. GoodbyeDPI defeats that by injecting a **fake packet with a hand-set
TTL** — the packet travels far enough to desynchronise the filter's view of
the stream, then expires before reaching the real server. The real
ClientHello that follows no longer matches anything the filter is looking
for. No tunnel, no exit server, no proxy — your packets still go direct.

The right TTL depends on hop count to the filtering box, so the deployer
**auto-tunes it per network** rather than hard-coding a value.

---

## Quick start

Requires Windows 10/11 and administrator rights (UAC prompt).

1. Clone or download this repo.
2. Double-click `Deploy-DPIBypass.cmd`.
3. Approve the UAC prompt.
4. Wait a few minutes while it screens strategies and auto-tunes.

That's it. GoodbyeDPI is registered as a scheduled task that runs at boot and
at logon as SYSTEM, so you never have to think about it again.

Three Desktop shortcuts are created for manual control:

- `DPI-Bypass-START.cmd`
- `DPI-Bypass-STOP.cmd`
- `DPI-Bypass-STATUS.cmd`

### Uninstall

```
Deploy-DPIBypass.cmd /uninstall
```

Removes every component: the scheduled task, the WinDivert kernel service,
all binaries, all shortcuts, and any autostart registry entries.

### Flags

| Flag | Effect |
|---|---|
| `/uninstall` | Remove everything, install nothing. |
| `/allow-defender-exclusion` | Permit adding `%ProgramData%\DPIBypass` to Microsoft Defender exclusions (needed if Defender quarantines GoodbyeDPI during extraction). |
| `/purge-extras` | Also delete legacy `nettest` folders from a previous manual install. |

---

## Design notes

Every run is **idempotent**: before installing, the deployer purges every
trace of any previous setup — processes, scheduled tasks, the WinDivert
kernel service, install folders, Desktop shortcuts on every profile, and
autostart registry entries. Re-running the file always produces the same end
state.

A few things that cost a debugging round and are worth knowing:

- **`--max-payload` is never passed.** Chromium's post-quantum TLS
  ClientHello is ~1700 bytes; `--max-payload` makes GoodbyeDPI skip packets
  over 1200, so browsers stay broken while `curl` works. Extremely confusing
  failure mode.
- **Riot's friends / party list is XMPP-over-TLS on TCP 5223, not 443.**
  Every strategy therefore carries `--port 5223 --port 5222`.
- **`--set-ttl` depends on hop count**, so it's auto-tuned per network
  instead of hard-coded. TTL 4 is the sweet spot on KIIT; your network may
  differ.
- **Browser validation must run unelevated.** Chromium silently returns an
  empty DOM when launched from an elevated shell.
- **A stale WinDivert kernel service blocks startup.** The purge removes
  the service in addition to the folder.
- **Scheduled tasks are invisible to `Get-ScheduledTask` when unelevated**,
  so task cleanup runs elevated and falls back to `schtasks.exe`.
- **`Start-Process -Verb RunAs -Wait` hangs forever** when the elevated
  child leaves a long-lived process running (which is the point of the
  installer). The parent polls a sentinel file in `%TEMP%` instead.

---

## What it cannot do

- **Cannot unblock IP null-routed destinations** (e.g. Discord on most
  Indian campus networks). Those need a tunnel whose exit IP is not on the
  blocklist. The companion report has a full walkthrough of building a free
  self-hosted WireGuard server on Oracle Cloud Mumbai (~39 ms, 10 TB/month
  egress) specifically for this case.
- **Cannot defeat networks that enforce a 443-whitelist with SNI
  inspection** (where any TCP 443 handshake without an accepted SNI is
  reset). This is a separate mechanism from plain SNI blocking — see §4a of
  the report. KIIT does enforce this, which is why every commercial VPN
  fails there even though GoodbyeDPI succeeds for non-VPN traffic.
- **Cannot help on networks without SNI-based filtering**, because there is
  nothing for it to desync.

---

## Antivirus

GoodbyeDPI uses a WinDivert driver to rewrite packets. Microsoft Defender
and several other AV engines flag packet-manipulation tools as
"potentially-unwanted software". That's expected, and the deployer does not
touch your AV settings without explicit consent. If Defender quarantines
the download, re-run with `/allow-defender-exclusion` to add a scoped
exclusion for the install folder only.

---

## Policy / acceptable use

Routing around a campus filter very likely breaches your institution's
acceptable-use policy, and WPA2-Enterprise ties every session to your
identity. That's an institutional risk, not a technical one — worth knowing
before you run this 24/7 from your dorm.

This project does not attack, scan, or disrupt any network. It only changes
how **your own** machine sends its own TLS handshakes.

---

## Credits

- [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS — the
  underlying DPI-desync engine.
- [WinDivert](https://github.com/basil00/Divert) by Basil — the kernel-mode
  packet interception driver GoodbyeDPI builds on.

---

## License

MIT — see [`LICENSE`](LICENSE). GoodbyeDPI and WinDivert are distributed
under their own licenses.
