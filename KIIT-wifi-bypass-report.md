# KIIT Hostel Wi-Fi — Block Analysis & Bypass Options

Measured live on `KIIT-WIFI-DU`, 19 Nov 2026, from a client on the hostel VLAN.
All results below are from tests run on this machine, not from vendor claims.

> **Redaction note.** The client's private address, both campus egress IPs,
> the internal DNS address, and the local Windows username have been
> replaced with placeholders. Autonomous-system numbers and public
> infrastructure IPs (Cloudflare, Google, Akamai, Discord, Proton, Tor
> directory, ZeroTier, etc.) are unchanged — they are already public and
> they are what the analysis actually depends on.

---

## 1. How the network actually blocks things

The headline: **this is not a protocol block and not a DNS block.** It is a
destination blocklist with two enforcement mechanisms. Every port I tested is open.

| Property | Result |
|---|---|
| Egress (dual WAN, per-flow) | AS137282 (KIIT) and an Airtel upstream |
| Cloudflare edge served | `colo=DEL` (Delhi) |
| HTTP proxy configured | None — transparent inline DPI |
| TCP ports open | 80, 443, 53, 587, 2052/2053/2082/2083/2086/2087/2095/2096, 6697, 8080, 8443, 8880, 853 |
| TCP ports blocked | **22 (SSH)**, **123 (NTP)** |
| UDP ports open | 53, **443**, 3478, 80, 19302 — verified with bidirectional STUN replies |
| ICMP | Blocked entirely (0/10 replies from 1.1.1.1, 8.8.8.8, 9.9.9.9) |
| External DNS (UDP 53) | **Fully open and NOT hijacked** — 8.8.8.8 / 1.1.1.1 / 9.9.9.9 / 208.67.222.222 all return genuine, distinct answers |
| Internal DNS (RFC1918 address) | Does not respond at all from this VLAN |
| DoH (HTTPS) | Blocked for every provider tested, by SNI |
| Local account | Current user **is** in Administrators (unelevated shell) — driver installs possible via UAC |

### Mechanism A — SNI blocklist (RST injection / handshake drop)

Proven by connecting to the **same IP** with a blocked vs. an innocuous SNI:

| Target IP | SNI sent | Result |
|---|---|---|
| `23.204.254.122` (Akamai) | `store.steampowered.com` | TLS reset |
| `23.204.254.122` (same IP) | `www.akamai.com` | **TLS OK in 173 ms — and the server returned Steam's own certificate** |
| `141.101.113.18` | `api.cloudflareclient.com` | handshake dropped (timeout) |
| `141.101.113.18` (same IP) | `www.cloudflare.com` | **TLS OK in 106 ms** |
| `104.16.248.249` | `cloudflare-dns.com` | TLS reset |
| `104.16.248.249` (same IP) | `www.cloudflare.com` | **TLS OK in 45 ms** |

The packets reach the server fine. The firewall is reading the hostname out of the
TLS ClientHello and killing the flow. This is defeatable locally (see §3.4).

### Mechanism B — IP null-route (no SYN/ACK at all)

| Destination | Result |
|---|---|
| `162.159.128.0/19` — discord.com, gateway.discord.gg, cdn.discordapp.com, media.discordapp.net | **All TCP timeout, even with an innocuous SNI** |
| `66.22.196.1`, `66.22.197.1`, `66.22.198.1`, `66.22.244.1` — Discord voice/media (AS49544) | All TCP timeout |
| `162.159.192.1`, `.193.1`, `.195.1`, `.204.1` — Cloudflare WARP endpoints | All blackholed |
| `raw.githubusercontent.com` | Blackholed |
| ZeroTier root `50.7.252.138` | Blackholed |

**Correction (later testing):** Discord is the *only* thing on this list that matters,
and the only true IP block among the services you care about. Steam's connection
manager is **not** blocked — `cm1-sin1.steamserver.net:27017` returns a TCP **RESET**,
which means the host is reachable and merely has that port closed. An earlier test
counted RESET and TIMEOUT together as "unreachable", which was wrong. Note also that on
this network a *closed* port times out even for known-good hosts (`google.com:4567` and
the local gateway both time out), so timeout alone never proves a block.

**No DNS change, hosts-file edit, SNI trick, or DPI tool can ever fix Discord here.**
The route itself is dead. Discord requires a tunnel that exits off-campus. Full stop.

### Why your two VPNs died

- **Cloudflare WARP** is blocked twice over: the registration API
  (`api.cloudflareclient.com`) is SNI-dropped, *and* the data-plane endpoints in
  `162.159.192.0/24` are null-routed. I confirmed both: `warp-plus --scan` never got
  past "attempting TLS dial", and `wgcf register` failed with
  `WARP TLS handshake: context deadline exceeded`.
  Useful detail: **`188.114.96.0/24` through `188.114.99.0/24` are still reachable**,
  so WARP's data plane is not fully blocked — only its primary range and its API.
- **Proton VPN**: its website and API are *not* blocked (`protonvpn.com` 170 ms,
  `api.protonvpn.ch` 190 ms both reachable). So what failed was its server IPs or the
  chosen protocol — not Proton as a whole. Retrying with a different protocol is worth
  one attempt (see §3.2).

---

## 2. Latency map — where to put a tunnel exit

TCP handshake RTT, 7 samples each (ICMP is blocked, so this is the honest measure).
**Minimum** is the number that matters; avg/jitter are inflated by the Wi-Fi.

| Region | min RTT | jitter |
|---|---|---|
| **Vultr Mumbai** | **30.6 ms** | 103 ms |
| **Oracle Mumbai** | **38.7 ms** | 48 ms |
| GCP Mumbai | 38.8 ms | 44 ms |
| AWS Mumbai | 39.3 ms | 1092 ms |
| Cloudflare Delhi | 39.8 ms | 78 ms |
| AWS Hyderabad | 44.0 ms | 38 ms |
| Oracle Hyderabad | 50.6 ms | 56 ms |
| DigitalOcean Bangalore | 57.1 ms | 61 ms |
| Oracle Singapore | 59.4 ms | 73 ms |
| AWS Singapore | 66.4 ms | 1021 ms |
| Vultr Bangalore | 68.6 ms | 99 ms |
| Vultr Singapore | 76.6 ms | 103 ms |
| Oracle Seoul | 136.8 ms | 179 ms |

**Mumbai is the answer** — ~31–39 ms. A Mumbai exit costs you almost nothing versus
direct, because Indian game servers are mostly in Mumbai anyway.

### Actual UDP path quality — better than the TCP numbers suggested

A sustained 40-probe UDP test (the traffic type games actually use) came back clean:

```
UDP samples=40/40   loss=0%   min=41.8ms   avg=58ms   p95=78ms   max=166.5ms   mean-jitter=17.4ms
```

**0% packet loss and 17 ms jitter at ~42 ms base latency is perfectly playable.** The
1000 ms outliers in the TCP table above were connection-setup spikes (SYN retransmits),
not sustained path quality, so an earlier claim that the Wi-Fi would dominate your
in-game ping was overstated. The link is 573 Mbps at 80% signal on 5 GHz 802.11ax.
Gameplay traffic has a good path here; the problem was never bandwidth or loss.

---

## 3. Options, ranked by what the tests support

### 3.1 — Best: self-hosted WireGuard on Oracle Cloud Always Free (Mumbai)

Why this wins: your own public IP is on nobody's blocklist, UDP is wide open on this
network (verified), Mumbai measured 38.7 ms, and Oracle's free tier is free forever
with 10 TB/month egress — not a trial.

Caveats up front: Always Free compute only exists in your **home region, chosen once at
signup and never changeable** — pick *India West (Mumbai)*. The ARM shape is now
2 OCPU / 12 GB (reduced from 4/24) and often returns "Out of host capacity"; the AMD
`VM.Standard.E2.1.Micro` shape is also Always Free and is more than enough for
WireGuard.

1. Sign up at <https://www.oracle.com/cloud/free/> — home region **India West (Mumbai)**.
   ([Always Free resource limits](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm))
2. Create a VM: Ubuntu 24.04, shape `VM.Standard.A1.Flex` (2 OCPU/12 GB) or
   `VM.Standard.E2.1.Micro` if capacity is unavailable. Assign a public IPv4.
3. VCN → Security List → add **Ingress: UDP, source `0.0.0.0/0`, port 443**.
4. Oracle's Ubuntu images also ship a restrictive local firewall — on the VM:
   ```bash
   sudo iptables -I INPUT 1 -p udp --dport 443 -j ACCEPT
   sudo netfilter-persistent save
   ```
5. Install WireGuard (interactive script, run **on the VM** — campus blocks
   `raw.githubusercontent.com` but the VM doesn't):
   ```bash
   curl -O https://raw.githubusercontent.com/angristan/wireguard-install/master/wireguard-install.sh
   chmod +x wireguard-install.sh && sudo ./wireguard-install.sh
   ```
   Choose **port 443/UDP** (it blends in with QUIC) and `1.1.1.1` for DNS.
   Source: <https://github.com/angristan/wireguard-install>
6. On Windows install the official client <https://www.wireguard.com/install/> and
   import the generated `.conf`. Add `MTU = 1380` under `[Interface]` if you see
   stalls on large transfers.

**Split tunnelling for lowest ping** — route only what's actually blocked through the
tunnel and leave everything else direct. In the client config:
```ini
[Peer]
# Discord web/API/CDN + Discord voice & media (AS49544)
AllowedIPs = 162.159.128.0/19, 66.22.192.0/18
```
Use `AllowedIPs = 0.0.0.0/0` instead if you want everything tunnelled (simpler, and
needed for Steam's connection manager).

**If plain WireGuard ever gets signature-detected** (the one thing I could not test
without a server of my own), swap the transport without changing providers:
- **AmneziaWG** — WireGuard plus junk/padding packets, same speed class:
  <https://github.com/amnezia-vpn/amnezia-client>
- **Hysteria2** — QUIC masquerading as HTTP/3 on UDP 443, explicitly built to hold up
  under packet loss, which suits a congested hostel AP: <https://v2.hysteria.network/>

Alternatives to Oracle with Mumbai regions: AWS Free Tier (12 months,
<https://aws.amazon.com/free/>), Azure (12 months, Central India), or a paid ~₹350/mo
Vultr Mumbai box, which measured the single best RTT at 30.6 ms.

### 3.2 — No VPS: Proton VPN Free, Singapore

Proton's infrastructure is reachable from campus, so this deserves one more attempt
before you write it off. Free tier covers 10 countries; **Singapore** is your nearest
at ~59–77 ms — fine for Discord voice and text, mediocre for competitive gaming.

- Free plan and locations: <https://protonvpn.com/free-vpn>
- In the Windows app: **Settings → Protocol**. Try in this order: WireGuard UDP →
  WireGuard TCP → **Stealth** (TLS-over-443, built specifically to defeat DPI like
  this). Guide: <https://protonvpn.com/support/how-to-change-vpn-protocols>
- Free plan has no India server, so expect ~60–90 ms, one device at a time.

### 3.3 — No VPS: Tailscale exit node via a machine at home

Verified reachable from campus: `controlplane.tailscale.com` (187 ms) and
`derp1.tailscale.com` (251 ms). Free for personal use, up to 100 devices. Install
Tailscale on a PC at home that stays on, advertise it as an exit node, and select it
from your laptop. Your ping becomes your RTT to home — good if home is in Odisha or
nearby, bad otherwise.
Setup: <https://tailscale.com/kb/1103/exit-nodes>

### 3.4 — Zero-latency fix for the SNI-blocked half — THIS IS WHAT UNBLOCKS GAMES

**This section was significantly revised after further testing. Read the correction in
§3.4b: nearly every game platform is SNI-blocked, not IP-blocked, so this is the fix
for gaming — not just for websites.**

Because Mechanism A only inspects the first few bytes of the ClientHello, chopping that
handshake into tiny TCP segments defeats it **with no tunnel and no added latency**.
I verified this with a local Xray fragmentation proxy — no server involved, traffic
still goes direct:

| Fragment size | steamcommunity | steam store | cloudflare-dns | WARP API | google (control) |
|---|---|---|---|---|---|
| **1–3 bytes** | **200** | **200** | **400** | **404** | 204 |
| **2–5 bytes** | **200** | **200** | **400** | **404** | 204 |
| 10–20 bytes | 000 | 000 | 000 | 404 | 204 |
| 40–60 bytes | 000 | 000 | 000 | 404 | 204 |

(`000` = blocked; `200/400/404` = TLS completed. Baseline with no proxy: all `000`.)
So the DPI reassembles roughly 5–10 bytes and no more. Fragments of ≤5 bytes get through.

**Honest caveat:** on a later re-run the same config got Steam through only
intermittently while `dns.google`, `api.cloudflareclient.com`, `epicgames.com` and
`1337x.to` kept working. Treat DPI desync as a convenience for websites, not as a
dependable transport. For anything you rely on, use the tunnel in §3.1.

For system-wide coverage (fixes game clients, not just browsers) you need a packet-level
tool, which needs admin:
- **GoodbyeDPI**: <https://github.com/ValdikSS/GoodbyeDPI> — **this is what I installed,
  see §3.4b for the exact working arguments.**
- **zapret / winws**: <https://github.com/bol-van/zapret>. More actively maintained, but
  Windows Defender quarantines the release archive as potentially-unwanted software
  ("the file contains a virus or potentially unwanted software" on extraction), so it
  needs a Defender exclusion to use. Not required, since GoodbyeDPI works here.

To reproduce exactly what I tested (SOCKS5 proxy, no admin needed),
with [Xray-core](https://github.com/XTLS/Xray-core):
```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    { "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
      "settings": { "udp": true, "auth": "noauth" } }
  ],
  "outbounds": [
    { "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4",
        "fragment": { "packets": "tlshello", "length": "1-3", "interval": "1-2" }
      },
      "streamSettings": { "sockopt": { "tcpNoDelay": true } } }
  ]
}
```
Run `xray run -c frag.json`, then point a browser at SOCKS5 `127.0.0.1:10808`.
Docs: <https://xtls.github.io/config/outbounds/freedom.html>

### 3.4b — CORRECTION: the games are SNI-blocked, and GoodbyeDPI fixes them (INSTALLED)

My first read of this network was wrong on one important point. I assumed game traffic
was either unblocked or IP-blocked. It is neither. Testing TLS completion rather than
just TCP connectivity showed that **the TCP handshake succeeds and then the TLS
handshake is killed** for essentially every gaming platform:

```
direct, no tools:                     tcp connected      TLS completed
  auth.riotgames.com                  0.27s              never (000)
  clientconfig.rpg.riotgames.com      0.22s              never (000)
  entitlements.auth.riotgames.com     0.26s              never (000)
  playvalorant.com                    0.29s              never (000)
  www.roblox.com / gamejoin.roblox.com 0.55s             never (000)
  api.epicgames.dev                   0.22s              never (000)
  battle.net                          0.23s              never (000)
  gateway.ea.com                      0.32s              never (000)
  public-ubiservices.ubi.com          0.30s              never (000)
  sessionserver.mojang.com            0.29s              never (000)
  api.steampowered.com                0.28s              never (000)
  cdn.steamstatic.com                 0.38s              0.60s  -> HTTP 200 (not blocked)
```

That is Mechanism A, so a DPI tool is the correct fix — and it costs zero added latency
because traffic still goes direct to the real servers.

**What actually defeats this DPI:** not fragmentation. I swept both tools:

| Strategy | Result |
|---|---|
| GoodbyeDPI `-e 2 --native-frag` (pure fragmentation) | fails on everything |
| GoodbyeDPI `-e 1 --native-frag --reverse-frag` | fails on everything |
| GoodbyeDPI `-6` (`--wrong-seq`) | fails on everything |
| ByeDPI split / disorder / OOB / SNI-relative splits | fails on everything |
| GoodbyeDPI `-5` (`--auto-ttl`) | **11 of 17 unblocked** |
| GoodbyeDPI `-f 2 -e 2 --set-ttl 4 --reverse-frag --max-payload` | **15 of 17 unblocked, zero collateral damage** |
| `--set-ttl 6` / `--auto-ttl 1-4-10` | 14/17, and they break normal browsing |

So the working primitive is a **fake packet with a hand-set TTL of 4**: it travels far
enough to desynchronise the campus DPI's view of the stream, then expires before
reaching the real server. TTL 4 is the sweet spot here; 6 and 8 start breaking
ordinary sites.

**Installed configuration:**

```
%USERPROFILE%\nettest\gdpi\goodbyedpi-0.2.2\x86_64\goodbyedpi.exe
    -f 2 -e 2 --set-ttl 4 --reverse-frag
```

Scheduled task **GoodbyeDPI** runs it as SYSTEM with highest privileges, triggered both
at startup and at logon, with automatic restart on failure.

#### The `--max-payload` trap (cost me a round of debugging — note it)

The first config included `--max-payload`, and with it `curl` worked perfectly while
**the browser still failed on every blocked site.** The cause:

- `--max-payload` makes GoodbyeDPI ignore any TCP packet with a payload over 1200 bytes,
  as a CPU optimisation.
- Chromium (Edge/Chrome) now negotiates **post-quantum key agreement
  (X25519MLKEM768)** by default, which pushes its TLS ClientHello to roughly 1700 bytes.
- So the browser's ClientHello was above the threshold, GoodbyeDPI skipped it, no desync
  was applied, and the DPI killed it. `curl` uses Schannel with a ~500-byte ClientHello,
  stayed under the limit, and worked — which is why command-line tests looked fine while
  real browsing stayed broken.

**Dropping `--max-payload` fixed it.** Verified in the actual browser engine
(headless Edge, DOM size and page title):

| Site | With `--max-payload` | Without it |
|---|---|---|
| `store.steampowered.com` | 0 bytes | **964,762 bytes — "Welcome to Steam"** |
| `playvalorant.com` | 0 bytes | **1,090,569 bytes — "VALORANT"** |
| `www.roblox.com` | 0 bytes | **188,712 bytes — "Roblox: Play Free Online Games"** |
| `www.google.com` (control) | 347,139 bytes | 347,139 bytes — unchanged |

If you ever see "curl works but my browser doesn't" with a DPI tool, this is the first
thing to check. Disabling QUIC/HTTP3 was *not* the problem — I tested
`--disable-quic` and it made no difference either way.

**Verified after install, direct with no proxy and no VPN:**

| Endpoint | Before | After |
|---|---|---|
| `auth.riotgames.com` | 000 | **404** (TLS in 0.20s) |
| `clientconfig.rpg.riotgames.com` | 000 | **200** |
| `entitlements.auth.riotgames.com` | 000 | **307** |
| `playvalorant.com` | 000 | **307** |
| `store.steampowered.com` | 000 | **200** |
| `steamcommunity.com` | 000 | **200** |
| `api.steampowered.com` | 000 | **404** |
| `account-public-service-prod.ol.epicgames.com` | 000 | **404** |
| `battle.net` | 000 | **301** |
| `www.roblox.com` | 000 | **200** |
| `api.minecraftservices.com` | 000 | **403** |
| `public-ubiservices.ubi.com` | 000 | **404** |
| `gateway.ea.com` | 000 | **404** |
| google / youtube / cloudflare (controls) | 204/200/200 | 204/200/200 — unchanged |
| `discord.com` | 000 | **000 — still blocked, as expected** |

Any non-`000` code means the TLS handshake completed; 404/403/301/307 are just what
those API roots return to a bare `GET`.

**What this does and does not do for Valorant.** Riot's login, entitlements and client
config all work now, and gameplay runs over UDP, which was never blocked and measured
0% loss at 42 ms. So Valorant should log in and play. Two honest caveats: I verified
Riot's *endpoints*, not a real match, so launch it and confirm; and
`pas.si.riotgames.com` still returned 000 in the sweeps, though that host also refuses
TCP 443 outright, which suggests a DNS oddity rather than a block.

#### The Valorant party / friends list needs port 5223 as well

Symptom: Valorant logs in, matchmakes and plays normally, but the friends list
and party panel stay permanently empty.

Cause: Riot's social layer is **XMPP over TLS on TCP 5223**, not 443. GoodbyeDPI
only inspects ports 80 and 443 unless told otherwise, so the chat connection was
never desynced and kept getting reset. Everything the game needs to *launch* runs
on 443, which is why matchmaking worked while the party list did not.

Riot's own log gives the exact host:

```
SDK: chat: Received config "affinities": {"asia":"jp1.chat.si.riotgames.com", ...}
SDK: mailbox: Received affinity asia for service mailbox
```
`%LOCALAPPDATA%\Riot Games\Riot Client\Logs\*_Riot Client.log`

So on this account the chat server is `jp1.chat.si.riotgames.com:5223` (region
`asia` maps to `jp1`). All the chat hosts live in Cloudflare's `172.65.0.0/16`,
and they are SNI-blocked rather than IP-blocked: TCP connects, then TLS is reset.

Measured, with everything else held constant:

| Arguments | chat 5223 | riot auth 443 | PAS 443 | steam 443 | google 443 |
|---|---|---|---|---|---|
| `-f 2 -e 2 --set-ttl 4 --reverse-frag` | **FAIL** | OK | OK | OK | OK |
| `... --port 5223` | **OK** | OK | OK | OK | OK |
| `... --port 5223 --port 5222` | **OK** | OK | OK | OK | OK |
| `-f 2 -e 2 --set-ttl 3 --reverse-frag --port 5223` | **OK** | OK | OK | OK | OK |

Applied configuration:

```
goodbyedpi.exe -f 2 -e 2 --set-ttl 4 --reverse-frag --port 5223
```

The deployer now appends `--port 5223 --port 5222` to **every** candidate
strategy, includes the chat host in its baseline scan at the right port, and
never picks the 5223 host for the browser check (you cannot browse to it).

#### Starting and stopping it

It starts by itself at boot and at logon — normally you do nothing.

Three shortcuts sit on the all-users Desktop (`C:\Users\Public\Desktop`), each
asking for UAC:
- **`DPI-Bypass-START.cmd`**
- **`DPI-Bypass-STOP.cmd`**
- **`DPI-Bypass-STATUS.cmd`** — also checks the chat port, not just 443

Keep only this set. An earlier manual install had also written START/STOP to
`%USERPROFILE%\OneDrive\Desktop`, which is why duplicates appeared; those have
been removed.

Check whether it's live at any time, from an ordinary terminal:
```powershell
Get-Process goodbyedpi        # a PID means it's running
```

From an admin PowerShell:
```powershell
Start-ScheduledTask -TaskName GoodbyeDPI          # start
Stop-Process -Name goodbyedpi -Force              # stop
Unregister-ScheduledTask -TaskName GoodbyeDPI -Confirm:$false   # remove entirely
```
If some other site stays blocked, retune the one number that matters:
`--set-ttl 3`, `5`, or `6` in place of `4`. The task's arguments live in Task Scheduler
under `GoodbyeDPI`.

### 3.5 — Reviving WARP (only if you have another network for 2 minutes)

WARP's data plane is still reachable on `188.114.96.0/24`–`188.114.99.0/24`; only its
API and its primary endpoint range are blocked. So:

1. On **mobile data / a hotspot**, run `wgcf register --accept-tos` then
   `wgcf generate` (<https://github.com/ViRb3/wgcf>) to get `wgcf-profile.conf`.
2. Edit the profile's `Endpoint` to a reachable address, e.g. `188.114.98.224:2408`
   (also try ports 500, 1701, 4500).
3. Import into the WireGuard Windows client on campus.

This gives a free tunnel on Cloudflare's Indian edge (~40 ms). Unverified end-to-end —
I could not complete step 1 from campus, which is precisely the problem.
`warp-plus` (<https://github.com/bepass-org/warp-plus>) has a built-in endpoint scanner
and will do the same job once it has an identity to work with.

### 3.6 — Browsing-only fallbacks (not for games or voice)

All three have reachable infrastructure from campus:
- **Psiphon** — `psiphon.ca` reachable (83 ms), free, no admin, auto-obfuscation: <https://psiphon.ca/>
- **Tor Browser** — directory authority `171.25.193.9:443` reachable (173 ms) and the
  Snowflake broker is reachable, so bridges are available if plain Tor fails:
  <https://www.torproject.org/download/>
- **VPN Gate** — I fetched the live list (96 volunteer servers). **No Indian servers**;
  Thailand nodes unreachable; Japan nodes reachable at 145–154 ms. Usable for text,
  useless for gaming, and operators log traffic: <https://www.vpngate.net/>

---

## 4. Things that will waste your time (measured, not guessed)

| Approach | Why it fails here |
|---|---|
| Changing DNS to 1.1.1.1 / 8.8.8.8 / Quad9 | External DNS already works and is not hijacked. DNS is not the block. |
| DoH / DoT / encrypted DNS | DoH is SNI-blocked; DoT port 853 opens but resolving was never the problem. Fixes nothing for Discord. |
| Hosts-file edits, SNI spoofing, any DPI tool | Discord is null-routed by IP. No hostname trick can route around a dead route. |
| Cloudflare WARP / Cloudflare One client as-is | API SNI-dropped **and** endpoint range blackholed. Confirmed dead. |
| SSH tunnels on port 22 | TCP 22 is blocked. Would need the server listening on 443. |
| ZeroTier | Root server `50.7.252.138` is blackholed. |
| Free VPN browser extensions / web proxies | Proxy only browser tabs — Discord's desktop app and games get nothing. |
| Public free V2Ray/VLESS config lists | Run by unknown operators, and `raw.githubusercontent.com` (where most lists live) is blocked. Don't put credentials through them. |

One practical note on Discord: its voice uses UDP, and Electron's
`--proxy-server=socks5://...` flag does not reliably carry WebRTC traffic. A SOCKS proxy
may get you Discord text while voice stays broken — another reason to prefer a real
tunnel (§3.1) over a proxy.

Steam detail: `cdn.steamstatic.com` is **not** blocked (direct HTTP 200), so game
downloads work once the client can log in. It's the store/community hostnames (SNI) and
the connection manager on port 27017 (IP) that are blocked.

---

## 4a. The real rule on port 443, and why every VPN failed

This is the most important finding of the whole investigation, discovered only
after trying to revive WARP and Proton.

Three probes against a Proton VPN server IP (`134.82.69.11:443`), with the DPI
bypass running, three attempts each:

| Probe | Result |
|---|---|
| Raw non-TLS bytes on TCP 443 | **RESET** 3/3 |
| TLS ClientHello with **no SNI** | **RESET** 3/3 |
| TLS ClientHello **with** an SNI (`protonvpn.com`) | **TLS_OK** |

**On TCP 443 this network only allows connections that begin with a genuine TLS
ClientHello carrying an acceptable SNI.** Anything else is reset on sight. That
is a whitelist, not a blacklist, and it is enforced regardless of destination.

That single rule explains every failure:

| Thing tried | Why it cannot work |
|---|---|
| Proton **Stealth** (`WireGuardTls`) | TLS without SNI → reset |
| Proton **WireGuard TCP** | raw bytes on 443 → reset |
| Proton **OpenVPN TCP** | TLS without SNI → reset |
| Proton **any UDP** protocol | no reply on 88, 443, 1224, 51820, 500, 4500 |
| Cloudflare **WARP / WireGuard** | UDP handshake answered with bogus 16-byte packets; 0 B ever received by the official client |
| Cloudflare **WARP / MASQUE h3** (UDP 443) | never completes, auto or pinned endpoint |
| Cloudflare **WARP / MASQUE h2** (TCP 443) | never completes — same 443 rule |
| **Discord** | IP null-route, independent of all the above |

Proton's own service log shows the mechanism plainly:

```
TCP dial result: <nil>                 <- TCP connects
TLS: Starting handshake
TLS: Handshake result: ... i/o timeout <- handshake killed
Disconnected, Error: 'AdapterTimeoutError', Port: 443, VpnProtocol: 'WireGuardTls'
```

### What this means for picking a solution

A tunnel only survives here if it either

1. **begins with a real TLS handshake carrying an allowed SNI**, then carries
   arbitrary traffic inside it — this is exactly what VLESS-Reality, Trojan and
   Psiphon's obfuscation do, and it is why **Psiphon worked** (verified:
   `discord.com/api/v9/gateway` → HTTP 200); or
2. **uses UDP to an IP that is not on the blocklist.** Generic UDP egress is
   open and healthy — verified STUN replies on UDP 19302, 3478, 443 and 80 to
   Google, Twilio, Nextcloud and Metered, with 0% loss and 17 ms jitter. The UDP
   failures were specific to Cloudflare's and Proton's ranges, not UDP itself.

Route 2 is the good one: **a self-hosted WireGuard server on a VPS whose IP
nobody has blocklisted.** That is the Oracle Cloud Mumbai option in §3.1, and it
is both free and the lowest latency available (~39 ms), because it needs no
obfuscation at all — the only reason commercial VPNs fail here is that their IP
ranges and handshakes are known and targeted.

## 4b. The deployer is idempotent

`Deploy-DPIBypass.cmd` purges every trace of any previous setup before installing,
so re-running it always produces the same end state. The purge phase removes:

| # | Removed |
|---|---|
| 1 | Processes: `goodbyedpi`, `ciadpi`, `winws`, `nfqws`, `warp-plus` (any location) |
| 2 | Scheduled tasks by known name **and** any task whose action points at those binaries |
| 3 | `WinDivert*` kernel services, via `sc.exe stop` + `sc.exe delete` |
| 4 | Install folders: `%ProgramData%\DPIBypass`, `%ProgramData%\GoodbyeDPI`, `*\nettest\gdpi` |
| 5 | `DPI-Bypass*` and `*GoodbyeDPI*` shortcuts on **every** profile's Desktop, OneDrive Desktop and Startup folder, plus the all-users ones |
| 6 | `Run` key autostart entries referencing those binaries (HKLM, HKCU, WOW6432Node) |
| 7 | `PostQuantumKeyAgreementEnabled` browser policy, if an earlier experiment set it |

Two of these were real bugs, not hypothetical tidiness:

- **The stale `WinDivert1.4` service.** Its `.sys` file lives inside the install
  folder. Deleting the folder while leaving the service registered gives you a
  service pointing at a missing driver, which can stop GoodbyeDPI from starting.
  The old script deleted the folder and left the service.
- **Scheduled tasks are invisible to `Get-ScheduledTask` when unelevated** —
  enumeration silently returns nothing and `schtasks /Query` says "Access is
  denied". Cleanup therefore runs elevated and falls back to `schtasks /Delete`.

Shortcuts are now written **only** to the all-users Desktop, which is what caused
the earlier duplicates (one install wrote to `OneDrive\Desktop`, another to
`C:\Users\Public\Desktop`, giving five icons).

### The installer used to hang after a successful install

Symptom: the window stopped at `A UAC prompt will appear - please approve it.`
and never moved on, even though the install had completed and games worked.

Cause: the parent used `Start-Process -Verb RunAs -Wait`. That does not simply
wait for the launched process — it places it in a **job object and waits for
every process in that job to exit**. The entire purpose of this installer is to
leave `goodbyedpi.exe` running, so the job never empties and the wait never
returns. The install succeeds; only the progress display is stuck.

Proof on this machine: `goodbyedpi.exe` had `ParentProcessId` 17404, a process
that no longer existed, while a `cmd.exe` from 10:39 was still alive hours later.
Orphaning the daemon does not remove it from the job, so the wait persisted.

Fix, two parts:

1. **No `-Wait`.** The parent generates a run id, passes it as `/run:<id>`, and
   polls a sentinel file (`%TEMP%\dpibypass_done.txt`) that the elevated phase
   writes on *every* exit path via a `Finish` function (8 call sites: installed,
   uninstalled, download-failed, defender-blocked ×2, exe-missing,
   nothing-sni-blocked, no-working-strategy). It has a 25-minute timeout and
   mirrors the elevated log live, so the window shows progress instead of
   looking frozen.
2. **The long-lived process is started through the Task Scheduler**
   (`Start-ScheduledTask`) rather than directly, so it is never a descendant of
   the installer, and it starts exactly the way it will at boot. A direct
   `Start-Process` remains as a fallback if the scheduler refuses.

Verified afterwards: `goodbyedpi.exe`'s parent is now `svchost.exe` (the
scheduler), and zero deployer shells remain after the run.

Retry state (`dpibypass_candidates.txt`, `dpibypass_baseline.txt`) lives in `%TEMP%`,
deliberately outside the install folder, so the purge can wipe the install folder
without destroying the data the browser-retry loop needs. The parent clears those
files at the start of every run, so a stale file cannot influence a later run.

Verified idempotent re-run over a working install:

```
purge removed 7 items
baseline sni=[store.steampowered.com:443 steamcommunity.com:443 api.steampowered.com:443
  auth.riotgames.com:443 clientconfig.rpg.riotgames.com:443 riot-geo.pas.si.riotgames.com:443
  jp1.chat.si.riotgames.com:5223 playvalorant.com:443 www.roblox.com:443 battle.net:443
  api.epicgames.dev:443 api.minecraftservices.com:443 gateway.ea.com:443
  public-ubiservices.ubi.com:443]   ip=[discord.com]
... 12 candidates screened ...
applying: -f 2 -e 2 --set-ttl 4 --reverse-frag --port 5223 --port 5222
task registered
```

The baseline seeing all 14 hosts blocked again is the proof that the purge really
removed the running bypass rather than measuring through it. End state afterwards:

| Check | Result |
|---|---|
| Riot chat/party 5223 | OK |
| Riot auth / clientcfg / PAS 443 | OK / OK / OK |
| Steam store / community 443 | OK / OK |
| Battle.net, Roblox 443 | OK, OK |
| Google (control) | OK |
| `discord.com` | TCP_TIMEOUT (expected, IP null-route) |
| `WinDivert1.4` service | freshly recreated |
| Desktop shortcuts | 3 on `C:\Users\Public\Desktop`, 0 anywhere else |
| `%USERPROFILE%\nettest\gdpi` | deleted |

## 5. Bottom line

1. **Games are done — GoodbyeDPI is installed and verified** (§3.4b). Riot, Steam,
   Epic, Battle.net, Roblox, Minecraft, EA and Ubisoft all complete TLS again, at zero
   added latency, with no VPN and no server. It auto-starts at boot.
2. **Discord still needs a tunnel**, because it is the one genuine IP null-route. Build
   the Oracle Mumbai WireGuard box on UDP 443 (§3.1): ~39 ms, free forever, and your own
   IP can't be blocklisted. Split-tunnel `162.159.128.0/19, 66.22.192.0/18` so only
   Discord goes through it and everything else stays direct.
3. **If you want Discord working today without a VPS**, Proton Free on Singapore with
   the Stealth protocol (§3.2) at ~60–90 ms.
4. **Gameplay network quality is fine**: 0% loss, 17 ms jitter, 42 ms base over UDP.
   Don't add a VPN for games — it would only raise your ping.

---

### A note on policy

Everything above is standard censorship-circumvention tooling and none of it attacks
KIIT's network. But routing around the filter very likely breaches the campus
acceptable-use policy, and WPA2-Enterprise means your sessions are tied to your
identity. That's an institutional risk, not a technical one — worth knowing before you
run a tunnel 24/7 from your hostel room.
