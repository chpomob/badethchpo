# BadEthChpo — BadUSB over Ethernet for CardputerZero

BadEthChpo is an Ethernet implant, in the spirit of a BadUSB but on the
network. Plug the RJ45 cable of a **M5Stack CardputerZero** and the selected
diagnostic deploys automatically. You can also pick the attack from the
keyboard, stop it, and follow its status and logs live on the screen.

Built with the official CardputerZero application template
(C++17 / LVGL / CMake), cross-compiled to aarch64 and packaged as a `.deb`
for the CardputerZero (Linux, Raspberry Pi CM0).

## Positioning: white-hat network audit

BadEthChpo is presented and used as a **network auditing tool**: you plug it
into a segment you own or are authorized to audit, and it runs diagnostics —
does my DHCP really hand out *my* gateway? does my firewall really filter?
are my web servers up to date?

- **Audience**: network owners, system/network administrators, security
  learners. The word "attack" denotes *standard audit techniques* (rogue
  DHCP, ARP spoofing, …), not an intent to break things.
- **Scope**: BadEthChpo only acts on the segment it is plugged into. Rule of
  thumb: audit what you own or are authorized to audit. See
  [`DISCLAIMER.md`](DISCLAIMER.md) (EN/FR) for the full positioning, exploit
  provenance and liability.
- **Purpose-built exploits**: everything is written from scratch from public
  advisories (NVD) and published proof-of-concept mechanics — no vendor code
  copied. CVE identifiers and version ranges are facts.
- **No data leaves the segment**: no telemetry, no account.

## Installation on the CardputerZero

```bash
# on the CardputerZero itself (or via scp + ssh)
sudo dpkg -i BadEthChpo_1.1.0_rev1_arm64.deb
sudo systemctl enable --now badethchpo
```

The package installs `/usr/bin/badethchpo`, a systemd service and the
assets. Layer-2 attacks use raw sockets: the service runs as root, nothing
else to configure.

## Usage

The app has 3 simple screens, in this order: **Attacks → Detail → Result**.

| Key | Action |
|-----|--------|
| `Z` / `C` or ← / → | Pick an attack (Attacks screen) |
| `5` (or Enter) | Launch / stop the attack |
| `8` or `→` | Next screen (Attacks → Detail → Result → Attacks) |
| `ESC` | Back (Detail/Result → Attacks) |
| `A` | Toggle automatic deployment |
| `6` | Light / dark theme |
| `FN` + `H` | Help |
| `FN` + `J` | Screenshot |
| hold `ESC` / `4` | Quit |

**Typical flow**: plug the RJ45 cable → the status turns green ("Link:
plugged") → the selected attack deploys by itself → the app takes you
automatically to the **Result** screen: one big colored status (RUNNING /
WAITING / CABLE UNPLUGGED), a reminder of the attack's impact, a numeric
bilan and the latest events. Unplug → the attack stops cleanly.

The **Detail** screen explains each attack in plain language: what it does,
its impact, what the target needs, and the related CVE.

## The attacks

### Layer-2 infrastructure (they work on any unprotected segment)

| Id | Attack | Preconditions to be useful |
|----|--------|----------------------------|
| `rogue-dhcp` | **Rogue DHCP + DNS** (default): the target takes us as gateway and resolver → real MITM (we forward + NAT in switch mode; blackhole on a direct connection with no uplink) | unprotected switch port or direct connection; the target must request a DHCP lease |
| `arp-spoof` | ARP impersonation: answers every ARP request claiming the queried IP | IPv4 targets accepting unsolicited ARP replies |
| `dhcp-starve` | DHCP starvation: exhausts the pool, then serves the orphans | DHCP server with a limited pool |
| `ipv6-ra` | IPv6 RA spoof: priority RA + RDNSS, steals the IPv6 default route | IPv6 active on the segment |
| `vlan-hop` | VLAN double-tag hop: probes all VLANs from the native VLAN | switch allowing double tagging |
| `stp-root` | STP root hijack: priority-0 BPDUs, we become the STP root | network with STP active |
| `lldp-ghost` | LLDP ghost neighbor: phantom neighbor in the switch inventories | switches with LLDP |

### Recent, CVE-based (2023–2026, verified against NVD and public PoCs)

Each attack first sweeps the local /24 in parallel, only fires at hosts that
answer, and logs its verdict.

| Id | CVE | Target | Functional verdict |
|----|-----|--------|--------------------|
| `regresshion` | CVE-2024-6387 | OpenSSH 8.5p1–9.7p1 on glibc | SSH banner + version analysis (full RCE needs 60–8192 s of timing, unrealistic continuously on a CM0: detection + verdict) |
| `citrix-bleed` | CVE-2023-4966 | Citrix ADC/Gateway (NetScaler) | 24 KiB Host header on `/oauth/idp/.well-known/openid-configuration` → memory leak + session cookie |
| `citrixbleed2` | CVE-2025-5777 | NetScaler ADC/Gateway 13.x/14.x | 24 KiB Host header on `/nf/auth/startwebview.do` → OOB memory dump, `NSC_*` cookies |
| `palo-alto-3400` | CVE-2024-3400 | PAN-OS GlobalProtect | SESSID injection → file creation verified by GET (200/403 = vulnerable) |

### 2026 wave: CVEs discovered by AI

| Id | CVE | Target | Functional verdict |
|----|-----|--------|--------------------|
| `nginx-h2` | CVE-2026-123633 + CVE-2026-123007 | NGINX OSS < 1.30.7 with HTTP/2 (found by GPT models in ~90 min, CVSS 9.2) | version verdict + real trigger: h2 preface + SETTINGS, WINDOW_UPDATE flood past the 2³¹−1 threshold, observation of the worker crash/reset/GOAWAY |
| `php2shell` | CVE-2026-109618 + CVE-2026-109619 | PHP < 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (AI-found, exploited in the wild before disclosure) | `X-Powered-By: PHP/x.y.z` verdict + stress POST (the bugs depend on memory state, so the version verdict is the signal) |
| `ipv6-conntrack` | CVE-2026-139281 | Linux with netfilter/conntrack (21-year-old bug, Dec 2026) | sends fragmented IPv6 packets with 40 HBH headers: conntrack records the wrong flow, the stateful firewall lets it through |

### Combos

| Id | Composition | Use |
|----|-------------|-----|
| `combo-full-chain` | rogue DHCP+DNS (positioning, background) + the 6 CVE probes in sequence + ipv6-conntrack continuously | position → detect → exploit in a single attack. In-the-wild confirms the pattern: PHP2Shell + Fragnesia chained to root a firewall (Oct 2026) |

Note: the 18-year-old UEFI flaw found by Google+Anthropic (Dec 2026, Secure
Boot bypass) is firmware, not network — out of BadEthChpo's scope.

No junk attacks: every module declares its preconditions
(`AttackInfo::requires`) and its verdict is conditioned on a real detection
(banner, HTTP status code, dump contents).

## Build

Toolchain without sudo (pip venv + Bootlin toolchain):

```bash
python3 -m venv .tools-venv && .tools-venv/bin/pip install cmake ninja
# aarch64 toolchain (GCC >= 14 required: the BSP headers are glibc 2.41/GCC 14)
# https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/
export PATH=$HOME/xyrion/tools/aarch64--glibc--stable-2026.08-1/bin:$HOME/xyrion/.tools-venv/bin:$PATH

cmake --workflow --preset cp0-cross-package   # -> dist/BadEthChpo_1.1.0_rev1_arm64.deb
```

The BSP sysroot (sdk_bsp v0.0.4) is downloaded automatically by the
toolchain file on the first configure.

### Tests and desktop simulator

```bash
cmake --preset linux-x86-64 -DBADETH_BUILD_TESTS=ON \
  -DCMAKE_PREFIX_PATH="<freetype-local/usr>;<fmt-local>"
cmake --build --preset linux-x86-64-rel
./build/linux-x86-64/Release/badeth_engine_tests        # engine logic
./build/linux-x86-64/Release/badeth_frames_tests        # frame builders
sudo ./build/linux-x86-64/Release/badeth_l2_smoke_tests # DHCP + ARP handshake (CAP_NET_RAW)
./build/linux-x86-64/Release/badeth_cve_smoke_tests     # regreSSHion on the local /24
./build/linux-x86-64/Release/badeth_result_summary_tests# human-readable result digest
BADETH_DEMO=1 ./build/linux-x86-64/Release/badethchpo   # UI demo + screenshots (menu/detail/result)
```

## Architecture

```
src/badeth/
  attack.h              # framework: AttackInfo, Attack, AttackContext, registry
  attack_engine.cpp     # engine: auto-deploy on link-up, worker thread, log ring
  link_monitor.cpp      # polls /sys/class/net (500 ms), detects eth*/end*
  attacks/
    raw_socket.h        # minimal AF_PACKET + checksums + iproute2 helpers
    frames.cpp          # pure builders: ARP, DHCP, RA, BPDU, LLDP, double-tag 802.1Q
    l2_attacks.cpp      # 7 infrastructure attacks
    cve_attacks.cpp     # 4 CVE attacks (2023-2025)
    ai_attacks_2026.cpp # 3 CVE 2026 (AI-found) attacks + full-chain combo
    http_probe.h        # shared helpers: parallel /24 sweep, HTTP/TLS client
    demo_attack.cpp     # engine demo
src/view/screens/       # LVGL UI: attack list, detail, result
src/app/app.cpp         # wiring: link monitor -> engine, global keyboard
tests/                  # engine, frames, L2 smoke (sudo), CVE smoke
```

## Known limits

- regreSSHion: detection + verdict (timing RCE is unrealistic on a CM0).
- The CVE sweep covers the interface's /24; on a direct connection without a
  DHCP server the target may have no IPv4 (use `rogue-dhcp`).
- Layer-2 attacks require CAP_NET_RAW (the systemd service runs as root: OK).
- On-device test to do: `sudo dpkg -i` + plug the RJ45 into a switch or a PC,
  verify auto-deployment and the logs.

## License and publication

BadEthChpo is **WTFPL v2** (the M5Stack template portions keep their MIT
notice, reproduced in THIRD-PARTY-LICENSES.md). Publication is straightforward
as long as the following are respected — the full inventory is in
[`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md):

1. **Keep `LICENSE` and `THIRD-PARTY-LICENSES.md`** in the repository AND in
   the package (they are installed under `/usr/share/doc/badethchpo/`).
2. **Trademarks**: M5Stack/CardputerZero and the attack names (regreSSHion,
   Citrix Bleed, PHP2Shell…) are cited descriptively — disclaimer included in
   THIRD-PARTY-LICENSES.md. Do not use M5Stack logos.
3. **Do not relicense on their behalf**: LVGL/fmt (MIT), OpenSSL 3 (linked
   dynamically, provided by the runtime), Kenney fonts (CC0) + Phosphor (MIT).
4. **No data collected**: no telemetry, nothing to declare under GDPR.

See [`PUBLISHING.md`](PUBLISHING.md) for the CardputerZero AppStore release
procedure.

## License

**WTFPL v2** — see [`LICENSE`](LICENSE). Portions derived from the M5Stack
CardputerZero template keep their original MIT notice (reproduced in
[`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)), and the Phosphor font
keeps its MIT notice (`assets/fonts/LICENSE.txt`) — that is all those
licenses require. See also [`DISCLAIMER.md`](DISCLAIMER.md) for positioning
and liability.