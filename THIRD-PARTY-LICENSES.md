# Third-party licenses & attributions

BadEthChpo is distributed under **WTFPL v2** (see `LICENSE`). Portions
derived from the M5Stack template remain under their original MIT notice,
reproduced below. This file inventories every third-party element included
or linked, so that publication (Git repository, `.deb`, CardputerZero
AppStore) carries no hidden attribution debt.

## Code

| Component | License | Use in BadEthChpo |
|-----------|---------|-------------------|
| [CardputerZero Template](https://github.com/CardputerZero/Template) (M5Stack CardputerZero Community) | MIT (notice below) | Application skeleton: MVVM/LVGL structure, CMake, toolchain, packaging. |

**Template MIT notice (preserved as the license requires):**

> Copyright (c) 2026 M5Stack CardputerZero Community
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in
> all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
> THE SOFTWARE.

| [LVGL](https://github.com/lvgl/lvgl) | MIT | UI framework (fetched at build time via CMake FetchContent, not shipped in the `.deb`). |
| [fmt](https://github.com/fmtlib/fmt) | MIT | Log formatting (fetched at build time, not shipped). |
| [OpenSSL](https://www.openssl.org/) 3 | OpenSSL License (Apache 2.0-compatible) | Linked dynamically for the HTTPS probes (ALPN h2, TLS SNI). Provided by the CardputerZero runtime (`libssl3t64`), not shipped. |
| Bootlin toolchain (GCC 15.3, glibc) | GPLv3 + exceptions (build-time only) | Cross-compilation only; imposes nothing on the binary. |

## Assets

| Asset | License | File |
|-------|---------|------|
| Kenney — Input Prompts | CC0 1.0 (public domain) | `assets/fonts/kenney_input_keyboard_and_mouse.ttf`, `kenny_keyboard_extra.ttf` |
| Phosphor Icons | MIT | `assets/fonts/Phosphor-Fill.ttf` |
| Simulator shell (`cp0-light.png`, `cp0-dark.png`) | MIT (M5Stack template) | `assets/images/` — used by the desktop simulator only, excluded from the device `.deb` |
| BadEthChpo icon, screenshots | Original work (derived from the MIT template) | `assets/images/badethchpo_icon.png`, `badethchpo_menu.png`, `badethchpo_detail.png`, `badethchpo_result.png` |

The `assets/fonts/LICENSE.txt` file (installed in the `.deb`) contains the
full font notices.

## Cited trademarks (descriptive use, no affiliation)

BadEthChpo cites the following names descriptively; they belong to their
respective owners:

- **M5Stack**, **CardputerZero** (M5Stack) — the target platform.
- **Raspberry Pi** / **Compute Module Zero** (Raspberry Pi Ltd) — the
  CardputerZero SoM.
- **regreSSHion** (name given by Qualys to CVE-2024-6387), **OpenSSH**.
- **Citrix Bleed** / **CitrixBleed 2**, **NetScaler ADC/Gateway** (Citrix).
- **PHP2Shell** (name given by the community/Wiz to CVE-2026-109618/109619),
  **PHP**.
- **NGINX** (F5/NGINX), **Palo Alto Networks / PAN-OS / GlobalProtect**.
- **Citrix**, **Palo Alto**, **NGINX** etc. do not sponsor or endorse
  BadEthChpo.

The attack description texts are original; the facts (CVEs, version ranges,
mechanics) are factual information from NVD/vendor advisories.

## Data & privacy

BadEthChpo sends no data beyond the plugged local network: no telemetry, no
account, no collection. The CVE probes only touch hosts on the Ethernet
interface's /24.

## CardputerZero AppStore publication

See [`PUBLISHING.md`](PUBLISHING.md). Summary: the package is published via
`czdev publish` (public GitHub repository required); the package name
(`badethchpo`) is first-come, first-served; `store.license` = `WTFPL` (valid
SPDX id) and `store.share_code` must be unique across the store.