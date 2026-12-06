# Third-party licenses & attributions

BadEthChpo est distribué sous licence **WTFPL v2** (voir `LICENSE`). Les portions
dérivées du template M5Stack restent sous leur notice MIT d'origine, reproduite
ci-dessous. Ce fichier inventorie
tous les éléments tiers inclus ou liés, afin que la publication (dépôt Git,
`.deb`, AppStore CardputerZero) n'ait aucune dette d'attribution cachée.

## Code

| Composant | Licence | Usage dans BadEthChpo |
|-----------|---------|-------------------|
| [CardputerZero Template](https://github.com/CardputerZero/Template) (M5Stack CardputerZero Community) | MIT (notice ci-dessous) | Squelette de l'application : structure MVVM/LVGL, CMake, toolchain, packaging. |

**Notice MIT du template (préservée conformément à la licence) :**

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
| [LVGL](https://github.com/lvgl/lvgl) | MIT | Framework UI (récupéré au build via CMake FetchContent, non embarqué dans le `.deb`). |
| [fmt](https://github.com/fmtlib/fmt) | MIT | Formatage de logs (récupéré au build, non embarqué). |
| [OpenSSL](https://www.openssl.org/) 3 | OpenSSL License (compatible Apache 2.0) | Lié dynamiquement pour les sondes HTTPS (ALPN h2, TLS SNI). Fourni par le runtime CardputerZero (`libssl3t64`), pas embarqué. |
| Toolchain Bootlin (GCC 15.3, glibc) | GPLv3 + exceptions (build-time uniquement) | Compilation croisée uniquement ; n'impose rien au binaire. |

## Assets

| Asset | Licence | Fichier |
|-------|---------|---------|
| Kenney — Input Prompts | CC0 1.0 (domaine public) | `assets/fonts/kenney_input_keyboard_and_mouse.ttf`, `kenny_keyboard_extra.ttf` |
| Phosphor Icons | MIT | `assets/fonts/Phosphor-Fill.ttf` |
| Coquille simulatrice (`cp0-light.png`, `cp0-dark.png`) | MIT (template M5Stack) | `assets/images/` — utilisées par le seul simulatrice desktop, exclues du `.deb` device |
| Icône BadEthChpo, captures d'écran | Création propre (dérivée du template MIT) | `assets/images/badethchpo_icon.png`, `badethchpo_menu.png`, `badethchpo_detail.png`, `badethchpo_result.png` |

Le fichier `assets/fonts/LICENSE.txt` (installé dans le `.deb`) contient les
notices complètes des polices.

## Marques citées (usage descriptif, non affiliation)

BadEthChpo cite les noms suivants à titre descriptif ; ils appartiennent à leurs
propriétaires respectifs :

- **M5Stack**, **CardputerZero** (M5Stack) — plateforme cible.
- **Raspberry Pi** / **Compute Module Zero** (Raspberry Pi Ltd) — SoM du CardputerZero.
- **regreSSHion** (nom donné par Qualys à CVE-2024-6387), **OpenSSH**.
- **Citrix Bleed** / **CitrixBleed 2**, **NetScaler ADC/Gateway** (Citrix).
- **PHP2Shell** (nom donné par la communauté/Wiz à CVE-2026-109618/109619), **PHP**.
- **NGINX** (F5/NGINX), **Palo Alto Networks / PAN-OS / GlobalProtect**.
- **Citrix**, **Palo Alto**, **NGINX** etc. ne sponsorisent pas ni n'approuvent
  BadEthChpo.

Les textes descriptifs des attaques (français) sont originaux ; les faits
(CVE, plages de versions, mécanismes) sont des informations factuelles issues
des advisories NVD/vendors.

## Données & vie privée

BadEthChpo n'envoie aucune donnée hors du réseau local branché : pas de
télémétrie, pas de compte, pas de collecte. Les sondes CVE touchent uniquement
les hôtes du /24 de l'interface Ethernet.

## Publication AppStore CardputerZero

- Le paquet est publié via `czdev publish` (dépôt GitHub public requis).
- Le nom de paquet (`badethchpo`) est attribué au premier publicant (modèle
  first-come, first-served) : publier tôt protège le nom.
- `store.license` = `WTFPL` (SPDX valide), `store.share_code` doit être unique
  dans le store.