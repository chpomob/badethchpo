# BadEthChpo — BadUSB sur Ethernet pour CardputerZero

BadEthChpo est un implant Ethernet, à l'image d'un BadUSB mais sur le réseau.
On branche le câble RJ45 du **M5Stack CardputerZero** et l'attaque choisie
se déploie automatiquement. On peut aussi choisir l'attaque au clavier,
l'arrêter, et suivre son statut et ses logs en direct sur l'écran.

Construit avec le template officiel d'application CardputerZero
(C++17 / LVGL / CMake), croisé en aarch64 et emballé en `.deb`
installable sur le CardputerZero (Linux, Raspberry Pi CM0).

## Positionnement : audit white hat, pas arsenique

BadEthChpo est présenté et utilisé comme un **outil d'audit réseau** :
on le branche sur un segment qu'on possède ou qu'on est autorisé à
auditer, et il pose des diagnostics — est-ce que mon DHCP distribue bien
*ma* passerelle ? est-ce que mon firewall filtre vraiment ? est-ce que mes
serveurs web sont à jour ?

- **Public visé** : propriétaires de réseau, admins système/réseau,
  apprentis sécurité. Le vocabulaire « attaque » désigne des *techniques
  d'audit standard* (DHCP rogue, ARP spoof, etc.), pas une intention de
  casser.
- **Périmètre** : BadEthChpo n'agit que sur le segment où il est branché.
  Règle : auditez ce qui vous appartient ou ce que vous êtes autorisé à
  auditer. Voir [`DISCLAIMER.md`](DISCLAIMER.md) (EN/FR) pour la
  positionnement complète, la provenance des exploits et la
  responsabilité.
- **Exploits sur mesure** : tout est écrit de zéro d'après les advisories
  publiques (NVD) et les mécanismes des PoC publiés — aucun code
  constructeur copié. Les CVE et plages de versions sont des faits.
- **Aucune donnée ne sort du segment** : pas de télémétrie, pas de compte.

## Installation sur le CardputerZero

```bash
# depuis le CardputerZero (ou via scp + ssh)
sudo dpkg -i BadEthChpo_1.1.0_rev1_arm64.deb
sudo systemctl enable --now badeth
```

Le paquet installe `/usr/bin/badeth`, un service systemd et les assets.
Les attaques couche 2 utilisent des raw sockets : le service tourne en root,
rien de plus à configurer.

## Utilisation

L'app a 3 écrans simples, dans cet ordre : **Attaques → Détail → Résultat**.

| Touche | Action |
|--------|--------|
| `Z` / `C` ou ← / → | Choisir une attaque (écran Attaques) |
| `5` (ou Entrée) | Lancer / arrêter l'attaque |
| `8` ou `→` | Écran suivant (Attaques → Détail → Résultat → Attaques) |
| `ESC` | Retour (Détail/Résultat → Attaques) |
| `A` | Activer/couper le déploiement automatique |
| `6` | Thème clair / sombre |
| `FN` + `H` | Aide |
| `FN` + `J` | Capture d'écran |
| maintien `ESC` / `4` | Quitter |

**Déroulement typique** : vous branchez le câble RJ45 → le statut passe
au vert (« Lien: branché ») → l'attaque sélectionnée se déploie toute
seule → l'app vous amène automatiquement sur l'écran **Résultat** : gros
statut coloré (EN COURS / EN ATTENTE / CÂBLE DÉBRANCHÉ), rappel de
l'impact de l'attaque, bilan chiffré et derniers événements. Vous
débranchez → l'attaque s'arrête proprement.

L'écran **Détail** explique chaque attaque en langage simple : ce qu'elle
fait, son impact, ce dont la cible a besoin, et la CVE concernée.

## Les attaques

### Infrastructure couche 2 (marchent sur n'importe quel segment non protégé)

| Id | Attaque | Prérequis pour être utile |
|----|---------|---------------------------|
| `rogue-dhcp` | **Rogue DHCP + DNS** (défaut) : la cible nous prend comme passerelle et résolveur → MITM complet | port switch non protégé ou branchement direct ; la cible doit prendre un bail DHCP |
| `arp-spoof` | ARP impersonation : répond à toute requête ARP en claiming l'IP interrogée | cibles IPv4 acceptant les réponses ARP non sollicitées |
| `dhcp-starve` | DHCP starvation : épuise le pool puis sert les orphelins | serveur DHCP à pool limité |
| `ipv6-ra` | IPv6 RA spoof : RA prioritaire + RDNSS, vole la route par défaut IPv6 | IPv6 active sur le segment |
| `vlan-hop` | VLAN double-tag hop : sonde toutes les VLAN depuis le VLAN natif | switch autorisant le double tagging |
| `stp-root` | STP root hijack : BPDUs priorité 0, on devient la racine STP | reseau avec STP actif |
| `lldp-ghost` | LLDP ghost neighbor : voisin fantôme dans l'inventaire des switchs | switchs avec LLDP |

### Récentes, basées sur des CVE (2023-2026, vérifiées contre NVD et leurs PoC publics)

Chaque attaque balaie d'abord le /24 local en parallèle, ne tire que sur
les hôtes qui répondent, et journalise son verdict.

| Id | CVE | Cible | Verdict fonctionnel |
|----|-----|-------|---------------------|
| `regresshion` | CVE-2024-6387 | OpenSSH 8.5p1–9.7p1 sur glibc | bannière SSH + analyse de version (l'RCE complet demande 60–8192 s de timing, irréaliste en continu sur CM0 : détection + verdict) |
| `citrix-bleed` | CVE-2023-4966 | Citrix ADC/Gateway (NetScaler) | Host header 24 Kio sur `/oauth/idp/.well-known/openid-configuration` → fuite mémoire + cookie de session |
| `citrixbleed2` | CVE-2025-5777 | NetScaler ADC/Gateway 13.x/14.x | Host header 24 Kio sur `/nf/auth/startwebview.do` → dump mémoire OOB, cookies `NSC_*` |
| `palo-alto-3400` | CVE-2024-3400 | PAN-OS GlobalProtect | injection SESSID → création d'un fichier vérifiée par GET (200/403 = vulnérable) |

### Vague 2026 : CVE découvertes par des IA

| Id | CVE | Cible | Verdict fonctionnel |
|----|-----|-------|---------------------|
| `nginx-h2` | CVE-2026-123633 + CVE-2026-123007 | NGINX OSS < 1.30.7 avec HTTP/2 (trouvées par des modèles GPT en ~90 min, CVSS 9.2) | verdict version + trigger réel : preface h2 + SETTINGS, flood de WINDOW_UPDATE au-delà du seuil 2³¹-1, observation du crash/reset/GOAWAY du worker |
| `php2shell` | CVE-2026-109618 + CVE-2026-109619 | PHP < 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (découverte par IA, exploitée in the wild avant divulgation) | verdict `X-Powered-By: PHP/x.y.z` + POST stress (les bugs étant dépendants de l'état mémoire, le verdict version est le signal) |
| `ipv6-conntrack` | CVE-2026-139281 | Linux avec netfilter/conntrack (bug de 21 ans, déc. 2026) | envoie des paquets IPv6 fragmentés avec 40 en-têtes HBH : conntrack enregistre le mauvais flux, le firewall stateful laisse passer |

### Combos

| Id | Composition | Usage |
|----|-------------|-------|
| `combo-full-chain` | rogue DHCP+DNS (positionnement, arrière-plan) + les 6 probes CVE en séquence + ipv6-conntrack en continu | positionner → détecter → exploiter en une seule attaque. L'in-the-wild confirme ce schéma : PHP2Shell + Fragnesia enchaînés pour rooter un firewall (oct. 2026) |

Note : la faille UEFI de 18 ans découverte par Google+Anthropic (déc. 2026,
bypass Secure Boot) est firmware, pas réseau — hors périmètre BadEthChpo.

Pas d'attaque poubelle : chaque module déclare ses prérequis
(`AttackInfo::requires`) et son verdict est conditionné à une détection
réelle (bannière, code HTTP, contenu du dump).

## Build

Outillage sans sudo (venv pip + toolchain Bootlin) :

```bash
python3 -m venv .tools-venv && .tools-venv/bin/pip install cmake ninja
# toolchain aarch64 (GCC >= 14 requis : les en-têtes du BSP sont glibc 2.41/GCC 14)
# https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/
export PATH=$HOME/xyrion/tools/aarch64--glibc--stable-2026.08-1/bin:$HOME/xyrion/.tools-venv/bin:$PATH

cmake --workflow --preset cp0-cross-package   # -> dist/BadEthChpo_1.1.0_rev1_arm64.deb
```

Le sysroot BSP (sdk_bsp v0.0.4) est téléchargé automatiquement par le
toolchain file au premier configure.

### Tests et simulateur desktop

```bash
cmake --preset linux-x86-64 -DBADETH_BUILD_TESTS=ON \
  -DCMAKE_PREFIX_PATH="<freetype-local/usr>;<fmt-local>"
cmake --build --preset linux-x86-64-rel
./build/linux-x86-64/Release/badeth_engine_tests   # logique moteur
./build/linux-x86-64/Release/badeth_frames_tests   # builders de trames
sudo ./build/linux-x86-64/Release/badeth_l2_smoke_tests  # handshake DHCP + ARP (CAP_NET_RAW)
./build/linux-x86-64/Release/badeth_cve_smoke_tests      # regreSSHion sur le /24 local
./build/linux-x86-64/Release/badeth_result_summary_tests # résumé lisible des résultats
BADETH_DEMO=1 ./build/linux-x86-64/Release/badeth       # démo + screenshots UI (menu/detail/resultat)
```

## Architecture

```
src/badeth/
  attack.h            # framework : AttackInfo, Attack, AttackContext, registre
  attack_engine.cpp   # moteur : auto-déploiement au link-up, thread worker, log ring
  link_monitor.cpp    # poll /sys/class/net (500 ms), détection eth*/end*
  attacks/
    raw_socket.h      # AF_PACKET minimal + checksums + helpers iproute2
    frames.cpp        # builders purs : ARP, DHCP, RA, BPDU, LLDP, double-tag 802.1Q
    l2_attacks.cpp    # 7 attaques infrastructure
    cve_attacks.cpp   # 4 attaques CVE 2023-2025
    ai_attacks_2026.cpp # 3 attaques CVE 2026 (IA) + combo full-chain
    http_probe.h      # helpers partagés: sweep /24 parallèle, client HTTP/TLS
    demo_attack.cpp   # démo moteur
src/view/screens/     # UI LVGL : liste d'attaques, statut + logs
src/app/app.cpp       # wiring : link monitor -> moteur, clavier global
tests/                # engine, frames, smoke L2 (sudo), smoke CVE
```

## Limites connues

- regreSSHion : détection + verdict (l'RCE timing est irréaliste sur CM0).
- Le balayage CVE couvre le /24 de l'interface ; en branchement direct sans
  serveur DHCP, la cible peut ne pas avoir d'IPv4 (utiliser `rogue-dhcp`).
- Les attaques couche 2 exigent CAP_NET_RAW (service systemd en root : OK).
- Test on-device à faire : `sudo dpkg -i` + branchement RJ45 sur un switch
  ou un PC, vérifier le déploiement auto et les logs.

## Publication (et « pas d'avocats demain »)

BadEthChpo est sous **WTFPL v2** (les portions template M5Stack gardent leur notice MIT, reproduite dans THIRD-PARTY-LICENSES.md). La publication ne pose pas de problème si les points
suivants sont respectés — l'inventaire complet est dans
[`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md) :

1. **Conserver `LICENSE` et `THIRD-PARTY-LICENSES.md`** dans le dépôt ET dans
   le paquet (ils sont installés dans `/usr/share/doc/badethchpo/`).
2. **Marques** : M5Stack/CardputerZero et les noms d'attaques (regreSSHion,
   Citrix Bleed, PHP2Shell…) sont cités à titre descriptif — disclaimer inclus
   dans THIRD-PARTY-LICENSES.md. Ne pas utiliser les logos M5Stack.
3. **Ne rien ré-licencier à sa place** : LVGL/fmt (MIT), OpenSSL 3 (liée
   dynamiquement, fournie par le runtime), polices Kenney (CC0) + Phosphor (MIT).
4. **Aucune donnée collectée** : pas de télémétrie, rien à déclarer en RGPD.

### Publier sur l'AppStore CardputerZero

```bash
# 1. le dépôt doit être PUBLIC sur GitHub (czdev s'en sert comme source)
git remote add origin git@github.com:<votre-compte>/badeth.git && git push -u origin main

# 2. outil officiel M5Stack
git clone https://github.com/CardputerZero/CardputerZero-AppBuilder
cd CardputerZero-AppBuilder && ./czdev login   # OAuth GitHub (une fois)

# 3. vérifier/modifier app-builder.json : author.github, source_repo,
#    share_code (4 caractères, unique dans le store)

# 4. publier (valide le .deb puis ouvre une PR vers CardputerZero/packages)
./czdev publish --deb /chemin/vers/BadEthChpo_1.1.0_rev1_arm64.deb
```

Le nom de paquet (`badethchpo`) est attribué au **premier publicant** : publier tôt
protège le nom. Installation côté utilisateur : `sudo dpkg -i` du `.deb`, ou
depuis l'AppStore une fois la PR mergée.

## Licence

**WTFPL v2** — voir [`LICENSE`](LICENSE). Les portions dérivées du template
M5Stack CardputerZero gardent leur notice MIT d'origine (reproduite dans
[`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)), et la police Phosphor
sa notice MIT (`assets/fonts/LICENSE.txt`) — c'est tout ce que ces licences
exigent. Voir aussi [`DISCLAIMER.md`](DISCLAIMER.md) pour le positionnement
et la responsabilité.
