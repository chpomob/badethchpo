# Disclaimer & positioning / Avis et positionnement

## English

**BadEthChpo is a network auditing tool, not a weapon.**

BadEthChpo turns the Ethernet port of an M5Stack CardputerZero into a plug-and-play
network audit probe, in the spirit of a BadUSB: plug it in, and a selected
diagnostic runs automatically. It is designed for:

- network owners verifying their own defenses (does my DHCP really hand out
  *my* gateway? does my firewall really filter?),
- system and network administrators auditing servers they administer,
- security learners observing classic techniques on real hardware.

### Authorization

BadEthChpo only acts on the network segment it is plugged into. As a rule of thumb:
**audit what you own, or what you are authorized to audit.** The tool never
reaches beyond the directly connected segment unless your routing lets it.

### Provenance of the exploits

Every probe and exploit is written from scratch for BadEthChpo, based on public
advisories (NVD, vendor bulletsins) and published proof-of-concept mechanics.
No vendor source code is copied. Protocol behaviors used (DHCP, ARP, IPv6 RA,
STP, LLDP, HTTP/2 framing) are standard, published specifications. The CVE
identifiers and version ranges are facts, not expressions.

### Liability

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT ANY WARRANTY (WTFPL v2 — literally,
you just do what you want to, warranty included is zero). The
author assumes no liability for damages resulting from the use of BadEthChpo on
networks where the operator lacked authorization, or from probes fired at
production services. Recommended practice: run the CVE probes on maintenance
windows, and prefer the layer-2 audit attacks on segments you control.

### Privacy

No telemetry, no accounts, no data leaves the plugged segment. The tool does
not "phone home".

---

## Français

**BadEthChpo est un outil d'audit réseau, pas une arme.**

BadEthChpo transforme le port Ethernet d'un M5Stack CardputerZero en sonde
d'audit réseau branchable, dans l'esprit d'un BadUSB : on branche, un
diagnostic sélectionné se déploie automatiquement. Il s'adresse :

- aux propriétaires de réseau qui vérifient leurs propres défenses (mon DHCP
  distribue-t-il vraiment *ma* passerelle ? mon firewall filtre-t-il vraiment ?),
- aux administrateurs système et réseau qui auditent leurs serveurs,
- aux apprentis sécurité qui observent les techniques classiques sur vrai
  matériel.

### Autorisation

BadEthChpo n'agit que sur le segment réseau où il est branché. Règle simple :
**auditez ce qui vous appartient, ou ce que vous êtes autorisé à auditer.**
L'outil ne dépasse pas le segment directement connecté sauf routage voulu.

### Provenance des exploits

Chaque sonde et chaque exploit est écrit de zéro pour BadEthChpo, d'après les
advisories publiques (NVD, bulletins constructeurs) et les mécanismes des
prouesses de concept publiées. Aucun code source constructeur n'est copié.
Les comportements protocole utilisés (DHCP, ARP, RA IPv6, STP, LLDP,
encadrement HTTP/2) sont des spécifications publiées. Les identifiants CVE
et plages de versions sont des faits, non des expressions.

### Responsabilité

LE LOGICIEL EST FOURNI « EN L'ÉTAT », SANS GARANTIE D'AUCUNE SORTE (WTFPL v2 —
littéralement : vous faites ce que vous voulez, garantie comprise à zéro).
L'auteur ne peut être tenu responsable des dommages résultant de l'usage de
BadEthChpo sur un réseau où l'opérateur manquait d'autorisation, ni de sondes
tirées sur des services en production. Bonne pratique : tirer les sondes CVE
en fenêtre de maintenance, et préférer les audits couche 2 sur les segments
que vous contrôlez.

### Vie privée

Aucune télémétrie, aucun compte, aucune donnée ne quitte le segment branché.
L'outil ne « phone home » pas.