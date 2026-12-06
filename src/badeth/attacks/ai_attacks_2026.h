/*
 * SPDX-License-Identifier: MIT
 *
 * 2026 CVE wave — vulnerabilities discovered with AI assistance, plus a
 * full-chain combo attack:
 *  - nginx-h2        CVE-2026-123633 + CVE-2026-123007 (NGINX HTTP/2, found
 *                    by GPT models in ~90 minutes, CVSS 9.2)
 *  - php2shell       CVE-2026-109618 + CVE-2026-109619 (PHP2Shell, AI-found,
 *                    exploited in the wild before disclosure)
 *  - ipv6-conntrack  CVE-2026-139281 (21-year-old Netfilter conntrack IPv6
 *                    fragmentation flaw: stateful firewall bypass)
 *  - combo-full-chain rogue DHCP+DNS positioning, then every CVE probe in
 *                    sequence — position, detect, exploit.
 */

#pragma once

#include "../attack.h"

#include <vector>

namespace badeth {

const std::vector<AttackEntry>& ai_attack_entries();

} // namespace badeth