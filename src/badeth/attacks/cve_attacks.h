/*
 * SPDX-License-Identifier: MIT
 *
 * Recent-CVE attacks (2023-2025), each verified against a public PoC:
 *  - CVE-2024-6387 regreSSHion   (OpenSSH signal-handler race)
 *  - CVE-2023-4966 Citrix Bleed  (NetScaler session token leak)
 *  - CVE-2025-5777 CitrixBleed 2 (NetScaler OOB memory read)
 *  - CVE-2024-3400               (Palo Alto GlobalProtect command injection)
 *
 * Every attack scans the local /24 for responsive hosts first, then fires
 * the probe. Verdicts are logged; nothing is fired blindly.
 */

#pragma once

#include "../attack.h"

#include <vector>

namespace badeth {

const std::vector<AttackEntry>& cve_attack_entries();

std::unique_ptr<Attack> create_regresshion_attack();
std::unique_ptr<Attack> create_citrix_bleed_attack();
std::unique_ptr<Attack> create_citrixbleed2_attack();
std::unique_ptr<Attack> create_palo_alto_3400_attack();

} // namespace badeth