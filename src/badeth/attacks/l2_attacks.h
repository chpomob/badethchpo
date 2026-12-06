/*
 * SPDX-License-Identifier: MIT
 *
 * Layer-2 infrastructure attacks: they work on any unprotected Ethernet
 * segment, no CVE required. Each attack documents what it needs to matter.
 */

#pragma once

#include "../attack.h"

#include <vector>

namespace badeth {

// All layer-2 infrastructure attacks, ready for the engine registry.
const std::vector<AttackEntry>& l2_attack_entries();

std::unique_ptr<Attack> create_rogue_dhcp_attack();
std::unique_ptr<Attack> create_arp_spoof_attack();
std::unique_ptr<Attack> create_dhcp_starve_attack();
std::unique_ptr<Attack> create_ipv6_ra_attack();
std::unique_ptr<Attack> create_vlan_hop_attack();
std::unique_ptr<Attack> create_stp_root_attack();
std::unique_ptr<Attack> create_lldp_ghost_attack();

} // namespace badeth