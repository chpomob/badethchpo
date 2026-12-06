/*
 * SPDX-License-Identifier: MIT
 *
 * Demo attack used to validate the engine end-to-end (auto-deploy on
 * link-up, cancel on link-down, UI logs). Not a "real" attack.
 */

#pragma once

#include "../attack.h"

namespace badeth {

const AttackInfo& demo_attack_info();
std::unique_ptr<Attack> create_demo_attack();

} // namespace badeth