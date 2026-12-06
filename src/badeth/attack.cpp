/*
 * SPDX-License-Identifier: MIT
 */

#include "attack.h"

#include <chrono>
#include <thread>

#include "attacks/ai_attacks_2026.h"
#include "attacks/cve_attacks.h"
#include "attacks/demo_attack.h"
#include "attacks/l2_attacks.h"

namespace badeth {

AttackContext::AttackContext(std::string interface_name,
                             std::function<void(std::string)> log,
                             std::function<bool()> cancelled)
    : interface_name_(std::move(interface_name)), log_(std::move(log)), cancelled_(std::move(cancelled)) {}

void AttackContext::log(std::string line) const {
    if (log_) {
        log_(std::move(line));
    }
}

bool AttackContext::sleep_ms(int milliseconds) const {
    const int step_ms = 50;
    for (int elapsed = 0; elapsed < milliseconds; elapsed += step_ms) {
        if (cancelled()) {
            return false;
        }
        const int remaining = milliseconds - elapsed;
        std::this_thread::sleep_for(std::chrono::milliseconds(remaining < step_ms ? remaining : step_ms));
    }
    return !cancelled();
}

namespace {

const std::vector<AttackEntry>& registry() {
    static const std::vector<AttackEntry> entries = [] {
        std::vector<AttackEntry> merged;
        for (const auto& entry : l2_attack_entries()) {
            merged.push_back(entry);
        }
        for (const auto& entry : cve_attack_entries()) {
            merged.push_back(entry);
        }
        for (const auto& entry : ai_attack_entries()) {
            merged.push_back(entry);
        }
        merged.push_back(AttackEntry{demo_attack_info(), &create_demo_attack});
        return merged;
    }();
    return entries;
}

} // namespace

const std::vector<AttackInfo>& all_attacks() {
    static std::vector<AttackInfo> infos;
    if (infos.empty()) {
        for (const auto& entry : registry()) {
            infos.push_back(entry.info);
        }
    }
    return infos;
}

std::unique_ptr<Attack> create_attack(const std::string& id) {
    for (const auto& entry : registry()) {
        if (id == entry.info.id) {
            return entry.factory();
        }
    }
    return nullptr;
}

std::string default_attack_id() {
    for (const auto& entry : registry()) {
        if (entry.info.default_attack) {
            return entry.info.id;
        }
    }
    return registry().empty() ? std::string() : std::string(registry().front().info.id);
}

} // namespace badeth