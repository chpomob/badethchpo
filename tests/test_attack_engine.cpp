/*
 * SPDX-License-Identifier: MIT
 *
 * BadEth engine unit tests. Build with -DBADETH_BUILD_TESTS=ON and run
 * ./badeth_tests. No framework: plain asserts, exit code 0 = pass.
 */

#include "attack.h"
#include "attack_engine.h"

#include <cassert>
#include <cstdio>
#include <thread>

using namespace badeth;

namespace {

void test_registry() {
    assert(!all_attacks().empty());
    assert(!default_attack_id().empty());
    assert(create_attack(default_attack_id()) != nullptr);
    assert(create_attack("no-such-attack") == nullptr);
}

void test_link_up_deploys_default() {
    AttackEngine engine;
    assert(engine.snapshot().run_state == AttackRunState::Idle);

    engine.set_link_up(true, "eth0");
    auto snapshot = engine.snapshot();
    assert(snapshot.link_up);
    assert(snapshot.interface_name == "eth0");
    assert(snapshot.run_state == AttackRunState::Running);
    assert(snapshot.running_id == default_attack_id());

    // Link down stops the attack.
    engine.set_link_up(false, "eth0");
    snapshot = engine.snapshot();
    assert(!snapshot.link_up);
    assert(snapshot.run_state == AttackRunState::Idle);

    // Re-plug redeploys.
    engine.set_link_up(true, "eth0");
    assert(engine.snapshot().run_state == AttackRunState::Running);
}

void test_manual_toggle() {
    AttackEngine engine;
    engine.set_auto_deploy(false);

    engine.set_link_up(true, "eth0");
    assert(engine.snapshot().run_state == AttackRunState::Idle);

    assert(engine.toggle_deploy() == AttackRunState::Running);
    assert(engine.toggle_deploy() == AttackRunState::Idle);
}

void test_selection() {
    AttackEngine engine;
    const auto& attacks = all_attacks();
    const std::string initial = engine.selected_attack();

    engine.move_selection(1);
    const std::string next = engine.selected_attack();
    assert(next != initial || attacks.size() == 1);

    // Wrap-around: after size-1 more moves we are back at the initial attack.
    for (size_t i = 1; i < attacks.size(); ++i) {
        engine.move_selection(1);
    }
    assert(engine.selected_attack() == initial);

    engine.select_attack("nope");
    assert(engine.selected_attack() != "nope");
}

void test_logs_capped() {
    AttackEngine engine;
    for (int i = 0; i < 500; ++i) {
        // set_link_up with alternating states pushes logs; use select churn instead.
        engine.set_link_up(i % 2 == 0, "eth0");
    }
    assert(engine.snapshot().logs.size() <= 120);
}

} // namespace

int main() {
    test_registry();
    test_link_up_deploys_default();
    test_manual_toggle();
    test_selection();
    test_logs_capped();
    // Let worker threads observe cancellation before exit.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    std::puts("badeth_tests: OK");
    return 0;
}