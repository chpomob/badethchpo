/*
 * SPDX-License-Identifier: MIT
 */

#include "attack_engine.h"

#include "logger.h"

#include <algorithm>

namespace badeth {
namespace {

constexpr size_t kMaxLogLines = 120;

void push_log(std::deque<std::string>& logs, std::string line) {
    logs.push_back(std::move(line));
    while (logs.size() > kMaxLogLines) {
        logs.pop_front();
    }
}

} // namespace

AttackEngine::AttackEngine() {
    selected_id_ = default_attack_id();
}

AttackEngine::~AttackEngine() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cancel_flag_ = true;
    }
    // Wait (bounded) for detached workers so their callbacks do not outlive us.
    for (int i = 0; i < 500 && worker_count_.load() > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

AttackEngine& AttackEngine::instance() {
    static AttackEngine engine;
    return engine;
}

void AttackEngine::set_link_up(bool up, std::string interface_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (link_up_ == up && interface_name_ == interface_name) {
        return;
    }
    interface_name_ = std::move(interface_name);
    const bool was_up = link_up_;
    link_up_ = up;

    if (!up) {
        if (run_state_ == AttackRunState::Running) {
            push_log(logs_, "link down -> stop " + running_id_);
            stop_locked();
        }
        else {
            push_log(logs_, "link down (" + interface_name_ + ")");
        }
        return;
    }

    push_log(logs_, "link up (" + interface_name_ + ")");
    if (auto_deploy_ && run_state_ != AttackRunState::Running && !was_up) {
        start_locked(selected_id_);
    }
}

void AttackEngine::select_attack(const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (id == selected_id_) {
        return;
    }
    if (!create_attack(id)) {
        return;
    }
    selected_id_ = id;
    push_log(logs_, std::string("selected: ") + id);
    if (link_up_ && run_state_ != AttackRunState::Running && auto_deploy_) {
        start_locked(id);
    }
}

std::string AttackEngine::selected_attack() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return selected_id_;
}

void AttackEngine::move_selection(int delta) {
    const auto& attacks = all_attacks();
    if (attacks.empty() || delta == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    int index = 0;
    for (size_t i = 0; i < attacks.size(); ++i) {
        if (selected_id_ == attacks[i].id) {
            index = static_cast<int>(i);
            break;
        }
    }
    const int count = static_cast<int>(attacks.size());
    index = ((index + delta) % count + count) % count;
    const std::string next_id = attacks[index].id;
    mutex_.unlock();
    select_attack(next_id);
    mutex_.lock();
}

void AttackEngine::set_auto_deploy(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto_deploy_ = enabled;
    push_log(logs_, std::string("auto-deploy: ") + (enabled ? "on" : "off"));
}

AttackRunState AttackEngine::toggle_deploy() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (run_state_ == AttackRunState::Running) {
        stop_locked();
    }
    else {
        start_locked(selected_id_);
    }
    return run_state_;
}

EngineSnapshot AttackEngine::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    EngineSnapshot snapshot;
    snapshot.interface_name = interface_name_;
    snapshot.link_up = link_up_;
    snapshot.auto_deploy = auto_deploy_;
    snapshot.selected_id = selected_id_;
    snapshot.run_state = run_state_;
    snapshot.running_id = running_id_;
    snapshot.logs.assign(logs_.begin(), logs_.end());
    return snapshot;
}

void AttackEngine::clear_logs() {
    std::lock_guard<std::mutex> lock(mutex_);
    logs_.clear();
}

void AttackEngine::start_locked(const std::string& id) {
    if (run_state_ == AttackRunState::Running || id.empty()) {
        return;
    }
    auto attack = create_attack(id);
    if (!attack) {
        push_log(logs_, "unknown attack: " + id);
        return;
    }

    running_id_ = id;
    const std::string run_id = id;
    const int generation = ++generation_;
    run_state_ = AttackRunState::Running;
    cancel_flag_ = false;
    worker_count_++;
    push_log(logs_, "deploy: " + id);

    AttackContext context(interface_name_,
                          [this](std::string line) {
                              std::lock_guard<std::mutex> lock(mutex_);
                              push_log(logs_, std::move(line));
                          },
                          [this, generation]() {
                              return cancel_flag_.load() || generation_.load() != generation;
                          });

    // The worker owns the attack object; the engine only cancels it.
    std::thread([this, ctx = std::move(context), attack = std::move(attack), run_id, generation]() mutable {
        try {
            attack->run(ctx);
        } catch (const std::exception& error) {
            std::lock_guard<std::mutex> lock(mutex_);
            push_log(logs_, std::string("error: ") + error.what());
        } catch (...) {
            std::lock_guard<std::mutex> lock(mutex_);
            push_log(logs_, "error: unknown exception");
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (generation_.load() == generation && running_id_ == run_id) {
            run_state_ = AttackRunState::Idle;
            running_id_.clear();
            push_log(logs_, "attack finished: " + run_id);
        }
        worker_count_--;
    }).detach();
}

void AttackEngine::stop_locked() {
    if (run_state_ != AttackRunState::Running) {
        return;
    }
    cancel_flag_ = true;
    run_state_ = AttackRunState::Idle;
    running_id_.clear();
}

} // namespace badeth