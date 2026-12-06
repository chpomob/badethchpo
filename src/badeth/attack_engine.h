/*
 * SPDX-License-Identifier: MIT
 *
 * BadEth attack engine: owns the selected attack, deploys it on link-up,
 * runs it on a worker thread, keeps a log ring for the UI.
 */

#pragma once

#include "attack.h"

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace badeth {

enum class AttackRunState {
    Idle,
    Running,
};

struct EngineSnapshot {
    std::string interface_name;
    bool link_up{false};
    bool auto_deploy{true};
    std::string selected_id;
    AttackRunState run_state{AttackRunState::Idle};
    std::string running_id;
    std::vector<std::string> logs; // oldest first, capped
};

class AttackEngine {
public:
    AttackEngine();
    ~AttackEngine();

    AttackEngine(const AttackEngine&) = delete;
    AttackEngine& operator=(const AttackEngine&) = delete;

    // Called by the link monitor (or tests) on every state change.
    void set_link_up(bool up, std::string interface_name);

    void select_attack(const std::string& id);
    std::string selected_attack() const;
    // Moves the selection by delta positions in registry order (wraps).
    void move_selection(int delta);

    void set_auto_deploy(bool enabled);
    bool auto_deploy() const { return auto_deploy_; }

    // Starts the selected attack (or stops the running one). Returns the new
    // run state. Pure logic lives in deploy_locked/stop_locked so tests can
    // drive it without threads.
    AttackRunState toggle_deploy();

    EngineSnapshot snapshot() const;
    void clear_logs();

    // Process-wide engine used by the app.
    static AttackEngine& instance();

private:
    void start_locked(const std::string& id);
    void stop_locked();

    mutable std::mutex mutex_;
    std::string interface_name_;
    bool link_up_ = false;
    bool auto_deploy_ = true;
    std::string selected_id_;

    AttackRunState run_state_ = AttackRunState::Idle;
    std::string running_id_;
    std::atomic<bool> cancel_flag_{false};
    // Bumped on every start; stale workers observe a mismatch and exit.
    std::atomic<int> generation_{0};
    std::atomic<int> worker_count_{0};

    std::deque<std::string> logs_;
};

} // namespace badeth