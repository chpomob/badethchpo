/*
 * SPDX-License-Identifier: MIT
 *
 * Polls /sys/class/net for the wired ethernet interface and reports
 * link-up/down changes to the attack engine. Polling (500 ms) instead of
 * netlink: same observable behavior on CardputerZero, far less code, and it
 * also catches interfaces appearing after boot.
 */

#pragma once

#include <atomic>
#include <string>
#include <thread>

namespace badeth {

class LinkMonitor {
public:
    using Listener = void (*)(bool link_up, const std::string& interface_name, void* user_data);

    void start(Listener listener, void* user_data);
    void stop();

    // Detected ethernet interface name, or "" while scanning.
    std::string interface_name() const { return interface_name_; }
    bool link_up() const { return link_up_; }

private:
    void run_loop(Listener listener, void* user_data);

    std::string interface_name_;
    std::atomic<bool> link_up_{false};
    std::atomic<bool> running_{false};
    std::thread thread_;
};

} // namespace badeth