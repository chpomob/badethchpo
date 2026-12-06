/*
 * SPDX-License-Identifier: MIT
 */

#include "link_monitor.h"

#include "logger.h"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <filesystem>
#include <string>

namespace badeth {
namespace {

constexpr const char* kSysNetDir = "/sys/class/net";

bool read_first_line(const std::string& path, std::string& out) {
    std::filesystem::path file(path);
    std::error_code error;
    if (!std::filesystem::exists(file, error)) {
        return false;
    }
    FILE* handle = std::fopen(path.c_str(), "rb");
    if (!handle) {
        return false;
    }
    char buffer[128];
    const size_t length = std::fgets(buffer, sizeof(buffer), handle) ? std::strlen(buffer) : 0;
    std::fclose(handle);
    if (length == 0) {
        return false;
    }
    out.assign(buffer, length);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) {
        out.pop_back();
    }
    return true;
}

bool is_virtual_interface(const std::string& name) {
    static const char* prefixes[] = {
        "lo", "wlan", "swlan", "p2p", "ap", "veth", "docker", "br-", "virbr",
        "tun", "tap", "sit", "gre", "gretap", "erspan", "bond", "team", "ifb",
        "bt-", "ums-", "rndis", "usb", "can", "dummy", "wg", "ath", "mon",
    };
    for (const char* prefix : prefixes) {
        if (name.rfind(prefix, 0) == 0) {
            return true;
        }
    }
    return false;
}

// Scores a candidate ethernet interface: physical NICs first.
int interface_score(const std::string& name) {
    if (name.rfind("eth", 0) == 0) {
        return 3;
    }
    if (name.rfind("end", 0) == 0 || name.rfind("en", 0) == 0) {
        return 2; // Raspberry Pi onboard NIC naming (ended0...)
    }
    return 1;
}

bool is_arphrd_ether(const std::string& name) {
    std::string type;
    if (!read_first_line(std::string(kSysNetDir) + "/" + name + "/type", type)) {
        return false;
    }
    // ARPHRD_ETHER == 1
    return type == "1";
}

std::string find_ethernet_interface() {
    DIR* directory = opendir(kSysNetDir);
    if (!directory) {
        return {};
    }
    std::string best;
    int best_score = 0;
    while (auto* entry = readdir(directory)) {
        const std::string name = entry->d_name;
        if (name.empty() || name[0] == '.' || is_virtual_interface(name) || !is_arphrd_ether(name)) {
            continue;
        }
        const int score = interface_score(name);
        if (score > best_score) {
            best_score = score;
            best = name;
        }
    }
    closedir(directory);
    return best;
}

bool read_link_up(const std::string& name) {
    std::string carrier;
    if (!read_first_line(std::string(kSysNetDir) + "/" + name + "/carrier", carrier)) {
        return false; // interface exists but no carrier (cable out)
    }
    return carrier == "1";
}

} // namespace

void LinkMonitor::start(Listener listener, void* user_data) {
    if (running_) {
        return;
    }
    running_ = true;
    thread_ = std::thread([this, listener, user_data]() { run_loop(listener, user_data); });
}

void LinkMonitor::stop() {
    running_ = false;
    if (thread_.joinable()) {
        thread_.join();
    }
}

void LinkMonitor::run_loop(Listener listener, void* user_data) {
    std::string last_interface;
    bool last_link = false;
    bool reported = false;

    while (running_) {
        const std::string interface_name = find_ethernet_interface();
        const bool link = !interface_name.empty() && read_link_up(interface_name);

        if (interface_name != last_interface || link != last_link || !reported) {
            last_interface = interface_name;
            last_link = link;
            reported = true;
            interface_name_ = interface_name;
            link_up_ = link;
            LOG_INFO("link monitor: if={} link={} ", interface_name.c_str(), link ? "up" : "down");
            if (listener) {
                listener(link, interface_name, user_data);
            }
        }

        for (int i = 0; i < 5 && running_; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
}

} // namespace badeth