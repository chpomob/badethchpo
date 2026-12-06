/*
 * SPDX-License-Identifier: MIT
 *
 * Functional smoke test for the CVE attacks. Runs the regreSSHion attack
 * against the local /24 and asserts it finds the local sshd (when present)
 * and produces a version verdict. Run normally (no root needed): only TCP.
 */

#include "../src/badeth/attack.h"

#include <cassert>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace badeth;

namespace {

std::vector<std::string> run_attack_for(const std::string& id,
                                        const std::string& interface_name,
                                        int milliseconds) {
    auto attack = create_attack(id);
    assert(attack);
    std::vector<std::string> logs;
    std::mutex logs_mutex;
    std::atomic<bool> cancelled{false};

    AttackContext context(interface_name,
                          [&logs, &logs_mutex](std::string line) {
                              std::lock_guard<std::mutex> lock(logs_mutex);
                              logs.push_back(std::move(line));
                          },
                          [&cancelled]() { return cancelled.load(); });

    std::thread worker([&]() { attack->run(context); });
    for (int elapsed = 0; elapsed < milliseconds && !cancelled.load(); elapsed += 100) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    cancelled = true;
    worker.join();
    return logs;
}

bool contains(const std::vector<std::string>& logs, const std::string& needle) {
    for (const auto& line : logs) {
        if (line.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    // 1) Deterministic part: lo always has 127.0.0.1 and this machine runs sshd.
    const auto lo_logs = run_attack_for("regresshion", "lo", 8000);
    for (const auto& line : lo_logs) {
        std::printf("[lo] %s\n", line.c_str());
    }
    assert(contains(lo_logs, "127.0.0.1"));
    assert(contains(lo_logs, "OpenSSH"));

    // 2) Real interface sweep (best effort; interface name via argv[1]).
    if (argc > 1) {
        const auto logs = run_attack_for("regresshion", argv[1], 15000);
        for (const auto& line : logs) {
            std::printf("[%s] %s\n", argv[1], line.c_str());
        }
        assert(contains(logs, "regreSSHion: scanning"));
        assert(contains(logs, "done,"));
    }

    // 3) The 2026-wave attacks must run to completion on lo (no HTTP server
    //    there, so they report zero hosts — the point is a clean run).
    for (const char* id : {"php2shell", "nginx-h2"}) {
        const auto logs = run_attack_for(id, "lo", 8000);
        for (const auto& line : logs) {
            std::printf("[%s] %s\n", id, line.c_str());
        }
        assert(contains(logs, "done,"));
    }

    // 4) Combo chain: positioning + probes + conntrack, must start and log.
    {
        const auto logs = run_attack_for("combo-full-chain", "lo", 12000);
        for (const auto& line : logs) {
            std::printf("[combo] %s\n", line.c_str());
        }
        assert(contains(logs, "combo: positioning"));
        assert(contains(logs, "combo: step regresshion"));
    }
    std::puts("test_cve_smoke: OK");
    return 0;
}