/*
 * SPDX-License-Identifier: MIT
 *
 * result_summary tests. Build with -DBADETH_BUILD_TESTS=ON; exit 0 = pass.
 */

#include "result_summary.h"

#include <cassert>
#include <cstdio>
#include <string>
#include <vector>

using namespace badeth;

namespace {

void test_empty() {
    assert(summarize_results({}).empty());
}

void test_bilan_line() {
    const std::vector<std::string> logs = {
        "regreSSHion: scanning 192.168.1.x:22",
        "regreSSHion: 192.168.1.5 OpenSSH 9.6p1 VULNERABLE (8.5p1-9.7p1)",
        "regreSSHion: 192.168.1.9 OpenSSH 8.9p1 not in vulnerable range",
        "regreSSHion: done, 1/2 hosts vulnerable",
    };
    const std::string summary = summarize_results(logs);
    assert(summary.find("Bilan: done, 1/2 hosts vulnerable") != std::string::npos);
    assert(summary.find("1 verdicts VULNERABLE") != std::string::npos);
}

void test_dhcp_counts() {
    const std::vector<std::string> logs = {
        "rogue dhcp up: gw/dns 10.42.0.1",
        "OFFER 10.42.0.100 -> 02:11:22:33:44:55",
        "ACK 10.42.0.100 -> 02:11:22:33:44:55",
        "OFFER 10.42.0.101 -> 02:aa:bb:cc:dd:ee",
    };
    const std::string summary = summarize_results(logs);
    assert(summary.find("3 echanges DHCP") != std::string::npos);
    assert(summary.find("Bilan:") == std::string::npos);
}

} // namespace

int main() {
    test_empty();
    test_bilan_line();
    test_dhcp_counts();
    std::puts("test_result_summary: OK");
    return 0;
}