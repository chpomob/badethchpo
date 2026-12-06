/*
 * SPDX-License-Identifier: MIT
 *
 * Functional smoke tests for the L2 attacks. They need CAP_NET_RAW:
 * run inside a user namespace, e.g.
 *   unshare -rn ./badeth_l2_smoke_tests enp14s0
 * The interface name comes from argv[1] (default: first non-lo ethernet).
 */

#include "../src/badeth/attack.h"
#include "../src/badeth/attacks/frames.h"
#include "../src/badeth/attacks/raw_socket.h"

#include <cassert>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

using namespace badeth;

namespace {

std::string first_ethernet_interface() {
    for (const char* candidate : {"eth0", "end0", "enp0s3"}) {
        if (access(("/sys/class/net/" + std::string(candidate) + "/address").c_str(), F_OK) == 0) {
            return candidate;
        }
    }
    return "eth0";
}

// Runs an attack for the given duration, collecting its logs.
std::vector<std::string> run_attack_briefly(const std::string& id,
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
    std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
    cancelled = true;
    worker.join();
    return logs;
}

void test_rogue_dhcp_handshake(const std::string& interface_name) {
    // Start the rogue DHCP attack on a background thread.
    auto attack = create_attack("rogue-dhcp");
    assert(attack);
    std::atomic<bool> cancelled{false};
    std::mutex logs_mutex;
    std::vector<std::string> logs;
    AttackContext context(interface_name,
                          [&logs, &logs_mutex](std::string line) {
                              std::lock_guard<std::mutex> lock(logs_mutex);
                              logs.push_back(std::move(line));
                          },
                          [&cancelled]() { return cancelled.load(); });
    std::thread worker([&]() { attack->run(context); });

    // Give the attack time to bind its raw socket and set its IP.
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    // Send a DHCPDISCOVER from a second raw socket and wait for our OFFER.
    RawSocket client(interface_name, ETH_P_ALL);
    uint8_t client_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    frames::DhcpMessage discover;
    discover.operation = 1;
    discover.transaction_id = 0x12345678;
    std::memcpy(discover.client_mac, client_mac, 6);
    discover.options = {53, 1, 1, 255}; // message type DISCOVER

    auto packet = frames::build_dhcp(discover);
    std::vector<uint8_t> frame(14 + 20 + 8 + packet.size());
    const uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    build_ethernet_header(frame.data(), broadcast, client_mac, ETH_P_IP);
    uint8_t* ipv4_header = frame.data() + 14;
    ipv4_header[0] = 0x45;
    const uint16_t ip_total = static_cast<uint16_t>(28 + packet.size());
    ipv4_header[2] = static_cast<uint8_t>(ip_total >> 8);
    ipv4_header[3] = static_cast<uint8_t>(ip_total & 0xFF);
    ipv4_header[8] = 64;
    ipv4_header[9] = 17;
    uint8_t* udp_header = ipv4_header + 20;
    udp_header[0] = 0x44; udp_header[1] = 0x43; // 68 -> 67
    const uint16_t udp_length = static_cast<uint16_t>(8 + packet.size());
    udp_header[4] = static_cast<uint8_t>(udp_length >> 8);
    udp_header[5] = static_cast<uint8_t>(udp_length & 0xFF);
    std::memcpy(udp_header + 8, packet.data(), packet.size());
    client.send(frame.data(), frame.size());

    bool saw_offer = false;
    std::vector<uint8_t> buffer(2048);
    for (int attempt = 0; attempt < 20 && !saw_offer; ++attempt) {
        const int length = client.receive(buffer.data(), buffer.size(), 200);
        if (length <= 0) {
            continue;
        }
        frames::DhcpMessage reply;
        if (!frames::parse_dhcp(buffer.data() + 42, static_cast<size_t>(length) - 42, reply)) {
            continue;
        }
        if (reply.operation == 2 && reply.transaction_id == 0x12345678 && reply.offered_ip != 0) {
            saw_offer = true;
        }
    }
    assert(saw_offer && "rogue dhcp did not answer the DHCPDISCOVER");

    // The DNS responder must answer an A query (it used to deadlock on a
    // blocking MSG_PEEK re-read after consuming the first query).
    {
        const int dns_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(dns_fd >= 0);
        timeval dns_timeout{3, 0};
        ::setsockopt(dns_fd, SOL_SOCKET, SO_RCVTIMEO, &dns_timeout, sizeof(dns_timeout));

        // Minimal A query for example.com.
        std::vector<uint8_t> query;
        const uint16_t query_id = 0xABCD;
        query.push_back(static_cast<uint8_t>(query_id >> 8));
        query.push_back(static_cast<uint8_t>(query_id & 0xFF));
        query.insert(query.end(), {0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
        query.insert(query.end(), {7});
        query.insert(query.end(), {'e', 'x', 'a', 'm', 'p', 'l', 'e'});
        query.push_back(3);
        query.insert(query.end(), {'c', 'o', 'm'});
        query.push_back(0);
        query.insert(query.end(), {0x00, 0x01, 0x00, 0x01}); // QTYPE A, QCLASS IN

        sockaddr_in dns_server{};
        dns_server.sin_family = AF_INET;
        dns_server.sin_port = htons(53);
        dns_server.sin_addr.s_addr = inet_addr("10.42.0.1");
        assert(::sendto(dns_fd, query.data(), query.size(), 0,
                        reinterpret_cast<sockaddr*>(&dns_server), sizeof(dns_server)) > 0);

        std::vector<uint8_t> reply(512);
        const ssize_t reply_length = ::recv(dns_fd, reply.data(), reply.size(), 0);
        assert(reply_length > 12 && "dns responder did not answer");
        // QR set, QDCOUNT 1, ANCOUNT 1.
        assert((reply[2] & 0x80) != 0);
        assert(((reply[6] << 8) | reply[7]) == 1);
        // Answer IP must be 10.42.0.1 (last 4 bytes of the record).
        const size_t answer_ip_offset = static_cast<size_t>(reply_length) - 4;
        assert(reply[answer_ip_offset] == 10 && reply[answer_ip_offset + 1] == 42 &&
               reply[answer_ip_offset + 2] == 0 && reply[answer_ip_offset + 3] == 1);
        ::close(dns_fd);
    }

    cancelled = true;
    worker.join();
    std::puts("rogue-dhcp handshake + dns: OK");
}

void test_arp_spoof_reply(const std::string& interface_name) {
    auto attack = create_attack("arp-spoof");
    assert(attack);
    std::atomic<bool> cancelled{false};
    AttackContext context(interface_name,
                          [](std::string) {},
                          [&cancelled]() { return cancelled.load(); });
    std::thread worker([&]() { attack->run(context); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    // Broadcast an ARP request for 10.42.0.1 and expect a spoofed reply.
    RawSocket client(interface_name, ETH_P_ARP);
    uint8_t client_mac[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    const uint8_t zeros[6] = {0, 0, 0, 0, 0, 0};
    uint8_t request[42];
    frames::build_arp(request, 1, client_mac, 0x0A2A0002, zeros, 0x0A2A0001);
    client.send(request, sizeof(request));

    bool saw_reply = false;
    std::vector<uint8_t> buffer(2048);
    for (int attempt = 0; attempt < 15 && !saw_reply; ++attempt) {
        const int length = client.receive(buffer.data(), buffer.size(), 200);
        if (length < 42 || buffer[12] != 0x08) {
            continue;
        }
        frames::ArpPacket packet;
        if (!frames::parse_arp(buffer.data() + 14, static_cast<size_t>(length) - 14, packet)) {
            continue;
        }
        if (packet.operation == 2 && packet.target_ip == 0x0A2A0002) {
            saw_reply = true;
        }
    }
    assert(saw_reply && "arp spoof did not answer the ARP request");

    cancelled = true;
    worker.join();
    std::puts("arp-spoof reply: OK");
}

void test_all_attacks_run(const std::string& interface_name) {
    for (const auto& info : all_attacks()) {
        const auto logs = run_attack_briefly(info.id, interface_name, 800);
        assert(!logs.empty());
        std::printf("%-12s: %zu log lines, first: %s\n",
                    info.id,
                    logs.size(),
                    logs.front().c_str());
    }
}

} // namespace

int main(int argc, char** argv) {
    const std::string interface_name = argc > 1 ? argv[1] : first_ethernet_interface();
    std::printf("testing on interface %s\n", interface_name.c_str());
    test_rogue_dhcp_handshake(interface_name);
    test_arp_spoof_reply(interface_name);
    test_all_attacks_run(interface_name);
    std::puts("badeth_l2_smoke_tests: OK");
    return 0;
}