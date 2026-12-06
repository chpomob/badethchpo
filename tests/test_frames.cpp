/*
 * SPDX-License-Identifier: MIT
 *
 * Frame builder tests for the BadEth L2 attacks. Build with
 * -DBADETH_BUILD_TESTS=ON; exit code 0 = pass.
 */

#include "attacks/frames.h"
#include "attacks/http_probe.h"
#include "attacks/raw_socket.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace badeth;

namespace {

void test_checksum() {
    // Classic RFC 1071 example.
    const uint8_t data[] = {0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7};
    assert(internet_checksum(data, sizeof(data)) == 0x220D);
}

void test_arp_roundtrip() {
    uint8_t sender[6] = {0x02, 0, 0, 0, 0, 1};
    uint8_t target[6] = {0x02, 0, 0, 0, 0, 2};
    uint8_t frame[64];
    const size_t length = frames::build_arp(frame, 1, sender, 0x0A2A0001, target, 0x0A2A00FF);
    assert(length == 42);
    assert(frame[12] == 0x08 && frame[13] == 0x06); // ETH_P_ARP big endian

    frames::ArpPacket parsed;
    assert(frames::parse_arp(frame + 14, length - 14, parsed));
    assert(parsed.operation == 1);
    assert(std::memcmp(parsed.sender_mac, sender, 6) == 0);
    assert(parsed.sender_ip == 0x0A2A0001);
    assert(std::memcmp(parsed.target_mac, target, 6) == 0);
    assert(parsed.target_ip == 0x0A2A00FF);
}

void test_dhcp_roundtrip() {
    frames::DhcpMessage message;
    message.operation = 1;
    message.transaction_id = 0xDEADBEEF;
    const uint8_t mac[6] = {0x02, 1, 2, 3, 4, 5};
    std::memcpy(message.client_mac, mac, 6);
    message.options = {53, 1, 3, 50, 4, 10, 42, 0, 100, 255};
    message.requested_ip = 0x0A2A0064;

    auto packet = frames::build_dhcp(message);
    assert(packet.size() == 240 + message.options.size());

    frames::DhcpMessage parsed;
    assert(frames::parse_dhcp(packet.data(), packet.size(), parsed));
    assert(parsed.operation == 1);
    assert(parsed.transaction_id == 0xDEADBEEF);
    assert(std::memcmp(parsed.client_mac, mac, 6) == 0);
    assert(parsed.requested_ip == 0x0A2A0064);
}

void test_router_advertisement() {
    frames::RouterAdvertisement advertisement;
    const uint8_t mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    std::memcpy(advertisement.source_mac, mac, 6);
    advertisement.prefix[0] = 0xFD;
    advertisement.prefix[1] = 0x42;
    advertisement.dns[0] = 0xFD;
    advertisement.dns[1] = 0x42;
    advertisement.dns[15] = 1;

    uint8_t frame[256];
    const size_t length = frames::build_router_advertisement(frame, advertisement);
    assert(length == 40 + 16 + 32 + 24); // ipv6 + ra body + prefix opt + rdns opt

    assert((frame[0] >> 4) == 6);   // IPv6
    assert(frame[6] == 58);         // next header ICMPv6
    assert(frame[40] == 134);       // RA type
    assert(frame[41] == 0);
    assert((frame[45] & 0xC0) == 0xC0); // M|O flags set

    // Checksum verifies to zero when recomputed over the full ICMPv6 message.
    const size_t icmp_start = 40;
    const size_t icmp_length = length - icmp_start;
    // 40-byte IPv6 pseudo-header: src + dst + length(BE) + 3 zeros + next header.
    std::vector<uint8_t> pseudo;
    pseudo.insert(pseudo.end(), frame + 8, frame + 24);  // source
    pseudo.insert(pseudo.end(), frame + 24, frame + 40); // destination
    pseudo.push_back(static_cast<uint8_t>(icmp_length >> 24));
    pseudo.push_back(static_cast<uint8_t>((icmp_length >> 16) & 0xFF));
    pseudo.push_back(static_cast<uint8_t>((icmp_length >> 8) & 0xFF));
    pseudo.push_back(static_cast<uint8_t>(icmp_length & 0xFF));
    pseudo.insert(pseudo.end(), {0, 0, 0, 58});
    pseudo.insert(pseudo.end(), frame + icmp_start, frame + length);
    assert(internet_checksum(pseudo.data(), pseudo.size()) == 0);

    // Options: prefix info at icmp+16 (type 1), RDNSS at icmp+16+32 (type 25).
    const uint8_t* options = frame + icmp_start + 16;
    assert(options[0] == 1 && options[1] == 4);
    assert(options[2] == 64); // prefix length
    const uint8_t* rdns = options + 32;
    assert(rdns[0] == 25 && rdns[1] == 3);
    // RDNSS address starts at offset 8 (type, len, reserved 2, lifetime 4).
    assert(rdns[8] == 0xFD && rdns[9] == 0x42 && rdns[23] == 1);
}

void test_bpdu() {
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, 9};
    uint8_t frame[64];
    const size_t length = frames::build_bpdu(frame, mac, 0);
    assert(length == 52);
    assert(frame[0] == 0x01 && frame[1] == 0x80 && frame[2] == 0xC2); // STP multicast
    assert(frame[14] == 0x42 && frame[15] == 0x42 && frame[16] == 0x03); // LLC
    assert(frame[17] == 0 && frame[18] == 0); // protocol id 0 (STP)
    assert(frame[19] == 0 && frame[20] == 0); // version + type
    // Root bridge ID priority 0 + our MAC.
    assert(std::memcmp(frame + 24, mac, 6) == 0);
}

void test_lldp() {
    frames::LldpAdvertisement advertisement;
    const uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
    std::memcpy(advertisement.chassis_mac, mac, 6);
    uint8_t frame[128];
    const size_t length = frames::build_lldp(frame, advertisement);

    assert(frame[12] == 0x88 && frame[13] == 0xCC); // ETH_P_LLDP
    const uint8_t* tlv = frame + 14;
    uint16_t header = static_cast<uint16_t>((tlv[0] << 8) | tlv[1]);
    assert((header >> 9) == 1 && (header & 0x1FF) == 7); // chassis id, 7 bytes
    assert(tlv[2] == 4 && std::memcmp(tlv + 3, mac, 6) == 0); // subtype + MAC

    // Walk to the TTL TLV and the end TLV.
    size_t offset = 14 + 2 + 7;
    header = static_cast<uint16_t>((frame[offset] << 8) | frame[offset + 1]);
    assert((header >> 9) == 2 && (header & 0x1FF) == 8); // port id
    offset += 2 + 8;
    header = static_cast<uint16_t>((frame[offset] << 8) | frame[offset + 1]);
    assert((header >> 9) == 3 && (header & 0x1FF) == 2); // TTL
    offset += 4;
    header = static_cast<uint16_t>((frame[offset] << 8) | frame[offset + 1]);
    assert((header >> 9) == 0 && (header & 0x1FF) == 0); // end of LLDPDU
    assert(offset + 2 == length);
}

void test_double_tagged() {
    const uint8_t destination[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    const uint8_t source[6] = {0x02, 0, 0, 0, 0, 1};
    uint8_t payload[28] = {0};
    uint8_t frame[128];
    const size_t length = frames::build_double_tagged(
        frame, destination, source, 1, 77, payload, sizeof(payload));
    assert(length == 22 + sizeof(payload));
    assert(frame[12] == 0x81 && frame[13] == 0x00); // outer Q tag
    assert(((frame[14] << 8) | frame[15]) == 1);    // outer vlan 1 (PCP 0)
    assert(frame[16] == 0x81 && frame[17] == 0x00); // inner Q tag
    assert(((frame[18] << 8) | frame[19]) == 77);   // inner vlan 77
    assert(frame[20] == 0x08 && frame[21] == 0x06); // inner ARP
}

void test_ipv6_conntrack_probe() {
    frames::ConntrackProbe probe;
    const uint8_t mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    std::memcpy(probe.source_mac, mac, 6);
    const uint8_t multicast[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
    std::memcpy(probe.destination_mac, multicast, 6);
    probe.source_ip[0] = 0xFE; probe.source_ip[1] = 0x80;
    probe.destination_ip[0] = 0xFF; probe.destination_ip[1] = 0x02;
    probe.destination_ip[15] = 0x01;
    probe.source_port = 40000;
    probe.destination_port = 53;
    probe.extension_header_count = 40;

    uint8_t buffer[1024];
    size_t fragment1_length = 0;
    const size_t total = frames::build_ipv6_conntrack_probe(buffer, probe, &fragment1_length);

    // Fragment 1: eth(14) + ipv6(40) + 40*HBH(320) + frag(8) + udp(8) + 16.
    assert(fragment1_length == 14 + 40 + 40 * 8 + 8 + 8 + 16);
    // Fragment 2: eth(14) + ipv6(40) + frag(8) + 16.
    assert(total == fragment1_length + 14 + 40 + 8 + 16);

    // Fragment 1 IPv6 header: next header = 0 (HBH), hop limit 64.
    assert(buffer[14 + 6] == 0);
    assert(buffer[14 + 7] == 64);
    // First HBH chains to the next HBH.
    assert(buffer[14 + 40] == 0);
    // Last HBH chains to the fragment header (44).
    assert(buffer[14 + 40 + 39 * 8] == 44);
    // Fragment header: next=17 (UDP), offset 0, M=1, identification 0x1337.
    const uint8_t* frag1 = buffer + 14 + 40 + 40 * 8;
    assert(frag1[0] == 17);
    assert(((frag1[2] << 8) | frag1[3]) == 0x0001);
    assert(frag1[4] == 0x00 && frag1[5] == 0x00 && frag1[6] == 0x13 && frag1[7] == 0x37);
    // UDP header: ports + length.
    const uint8_t* udp1 = frag1 + 8;
    assert(((udp1[0] << 8) | udp1[1]) == 40000);
    assert(((udp1[2] << 8) | udp1[3]) == 53);
    assert(((udp1[4] << 8) | udp1[5]) == 8 + 32);
    // UDP checksum verifies to zero with the IPv6 pseudo-header.
    std::vector<uint8_t> pseudo;
    pseudo.insert(pseudo.end(), probe.source_ip, probe.source_ip + 16);
    pseudo.insert(pseudo.end(), probe.destination_ip, probe.destination_ip + 16);
    pseudo.insert(pseudo.end(), {0, 0, 0, 40, 0, 0, 0, 17});
    pseudo.insert(pseudo.end(), udp1, udp1 + 8);
    // Payload: first half lives in fragment 1, second half in fragment 2.
    pseudo.insert(pseudo.end(), udp1 + 8, udp1 + 8 + 16);
    pseudo.insert(pseudo.end(), buffer + total - 16, buffer + total);
    assert(internet_checksum(pseudo.data(), pseudo.size()) == 0);

    // Fragment 2: eth + IPv6 (next=44) + fragment header (offset 3, M=0) + data.
    const uint8_t* frame2 = buffer + fragment1_length;
    assert(frame2[12] == 0x86 && frame2[13] == 0xDD); // ETH_P_IPV6
    assert(frame2[14 + 6] == 44);
    const uint8_t* frag2 = frame2 + 14 + 40;
    assert(frag2[0] == 17);
    assert(((frag2[2] << 8) | frag2[3]) == 0x0018); // offset 3, M=0
}

void test_find_header() {
    const std::string headers =
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.28.1\r\n"
        "X-Powered-By: PHP/8.3.14\r\n"
        "Content-Length: 0\r\n";
    assert(probes::find_header(headers, "Server") == "nginx/1.28.1");
    assert(probes::find_header(headers, "server") == "nginx/1.28.1");
    assert(probes::find_header(headers, "X-POWERED-BY") == "PHP/8.3.14");
    assert(probes::find_header(headers, "Missing").empty());
}

} // namespace

int main() {
    test_checksum();
    test_find_header();
    test_arp_roundtrip();
    test_dhcp_roundtrip();
    test_router_advertisement();
    test_bpdu();
    test_lldp();
    test_double_tagged();
    test_ipv6_conntrack_probe();
    std::puts("test_frames: OK");
    return 0;
}