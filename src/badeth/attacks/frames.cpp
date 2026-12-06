/*
 * SPDX-License-Identifier: MIT
 */

#include "frames.h"

#include "raw_socket.h"

#include <cstring>

namespace badeth {
namespace frames {
namespace {

void write_u16(uint8_t* out, uint16_t value) {
    out[0] = static_cast<uint8_t>(value >> 8);
    out[1] = static_cast<uint8_t>(value & 0xFF);
}

void write_u32(uint8_t* out, uint32_t value) {
    out[0] = static_cast<uint8_t>(value >> 24);
    out[1] = static_cast<uint8_t>((value >> 16) & 0xFF);
    out[2] = static_cast<uint8_t>((value >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(value & 0xFF);
}

uint16_t read_u16(const uint8_t* in) {
    return static_cast<uint16_t>((in[0] << 8) | in[1]);
}

uint32_t read_u32(const uint8_t* in) {
    return (static_cast<uint32_t>(in[0]) << 24) | (static_cast<uint32_t>(in[1]) << 16) |
           (static_cast<uint32_t>(in[2]) << 8) | static_cast<uint32_t>(in[3]);
}

} // namespace

size_t build_arp(uint8_t* out,
                 uint16_t operation,
                 const uint8_t sender_mac[6],
                 uint32_t sender_ip,
                 const uint8_t target_mac[6],
                 uint32_t target_ip) {
    // Ethernet header: broadcast destination for requests/replies.
    const uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    build_ethernet_header(out, broadcast, sender_mac, ETH_P_ARP);

    uint8_t* arp = out + kEthernetHeaderSize;
    write_u16(arp + 0, 1);   // htype ethernet
    write_u16(arp + 2, 0x0800); // ptype IPv4
    arp[4] = 6;              // hlen
    arp[5] = 6;              // plen
    write_u16(arp + 6, operation);
    std::memcpy(arp + 8, sender_mac, 6);
    write_u32(arp + 14, sender_ip);
    std::memcpy(arp + 18, target_mac, 6);
    write_u32(arp + 24, target_ip);
    return kEthernetHeaderSize + 28;
}

bool parse_arp(const uint8_t* data, size_t length, ArpPacket& out) {
    if (length < 28) {
        return false;
    }
    out.operation = read_u16(data + 6);
    std::memcpy(out.sender_mac, data + 8, 6);
    out.sender_ip = read_u32(data + 14);
    std::memcpy(out.target_mac, data + 18, 6);
    out.target_ip = read_u32(data + 24);
    return true;
}

std::vector<uint8_t> build_dhcp(const DhcpMessage& message) {
    std::vector<uint8_t> packet(240 + message.options.size(), 0);
    uint8_t* out = packet.data();

    out[0] = message.operation;
    out[1] = message.hardware_type;
    out[2] = message.hardware_length;
    out[3] = 0; // hops
    write_u32(out + 4, message.transaction_id);
    // secs, flags stay zero
    // ciaddr zero
    write_u32(out + 16, message.offered_ip); // yiaddr
    // siaddr zero
    std::memcpy(out + 28, message.client_mac, 6); // chaddr
    // sname, file zero
    write_u32(out + 236, 0x63825363); // magic cookie
    std::memcpy(out + 240, message.options.data(), message.options.size());
    return packet;
}

bool parse_dhcp(const uint8_t* bootp, size_t length, DhcpMessage& out) {
    // `bootp` points at the BOOTP/DHCP message itself (no ethernet header).
    if (length < 240) {
        return false;
    }
    if (read_u32(bootp + 236) != 0x63825363) {
        return false;
    }
    out.operation = bootp[0];
    out.hardware_type = bootp[1];
    out.hardware_length = bootp[2];
    out.transaction_id = read_u32(bootp + 4);
    std::memcpy(out.client_mac, bootp + 28, 6);
    out.offered_ip = read_u32(bootp + 16);

    out.options.clear();
    const size_t options_offset = 240;
    for (size_t i = options_offset; i < length; ++i) {
        out.options.push_back(bootp[i]);
    }
    // Locate option 50 (requested address) for DHCPREQUEST. The magic cookie
    // is stored separately at BOOTP offset 236, so options start at index 0.
    out.requested_ip = 0;
    for (size_t i = 0; i + 5 <= out.options.size(); ++i) {
        if (out.options[i] == 50 && out.options[i + 1] == 4) {
            out.requested_ip = read_u32(&out.options[i + 2]);
            break;
        }
    }
    return true;
}

size_t build_router_advertisement(uint8_t* out, const RouterAdvertisement& advertisement) {
    // Link-local source derived from the MAC (EUI-64 with universal bit flipped).
    const uint8_t source_ip[16] = {
        0xFE, 0x80, 0, 0, 0, 0, 0, 0,
        // EUI-64 interface identifier from the MAC.
        static_cast<uint8_t>(advertisement.source_mac[0] ^ 0x02), advertisement.source_mac[1],
        advertisement.source_mac[2], 0xFF, 0xFE,
        advertisement.source_mac[3], advertisement.source_mac[4], advertisement.source_mac[5],
    };
    const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};

    size_t offset = 0;
    // IPv6 header (40 bytes).
    out[offset++] = 0x60; // version 6
    out[offset++] = 0;
    write_u16(out + offset, 0); offset += 2;  // traffic class + flow label
    write_u16(out + offset, 0); offset += 2;  // payload length (patched below)
    out[offset++] = 58;                        // next header: ICMPv6
    out[offset++] = 64;                        // hop limit
    std::memcpy(out + offset, source_ip, 16); offset += 16;
    std::memcpy(out + offset, all_nodes, 16); offset += 16;

    // ICMPv6 Router Advertisement (RFC 4861 section 4.2).
    const size_t icmp_start = offset;
    out[offset++] = 134; // type
    out[offset++] = 0;   // code
    write_u16(out + offset, 0); offset += 2; // checksum (filled below)
    out[offset++] = 255;                          // current hop limit
    out[offset++] = static_cast<uint8_t>(0xC0 | (advertisement.preference & 0x3F)); // M|O|prf
    write_u16(out + offset, static_cast<uint16_t>(advertisement.lifetime)); offset += 2;
    write_u32(out + offset, 0); offset += 4; // reachable time
    write_u32(out + offset, 0); offset += 4; // retimer

    // Prefix information option (type 1, 32 bytes total).
    out[offset++] = 1;   // type
    out[offset++] = 4;   // length: 4 * 8 = 32 bytes incl. header
    out[offset++] = 64;  // prefix length
    out[offset++] = 0xC0; // L=1 P=1, reserved
    write_u32(out + offset, 0); offset += 4; // valid lifetime
    write_u32(out + offset, 0); offset += 4; // preferred lifetime
    write_u32(out + offset, 0); offset += 4; // reserved
    std::memcpy(out + offset, advertisement.prefix, 16); offset += 16;

    // RDNSS option (type 25, 24 bytes total).
    out[offset++] = 25;  // type
    out[offset++] = 3;   // length: 3 * 8 = 24 bytes incl. header
    write_u16(out + offset, 0); offset += 2; // reserved
    write_u32(out + offset, 0); offset += 4; // lifetime
    std::memcpy(out + offset, advertisement.dns, 16); offset += 16;

    // Patch the IPv6 payload length, then compute the ICMPv6 checksum with a
    // proper 40-byte IPv6 pseudo-header.
    write_u16(out + 4, static_cast<uint16_t>(offset - icmp_start));
    const size_t icmp_length = offset - icmp_start;
    // IPv6 pseudo-header (RFC 8200): src(16) + dst(16) + upper-layer length(4)
    // + zeros(3) + next header(1) = 40 bytes.
    std::vector<uint8_t> pseudo;
    pseudo.reserve(40 + icmp_length);
    pseudo.insert(pseudo.end(), source_ip, source_ip + 16);
    pseudo.insert(pseudo.end(), all_nodes, all_nodes + 16);
    const uint32_t length_be = htonl(static_cast<uint32_t>(icmp_length));
    pseudo.insert(pseudo.end(), reinterpret_cast<const uint8_t*>(&length_be),
                  reinterpret_cast<const uint8_t*>(&length_be) + 4);
    pseudo.insert(pseudo.end(), {0, 0, 0, 58});
    pseudo.insert(pseudo.end(), out + icmp_start, out + offset);
    const uint16_t checksum = internet_checksum(pseudo.data(), pseudo.size());
    write_u16(out + icmp_start + 2, checksum);

    return offset;
}

size_t build_bpdu(uint8_t* out, const uint8_t bridge_mac[6], uint16_t bridge_priority) {
    // Ethernet: dst 01:80:C2:00:00:00 (STP), len field carries 0x0026? Use LLC.
    const uint8_t stp_destination[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x00};
    out[0] = stp_destination[0]; out[1] = stp_destination[1]; out[2] = stp_destination[2];
    out[3] = stp_destination[3]; out[4] = stp_destination[4]; out[5] = stp_destination[5];
    std::memcpy(out + 6, bridge_mac, 6);
    // 802.3 length (BPDU is 35 bytes of LLC data + ...). Use LLC/SNAP-less 802.2.
    write_u16(out + 12, 0x0026); // length 38 (LLC 3 + BPDU 35)
    // LLC: DSAP 0x42, SSAP 0x42, CTRL 0x03 (STP unnumbered).
    out[14] = 0x42; out[15] = 0x42; out[16] = 0x03;

    uint8_t* bpdu = out + 17;
    write_u16(bpdu + 0, 0);    // protocol ID
    bpdu[2] = 0;               // version
    bpdu[3] = 0;               // BPDU type: config
    bpdu[4] = 0;               // flags: proposal/agreement off, TC ack off
    // Root bridge ID: priority + our MAC (we claim to be root).
    write_u16(bpdu + 5, bridge_priority);
    std::memcpy(bpdu + 7, bridge_mac, 6);
    write_u32(bpdu + 13, 0);   // root path cost
    write_u16(bpdu + 17, bridge_priority); // bridge priority
    std::memcpy(bpdu + 19, bridge_mac, 6); // bridge ID
    write_u16(bpdu + 25, 0);   // port ID
    write_u16(bpdu + 27, 0);   // message age
    write_u16(bpdu + 29, 20);  // max age (2 s)
    write_u16(bpdu + 31, 2);   // hello time
    write_u16(bpdu + 33, 15);  // forward delay
    return 17 + 35;
}

size_t build_lldp(uint8_t* out, const LldpAdvertisement& advertisement) {
    const uint8_t lldp_destination[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};
    build_ethernet_header(out, lldp_destination, advertisement.chassis_mac, 0x88CC);

    size_t offset = kEthernetHeaderSize;
    auto add_tlv = [&](uint8_t type, const uint8_t* value, uint8_t length) {
        // TLV header: 7-bit type, 9-bit length (IEEE 802.1AB 8.5.2).
        write_u16(out + offset, static_cast<uint16_t>((static_cast<uint16_t>(type) << 9) | length));
        offset += 2;
        if (length > 0 && value) {
            std::memcpy(out + offset, value, length);
        }
        offset += length;
    };

    // Chassis ID (subtype MAC address = 4).
    uint8_t chassis_value[7];
    chassis_value[0] = 4;
    std::memcpy(chassis_value + 1, advertisement.chassis_mac, 6);
    add_tlv(1, chassis_value, 7);

    // Port ID (subtype MAC address = 5): subtype + 6-byte MAC + interface number.
    uint8_t port_value[8];
    port_value[0] = 5;
    std::memcpy(port_value + 1, advertisement.chassis_mac, 6);
    port_value[7] = 1;
    add_tlv(2, port_value, 8);

    // TTL.
    uint8_t ttl_value[2];
    write_u16(ttl_value, static_cast<uint16_t>(advertisement.ttl_seconds));
    add_tlv(3, ttl_value, 2);

    // End of LLDPDU.
    add_tlv(0, nullptr, 0);
    return offset;
}

size_t build_ipv6_conntrack_probe(uint8_t* out,
                                  const ConntrackProbe& probe,
                                  size_t* fragment1_length) {
    // Payload carried after the UDP header of fragment 1.
    uint8_t payload[32];
    for (size_t i = 0; i < sizeof(payload); ++i) {
        payload[i] = static_cast<uint8_t>(0xA0 + (i & 0x0F));
    }

    const int extensions = probe.extension_header_count < 1 ? 1 : probe.extension_header_count;
    // Fragment 1: ethernet + IPv6 + K*HBH + fragment header + UDP + payload/2.
    const size_t fragment1_size =
        14 + 40 + extensions * 8 + 8 + 8 + sizeof(payload) / 2;
    // Fragment 2: ethernet + IPv6 + fragment header + payload/2.
    const size_t fragment2_size = 14 + 40 + 8 + sizeof(payload) / 2;

    auto write_ipv6_header = [&](uint8_t* header, uint16_t payload_length, uint8_t next_header) {
        header[0] = 0x60;
        header[1] = 0;
        write_u16(header + 2, 0); // flow label
        write_u16(header + 4, payload_length);
        header[6] = next_header;
        header[7] = 64; // hop limit
        std::memcpy(header + 8, probe.source_ip, 16);
        std::memcpy(header + 24, probe.destination_ip, 16);
    };

    auto write_fragment_header = [&](uint8_t* fragment_header, uint8_t next_header,
                                     uint16_t offset_m_flag, uint32_t identification) {
        fragment_header[0] = next_header;
        fragment_header[1] = 0;
        write_u16(fragment_header + 2, offset_m_flag);
        write_u32(fragment_header + 4, identification);
    };

    // ---- Fragment 1 ----
    uint8_t* frame1 = out;
    build_ethernet_header(frame1, probe.destination_mac, probe.source_mac, ETH_P_IPV6);
    // Payload length counts everything after the IPv6 header.
    const uint16_t fragment1_payload_length =
        static_cast<uint16_t>(extensions * 8 + 8 + 8 + sizeof(payload) / 2);
    write_ipv6_header(frame1 + 14, fragment1_payload_length, 0); // next: HBH

    uint8_t* extension = frame1 + 14 + 40;
    for (int i = 0; i < extensions; ++i) {
        // Hop-by-Hop: next header = another HBH, or the fragment header on the
        // last one. HdrExtLen 0 = 8-byte base, zeros act as Pad1 options.
        extension[0] = (i + 1 < extensions) ? 0 : 44;
        extension[1] = 0;
        std::memset(extension + 2, 0, 6);
        extension += 8;
    }

    // First fragment: offset 0, More fragments = 1.
    write_fragment_header(extension, 17, 0x0001, probe.identification);
    extension += 8;

    // UDP header. Checksum computed over the whole datagram (pseudo-header +
    // UDP header + full payload) as required for fragmented IPv6 UDP.
    const uint16_t udp_length = static_cast<uint16_t>(8 + sizeof(payload));
    write_u16(extension + 0, probe.source_port);
    write_u16(extension + 2, probe.destination_port);
    write_u16(extension + 4, udp_length);
    write_u16(extension + 6, 0); // checksum patched below
    std::memcpy(extension + 8, payload, sizeof(payload) / 2);

    const uint8_t* udp_start = extension;
    std::vector<uint8_t> checksum_buffer;
    checksum_buffer.reserve(40 + 8 + sizeof(payload));
    checksum_buffer.insert(checksum_buffer.end(), probe.source_ip, probe.source_ip + 16);
    checksum_buffer.insert(checksum_buffer.end(), probe.destination_ip, probe.destination_ip + 16);
    // Pseudo-header: upper-layer length (BE), 3 zeros, next header.
    const uint32_t udp_length_be = htonl(static_cast<uint32_t>(udp_length));
    checksum_buffer.insert(checksum_buffer.end(), reinterpret_cast<const uint8_t*>(&udp_length_be),
                           reinterpret_cast<const uint8_t*>(&udp_length_be) + 4);
    checksum_buffer.insert(checksum_buffer.end(), {0, 0, 0, 17});
    // UDP header (checksum field still zero) + full payload.
    checksum_buffer.insert(checksum_buffer.end(), udp_start, udp_start + 8);
    checksum_buffer.insert(checksum_buffer.end(), payload, payload + sizeof(payload));
    const uint16_t checksum = internet_checksum(checksum_buffer.data(), checksum_buffer.size());
    write_u16(const_cast<uint8_t*>(udp_start) + 6, checksum);

    // ---- Fragment 2 ----
    uint8_t* frame2 = out + fragment1_size;
    build_ethernet_header(frame2, probe.destination_mac, probe.source_mac, ETH_P_IPV6);
    const uint16_t fragment2_payload_length = static_cast<uint16_t>(8 + sizeof(payload) / 2);
    write_ipv6_header(frame2 + 14, fragment2_payload_length, 44); // next: fragment
    // Offset in 8-byte units: UDP header (8) + first payload half (16) = 24 -> 3.
    write_fragment_header(frame2 + 54, 17, 0x0018, probe.identification); // offset 3, M=0
    std::memcpy(frame2 + 62, payload + sizeof(payload) / 2, sizeof(payload) / 2);

    *fragment1_length = fragment1_size;
    return fragment1_size + fragment2_size;
}

size_t build_double_tagged(uint8_t* out,
                           const uint8_t destination[6],
                           const uint8_t source[6],
                           uint16_t outer_vlan,
                           uint16_t inner_vlan,
                           const uint8_t* payload,
                           size_t payload_length) {
    std::memcpy(out, destination, 6);
    std::memcpy(out + 6, source, 6);
    write_u16(out + 12, 0x8100); // outer Q tag
    write_u16(out + 14, outer_vlan);
    write_u16(out + 16, 0x8100); // inner Q tag
    write_u16(out + 18, inner_vlan);
    // Inner ethertype: infer ARP vs IP from payload start; default to ARP.
    write_u16(out + 20, ETH_P_ARP);
    std::memcpy(out + 22, payload, payload_length);
    return 22 + payload_length;
}

} // namespace frames
} // namespace badeth