/*
 * SPDX-License-Identifier: MIT
 *
 * Minimal AF_PACKET helpers for the BadEth L2 attacks. No libpcap: plain
 * raw sockets, which is all CardputerZero needs.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace badeth {

constexpr size_t kEthernetHeaderSize = 14;

inline void mac_from_string(const char* text, uint8_t out[6]) {
    unsigned int values[6] = {0};
    std::sscanf(text, "%x:%x:%x:%x:%x:%x",
                &values[0], &values[1], &values[2], &values[3], &values[4], &values[5]);
    for (int i = 0; i < 6; ++i) {
        out[i] = static_cast<uint8_t>(values[i]);
    }
}

inline std::string mac_to_string(const uint8_t mac[6]) {
    char buffer[18];
    std::snprintf(buffer, sizeof(buffer),
                  "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buffer;
}

inline void build_ethernet_header(uint8_t* out,
                                  const uint8_t destination[6],
                                  const uint8_t source[6],
                                  uint16_t ethertype) {
    std::memcpy(out, destination, 6);
    std::memcpy(out + 6, source, 6);
    // Ethertype is big-endian on the wire regardless of host order.
    out[12] = static_cast<uint8_t>(ethertype >> 8);
    out[13] = static_cast<uint8_t>(ethertype & 0xFF);
}

// Standard internet checksum (RFC 1071).
inline uint16_t internet_checksum(const void* data, size_t length) {
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < length; i += 2) {
        sum += static_cast<uint32_t>((bytes[i] << 8) | bytes[i + 1]);
    }
    if (length & 1) {
        sum += static_cast<uint32_t>(bytes[length - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

class RawSocket {
public:
    explicit RawSocket(const std::string& interface_name, uint16_t ethertype = ETH_P_ALL) {
        socket_ = ::socket(AF_PACKET, SOCK_RAW, htons(ethertype));
        if (socket_ < 0) {
            throw std::runtime_error(std::string("socket(AF_PACKET): ") + std::strerror(errno));
        }
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_protocol = htons(ethertype);
        address.sll_ifindex = static_cast<int>(if_nametoindex(interface_name.c_str()));
        if (address.sll_ifindex == 0) {
            ::close(socket_);
            throw std::runtime_error("unknown interface: " + interface_name);
        }
        if (::bind(socket_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
            ::close(socket_);
            throw std::runtime_error(std::string("bind(AF_PACKET): ") + std::strerror(errno));
        }
        interface_index_ = address.sll_ifindex;
    }

    ~RawSocket() {
        if (socket_ >= 0) {
            ::close(socket_);
        }
    }

    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;

    int fd() const { return socket_; }

    void send(const uint8_t* data, size_t length) {
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_ifindex = interface_index_;
        address.sll_halen = ETH_ALEN;
        std::memcpy(address.sll_addr, data, 6);
        if (::sendto(socket_, data, length, 0,
                     reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
            throw std::runtime_error(std::string("sendto(AF_PACKET): ") + std::strerror(errno));
        }
    }

    // Returns 0 on timeout, >0 bytes read, <0 on error.
    int receive(uint8_t* buffer, size_t capacity, int timeout_milliseconds) {
        timeval timeout{};
        timeout.tv_sec = timeout_milliseconds / 1000;
        timeout.tv_usec = (timeout_milliseconds % 1000) * 1000;
        ::setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        const ssize_t length = ::recv(socket_, buffer, capacity, 0);
        if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            throw std::runtime_error(std::string("recv(AF_PACKET): ") + std::strerror(errno));
        }
        return static_cast<int>(length);
    }

private:
    int socket_{-1};
    int interface_index_{0};
};

// Runs an iproute2 command, ignoring failures (the address may already exist).
inline void run_ip_command(const std::string& command) {
    const std::string full = command + " 2>/dev/null";
    if (::system(full.c_str()) == -1) {
        // Best effort only.
    }
}

// Reads the MAC address of an interface from sysfs.
inline bool read_interface_mac(const std::string& interface_name, uint8_t out[6]) {
    const std::string path = "/sys/class/net/" + interface_name + "/address";
    FILE* handle = std::fopen(path.c_str(), "rb");
    if (!handle) {
        return false;
    }
    char buffer[32] = {0};
    const bool ok = std::fgets(buffer, sizeof(buffer), handle) != nullptr;
    std::fclose(handle);
    if (!ok) {
        return false;
    }
    mac_from_string(buffer, out);
    return true;
}

inline std::string our_mac_string(const std::string& interface_name) {
    uint8_t mac[6] = {0};
    if (!read_interface_mac(interface_name, mac)) {
        return "00:00:00:00:00:00";
    }
    return mac_to_string(mac);
}

} // namespace badeth