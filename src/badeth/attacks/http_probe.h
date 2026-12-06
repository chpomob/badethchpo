/*
 * SPDX-License-Identifier: MIT
 *
 * Shared network probe helpers for the CVE attacks: IPv4 setup, /24 sweep,
 * and a minimal HTTP/1.1 client (plain or TLS via OpenSSL 3).
 */

#pragma once

#include "../attack.h"
#include "raw_socket.h"

#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace badeth {
namespace probes {

inline bool interface_has_ipv4(const std::string& interface_name, std::string& ipv4_out) {
    ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0) {
        return false;
    }
    bool found = false;
    for (auto* address = addresses; address; address = address->ifa_next) {
        if (!address->ifa_addr || address->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if (interface_name != address->ifa_name) {
            continue;
        }
        char buffer[INET_ADDRSTRLEN] = {0};
        auto* sin = reinterpret_cast<sockaddr_in*>(address->ifa_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buffer, sizeof(buffer))) {
            ipv4_out = buffer;
            found = true;
            break;
        }
    }
    freeifaddrs(addresses);
    return found;
}

// Makes sure the interface has an IPv4 address so probes can be sent.
inline std::string ensure_ipv4(AttackContext& context) {
    std::string ipv4;
    if (interface_has_ipv4(context.interface_name(), ipv4)) {
        return ipv4;
    }
    run_ip_command("ip addr replace 10.42.0.1/24 dev " + context.interface_name());
    context.sleep_ms(500);
    if (interface_has_ipv4(context.interface_name(), ipv4)) {
        context.log("assigned 10.42.0.1/24 to " + context.interface_name());
    }
    return ipv4;
}

// /24 base address (network order) of an IPv4 string, or 0.
inline uint32_t subnet_base(const std::string& ipv4) {
    const uint32_t address = inet_addr(ipv4.c_str());
    if (address == INADDR_NONE) {
        return 0;
    }
    return address & 0x00FFFFFFU;
}

inline std::string host_at(uint32_t base_network_order, int last_octet) {
    uint32_t net = base_network_order;
    reinterpret_cast<uint8_t*>(&net)[3] = static_cast<uint8_t>(last_octet);
    char buffer[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &net, buffer, sizeof(buffer));
    return buffer;
}

// Parallel TCP port scan of one /24. Calls on_open for every open port.
inline void sweep_subnet(uint32_t base,
                         int port,
                         int timeout_ms,
                         const std::function<void(const std::string&)>& on_open,
                         const std::function<bool()>& cancelled) {
    struct Pending {
        int fd;
        std::string host;
    };
    std::vector<Pending> pending;
    pending.reserve(254);

    for (int octet = 1; octet <= 254 && !cancelled(); ++octet) {
        const std::string host = host_at(base, octet);
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            continue;
        }
        const int flags = ::fcntl(fd, F_GETFL, 0);
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<uint16_t>(port));
        address.sin_addr.s_addr = inet_addr(host.c_str());
        ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        pending.push_back({fd, host});
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!pending.empty()) {
        if (cancelled()) {
            break;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
            break;
        }
        std::vector<pollfd> descriptors;
        descriptors.reserve(pending.size());
        for (const auto& item : pending) {
            descriptors.push_back({item.fd, POLLOUT, 0});
        }
        const int ready = ::poll(descriptors.data(), descriptors.size(),
                                 static_cast<int>(remaining.count()));
        if (ready < 0) {
            break;
        }
        for (size_t i = 0; i < pending.size();) {
            const short events = descriptors[i].revents;
            if (events & (POLLOUT | POLLERR | POLLHUP)) {
                int error = 0;
                socklen_t error_length = sizeof(error);
                ::getsockopt(pending[i].fd, SOL_SOCKET, SO_ERROR, &error, &error_length);
                if (error == 0) {
                    on_open(pending[i].host);
                }
                ::close(pending[i].fd);
                pending[i] = pending.back();
                pending.pop_back();
            }
            else {
                ++i;
            }
        }
    }
    for (auto& item : pending) {
        ::close(item.fd);
    }
}

struct HttpResponse {
    bool ok{false};
    int status{0};
    std::string body;
    std::string headers;
    std::string error;
};

// Minimal HTTP/1.1 request. `host_header` overrides the Host header value
// (the Citrix attacks use a giant one). `extra_headers` are appended verbatim.
inline HttpResponse http_request(const std::string& host,
                                 int port,
                                 bool use_tls,
                                 const std::string& method,
                                 const std::string& path,
                                 const std::string& host_header,
                                 const std::vector<std::pair<std::string, std::string>>& extra_headers,
                                 int timeout_ms) {
    HttpResponse result;
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        result.error = "socket";
        return result;
    }
    timeval timeout{};
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    address.sin_addr.s_addr = inet_addr(host.c_str());
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        result.error = "connect: " + std::string(std::strerror(errno));
        ::close(fd);
        return result;
    }

    SSL_CTX* ssl_context = nullptr;
    SSL* ssl = nullptr;
    auto send_all = [&](const char* data, size_t length) {
        if (ssl) {
            return ::SSL_write(ssl, data, static_cast<int>(length)) > 0;
        }
        return ::send(fd, data, length, 0) == static_cast<ssize_t>(length);
    };

    if (use_tls) {
        ssl_context = SSL_CTX_new(TLS_client_method());
        if (!ssl_context) {
            result.error = "SSL_CTX_new";
            ::close(fd);
            return result;
        }
        SSL_CTX_set_verify(ssl_context, SSL_VERIFY_NONE, nullptr);
        ssl = SSL_new(ssl_context);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host.c_str());
        if (SSL_connect(ssl) != 1) {
            result.error = "SSL_connect";
            SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(ssl_context);
            ::close(fd);
            return result;
        }
    }

    std::string request = method + " " + path + " HTTP/1.1\r\n" +
                          "Host: " + host_header + "\r\n" +
                          "User-Agent: BadEthChpo/1.1\r\n" +
                          "Connection: close\r\n";
    for (const auto& header : extra_headers) {
        request += header.first + ": " + header.second + "\r\n";
    }
    request += "\r\n";
    if (!send_all(request.data(), request.size())) {
        result.error = "send";
    }

    std::string response;
    char buffer[4096];
    while (true) {
        const ssize_t received = ssl ? ::SSL_read(ssl, buffer, sizeof(buffer))
                                     : ::recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) {
            break;
        }
        response.append(buffer, static_cast<size_t>(received));
        if (response.size() > 4 * 1024 * 1024) {
            break; // cap huge memory dumps
        }
    }

    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ssl_context);
    }
    ::close(fd);

    if (response.empty()) {
        result.error = result.error.empty() ? "empty response" : result.error;
        return result;
    }
    const size_t header_end = response.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        result.error = "bad response";
        return result;
    }
    const std::string head = response.substr(0, header_end);
    result.headers = head;
    result.body = response.substr(header_end + 4);
    const size_t status_start = head.find(' ') + 1;
    const size_t status_end = head.find(' ', status_start);
    if (status_start == std::string::npos || status_end == std::string::npos) {
        result.error = "bad status line";
        return result;
    }
    result.status = std::atoi(head.substr(status_start, status_end - status_start).c_str());
    result.ok = true;
    return result;
}

// Finds a header value (case-insensitive name) in raw response headers.
inline std::string find_header(const std::string& headers, const std::string& name) {
    std::string lower_name = name;
    std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    size_t position = 0;
    while (position <= headers.size()) {
        const size_t line_end = headers.find('\n', position);
        std::string line = headers.substr(
            position,
            (line_end == std::string::npos ? headers.size() : line_end) - position);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            std::transform(key.begin(), key.end(), key.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (key == lower_name) {
                std::string value = line.substr(colon + 1);
                size_t value_start = value.find_first_not_of(" \t");
                value = value_start == std::string::npos ? "" : value.substr(value_start);
                return value;
            }
        }
        if (line_end == std::string::npos) {
            break;
        }
        position = line_end + 1;
    }
    return {};
}

} // namespace probes
} // namespace badeth