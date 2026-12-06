#include "DnsRecon.hpp"
#include <iostream>
#include <vector>
#include <cstring>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>

namespace reconx {

// Helper: convert sockaddr to IP string
static std::string sockaddrToIp(struct sockaddr* sa) {
    char buf[INET6_ADDRSTRLEN];
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in* sin = reinterpret_cast<struct sockaddr_in*>(sa);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        return std::string(buf);
    } else if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6* sin6 = reinterpret_cast<struct sockaddr_in6*>(sa);
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        return std::string(buf);
    }
    return "";
}

DnsResult DnsRecon::query(const std::string& target) {
    DnsResult result;
    result.target = target;

    // ─── A Records (IPv4) ───────────────────────────────────────────────────
    struct addrinfo hints, *res, *p;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET; // IPv4
    hints.ai_socktype = SOCK_STREAM;

    int status = getaddrinfo(target.c_str(), nullptr, &hints, &res);
    if (status == 0) {
        for (p = res; p != nullptr; p = p->ai_next) {
            std::string ip = sockaddrToIp(p->ai_addr);
            if (!ip.empty()) result.records.push_back({"A", ip});
        }
        freeaddrinfo(res);
    }

    // ─── AAAA Records (IPv6) ────────────────────────────────────────────────
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET6; // IPv6
    hints.ai_socktype = SOCK_STREAM;

    status = getaddrinfo(target.c_str(), nullptr, &hints, &res);
    if (status == 0) {
        for (p = res; p != nullptr; p = p->ai_next) {
            std::string ip = sockaddrToIp(p->ai_addr);
            if (!ip.empty()) result.records.push_back({"AAAA", ip});
        }
        freeaddrinfo(res);
    }

    // ─── PTR (Reverse DNS) for first A record ───────────────────────────────
    // (Optional but nice to have)
    std::string firstIp;
    for (auto& rec : result.records) {
        if (rec.type == "A") { firstIp = rec.value; break; }
    }
    
    if (!firstIp.empty()) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        inet_pton(AF_INET, firstIp.c_str(), &sa.sin_addr);
        
        char host[NI_MAXHOST];
        if (getnameinfo(reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa),
                        host, sizeof(host), nullptr, 0, NI_NAMEREQD) == 0) {
            result.records.push_back({"PTR", std::string(host)});
        }
    }

    if (result.records.empty()) {
        result.error = "DNS resolution failed. Target not found or no records.";
    }

    return result;
}

} // namespace reconx
