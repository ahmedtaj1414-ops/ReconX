#include "HostIntel.hpp"
#include "../modules/PortScanner.hpp"
#include <iostream>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <cstring>
#include <asio.hpp>  

namespace reconx {

HostInfo HostIntel::gather(const std::string& target, int timeoutMs) {
    HostInfo info;
    info.target = target;

    // 1. Resolve IP
    info.resolvedIp = PortScanner::resolveIp(target);
    if (info.resolvedIp.empty()) {
        info.error = "Could not resolve target IP.";
        return info;
    }

    // 2. Reverse DNS
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, info.resolvedIp.c_str(), &sa.sin_addr);

    char host[NI_MAXHOST];
    if (getnameinfo(reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa),
                    host, sizeof(host), nullptr, 0, NI_NAMEREQD) == 0) {
        info.reverseDns = std::string(host);
    } else {
        info.reverseDns = "Not available";
    }

    // 3. Reachability Check (Simple TCP connect to port 80 or 443)
    // If we can't connect, try ICMP-like via raw socket is too complex for now.
    // We use Asio TCP connect to a common port as a "reachability" test.
    try {
        asio::io_context io;
        asio::ip::tcp::socket socket(io);
        asio::ip::tcp::endpoint endpoint(asio::ip::make_address(info.resolvedIp), 80);
        
        asio::error_code ec;
        socket.open(asio::ip::tcp::v4(), ec);
        socket.non_blocking(true, ec);
        socket.connect(endpoint, ec);
        
        if (!ec || ec == asio::error::connection_refused) {
            info.reachable = true; // Connection successful or refused means host is up
        }
    } catch (...) {
        // Ignore errors, reachable remains false
    }

    return info;
}

} // namespace reconx
