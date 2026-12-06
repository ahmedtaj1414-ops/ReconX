#include "PortScanner.hpp"
#include <iostream>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <vector>
#include <string>
#include <sstream>
#include <algorithm>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/select.h>

namespace reconx {

// ─── Parse Ports ─────────────────────────────────────────────────────────────
std::vector<uint16_t> PortScanner::parsePorts(const std::string& portStr) {
    std::vector<uint16_t> ports;
    if (portStr.empty()) return ports;

    std::stringstream ss(portStr);
    std::string token;
    
    while (std::getline(ss, token, ',')) {
        token.erase(remove_if(token.begin(), token.end(), ::isspace), token.end());
        if (token.empty()) continue;

        size_t dashPos = token.find('-');
        if (dashPos != std::string::npos) {
            try {
                int start = std::stoi(token.substr(0, dashPos));
                int end = std::stoi(token.substr(dashPos + 1));
                if (start > end) std::swap(start, end);
                for (int p = start; p <= end; ++p) {
                    if (p >= 1 && p <= 65535) ports.push_back(static_cast<uint16_t>(p));
                }
            } catch (...) {}
        } else {
            try {
                int p = std::stoi(token);
                if (p >= 1 && p <= 65535) ports.push_back(static_cast<uint16_t>(p));
            } catch (...) {}
        }
    }
    return ports;
}

// ─── Smart Default Ports ─────────────────────────────────────────────────────
std::vector<uint16_t> PortScanner::getTop100Ports() {
    return {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 8080};
}

// ─── Resolve Domain to IP ────────────────────────────────────────────────────
std::string PortScanner::resolveIp(const std::string& target) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(target.c_str(), nullptr, &hints, &res) != 0) return "";
    
    char ip[INET_ADDRSTRLEN];
    struct sockaddr_in *addr = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof(ip));
    freeaddrinfo(res);
    return std::string(ip);
}

// ─── Worker Thread Logic (Reliable Sync Connect) ─────────────────────────────
static void scanWorker(std::string ip, std::vector<uint16_t> ports, 
                       int timeoutMs, 
                       std::vector<PortResult>& results, 
                       std::atomic<size_t>& portIndex, 
                       std::mutex& resultsMutex) {
    while (true) {
        size_t idx = portIndex.fetch_add(1);
        if (idx >= ports.size()) break;
        
        uint16_t port = ports[idx];
        PortResult result;
        result.port = port;
        result.state = PortState::Error;
        
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            std::lock_guard<std::mutex> lock(resultsMutex);
            results.push_back(result);
            continue;
        }

        // Set non-blocking
        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        struct sockaddr_in server_addr;
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);
        inet_pton(AF_INET, ip.c_str(), &server_addr.sin_addr);

        auto start = std::chrono::high_resolution_clock::now();
        
        int connect_res = connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr));
        
        if (connect_res < 0) {
            if (errno == EINPROGRESS) {
                // Connection in progress, use select() for timeout
                fd_set write_fds;
                FD_ZERO(&write_fds);
                FD_SET(sock, &write_fds);
                
                struct timeval tv;
                tv.tv_sec = timeoutMs / 1000;
                tv.tv_usec = (timeoutMs % 1000) * 1000;
                
                int select_res = select(sock + 1, nullptr, &write_fds, nullptr, &tv);
                
                if (select_res > 0) {
                    int error = 0;
                    socklen_t len = sizeof(error);
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len);
                    if (error == 0) {
                        result.state = PortState::Open;
                    } else if (error == ECONNREFUSED) {
                        result.state = PortState::Closed;
                    } else {
                        result.state = PortState::Error;
                    }
                } else if (select_res == 0) {
                    result.state = PortState::Timeout;
                }
            } else if (errno == ECONNREFUSED) {
                result.state = PortState::Closed;
            }
        } else {
            result.state = PortState::Open;
        }

        auto end = std::chrono::high_resolution_clock::now();
        result.responseTimeMs = std::chrono::duration<double, std::milli>(end - start).count();

        close(sock);
        
        std::lock_guard<std::mutex> lock(resultsMutex);
        results.push_back(result);
    }
}

// ─── Core Scanning Logic ─────────────────────────────────────────────────────
std::vector<PortResult> PortScanner::scan(const ScanConfig& config) {
    std::string ip = resolveIp(config.target);
    std::vector<PortResult> results;
    
    if (ip.empty()) {
        for (auto p : config.ports) {
            PortResult r;
            r.port = p;
            r.state = PortState::Error;
            results.push_back(r);
        }
        return results;
    }

    std::atomic<size_t> portIndex{0};
    std::mutex resultsMutex;
    
    int threadCount = std::min(static_cast<int>(config.ports.size()), config.threads);
    if (threadCount <= 0) threadCount = 1;
    
    std::vector<std::thread> threads;
    for (int i = 0; i < threadCount; ++i) {
        threads.emplace_back(scanWorker, ip, config.ports, config.timeoutMs, 
                             std::ref(results), std::ref(portIndex), std::ref(resultsMutex));
    }
    
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    
    return results;
}

} // namespace reconx
