#include "ServiceDetector.hpp"
#include <asio.hpp>
#include <array>
#include <chrono>
#include <iostream>

namespace reconx {

std::string ServiceDetector::getServiceName(uint16_t port) {
    switch (port) {
        case 21: return "ftp";
        case 22: return "ssh";
        case 23: return "telnet";
        case 25: return "smtp";
        case 53: return "dns";
        case 80: return "http";
        case 110: return "pop3";
        case 143: return "imap";
        case 443: return "https";
        case 445: return "smb";
        case 3306: return "mysql";
        case 3389: return "rdp";
        case 5432: return "postgresql";
        case 8080: return "http-alt";
        default: return "unknown";
    }
}

std::string ServiceDetector::grabBanner(const std::string& ip, uint16_t port, int timeoutMs) {
    try {
        asio::io_context io;
        asio::ip::tcp::socket socket(io);
        asio::ip::tcp::endpoint endpoint(asio::ip::make_address(ip), port);

        asio::error_code ec;
        socket.open(asio::ip::tcp::v4(), ec);
        if (ec) return "";

        // Set socket to non-blocking for timeout
        socket.non_blocking(true, ec);

        socket.connect(endpoint, ec);
        if (ec && ec != asio::error::would_block) {
            return "";
        }

        // Wait for connection or timeout
        auto start = std::chrono::steady_clock::now();
        while (socket.is_open() && ec == asio::error::would_block) {
            if (std::chrono::steady_clock::now() - start > std::chrono::milliseconds(timeoutMs)) {
                socket.close();
                return "";
            }
            socket.connect(endpoint, ec);
        }

        if (ec) { socket.close(); return ""; }

        // --- Banner reading logic ---
        std::string request;
        if (port == 80 || port == 8080 || port == 8000) {
            request = "GET / HTTP/1.1\r\nHost: " + ip + "\r\nUser-Agent: ReconX/1.0\r\nConnection: close\r\n\r\n";
        } else if (port == 22 || port == 21) {
            // SSH and FTP: send newline to trigger banner
            request = "\r\n";
        } else {
            request = "\r\n";
        }

        // Send request
        asio::write(socket, asio::buffer(request), ec);
        
        // Read response (non-blocking)
        std::array<char, 1024> buffer;
        std::string banner;
        socket.non_blocking(true, ec);

        start = std::chrono::steady_clock::now();
        while (banner.size() < 512) { // Limit read to 512 bytes for safety
            size_t len = socket.read_some(asio::buffer(buffer), ec);
            if (len > 0) {
                banner.append(buffer.data(), len);
            }
            
            if (ec == asio::error::would_block) {
                if (std::chrono::steady_clock::now() - start > std::chrono::milliseconds(timeoutMs)) break;
                continue;
            }
            if (ec) break;
        }

        socket.close();

        // Clean up banner (replace newlines with spaces for single line display)
        for (auto& c : banner) { if (c == '\r' || c == '\n') c = ' '; }
        
        // Trim leading/trailing spaces
        size_t first = banner.find_first_not_of(' ');
        if (first == std::string::npos) return "";
        size_t last = banner.find_last_not_of(' ');
        return banner.substr(first, (last - first + 1));

    } catch (const std::exception& e) {
        return "";
    }
}

} // namespace reconx
