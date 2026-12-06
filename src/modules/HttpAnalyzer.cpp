#include "HttpAnalyzer.hpp"
#include <asio.hpp>
#include <iostream>
#include <sstream>
#include <vector>

namespace reconx {

static void parseUrl(const std::string& url, std::string& host, std::string& path, bool& useSsl, int& port) {
    std::string u = url;
    useSsl = false;
    port = 80;
    path = "/";
    host = u;

    // Remove http:// or https://
    if (u.find("https://") == 0) {
        useSsl = true;
        port = 443;
        u = u.substr(8);
    } else if (u.find("http://") == 0) {
        u = u.substr(7);
    }

    // Extract path
    size_t slashPos = u.find('/');
    if (slashPos != std::string::npos) {
        host = u.substr(0, slashPos);
        path = u.substr(slashPos);
    } else {
        host = u;
    }

    // Extract port if present in host (e.g., example.com:8080)
    size_t colonPos = host.find(':');
    if (colonPos != std::string::npos) {
        try { port = std::stoi(host.substr(colonPos + 1)); } catch(...) {}
        host = host.substr(0, colonPos);
    }
}

HttpResult HttpAnalyzer::analyze(const std::string& url, int timeoutMs) {
    HttpResult result;
    result.url = url;

    std::string host, path;
    bool useSsl;
    int port;
    parseUrl(url, host, path, useSsl, port);

    // For now, we only support HTTP (port 80) for raw socket reading.
    // HTTPS support requires TLS handshake which we will add in TLS module.
    if (useSsl) {
        result.error = "HTTPS analysis requires TLS module (coming next). Try http:// URLs for now.";
        return result;
    }

    try {
        asio::io_context io;
        asio::ip::tcp::resolver resolver(io);
        auto endpoints = resolver.resolve(host, std::to_string(port));

        asio::ip::tcp::socket socket(io);
        
        // Connect with timeout
        asio::steady_timer timer(io);
        bool connected = false;
        bool timedOut = false;

        asio::async_connect(socket, endpoints, [&](const asio::error_code& ec, const asio::ip::tcp::endpoint&) {
            if (!ec) connected = true;
            else result.error = "Connection failed: " + ec.message();
        });

        timer.expires_after(std::chrono::milliseconds(timeoutMs));
        timer.async_wait([&](const asio::error_code& ec) {
            if (!ec && !connected) {
                timedOut = true;
                socket.close();
            }
        });

        io.run();

        if (timedOut) {
            result.error = "Connection timed out.";
            return result;
        }
        if (!connected) {
            return result; // Error already set
        }

        // Send HTTP GET request
        std::string request = "GET " + path + " HTTP/1.1\r\n";
        request += "Host: " + host + "\r\n";
        request += "User-Agent: ReconX/1.0\r\n";
        request += "Accept: */*\r\n";
        request += "Connection: close\r\n\r\n";

        asio::write(socket, asio::buffer(request));

        // Read response
        asio::streambuf buffer;
        asio::read_until(socket, buffer, "\r\n\r\n"); // Read headers

        std::istream responseStream(&buffer);
        std::string httpVersion;
        responseStream >> httpVersion;
        responseStream >> result.statusCode;
        std::getline(responseStream, result.statusText);

        // Parse Headers
        std::string header;
        while (std::getline(responseStream, header) && header != "\r") {
            if (!header.empty() && header.back() == '\r') header.pop_back();
            
            size_t colonPos = header.find(':');
            if (colonPos != std::string::npos) {
                std::string key = header.substr(0, colonPos);
                std::string value = header.substr(colonPos + 1);
                // Trim leading space
                if (!value.empty() && value[0] == ' ') value = value.substr(1);
                
                result.headers.push_back({key, value});
                
                if (key == "Server") result.serverHeader = value;
                if (key == "Location") result.redirects.push_back(value);
            }
        }

        result.finalUrl = url; // For now, we don't follow redirects automatically

    } catch (const std::exception& e) {
        result.error = e.what();
    }

    return result;
}

} // namespace reconx
