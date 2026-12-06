#include "GeoIP.hpp"
#include <asio.hpp>
#include <iostream>
#include <sstream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace reconx {

GeoInfo GeoIP::lookup(const std::string& ip, int timeoutMs) {
    GeoInfo info;
    info.ip = ip;
    (void)timeoutMs;  
    try {
        asio::io_context io;
        asio::ip::tcp::resolver resolver(io);
        auto endpoints = resolver.resolve("ip-api.com", "80");

        asio::ip::tcp::socket socket(io);
        asio::connect(socket, endpoints);

        std::string request = "GET /json/" + ip + " HTTP/1.1\r\n";
        request += "Host: ip-api.com\r\n";
        request += "User-Agent: ReconX/1.0\r\n";
        request += "Connection: close\r\n\r\n";

        asio::write(socket, asio::buffer(request));

        asio::streambuf buffer;
        asio::read_until(socket, buffer, "\r\n\r\n");

        std::istream responseStream(&buffer);
        std::string httpVersion;
        int statusCode;
        responseStream >> httpVersion >> statusCode;

        // Skip headers
        std::string header;
        while (std::getline(responseStream, header) && header != "\r") {}

        // Read body
        std::string body((std::istreambuf_iterator<char>(responseStream)),
                         std::istreambuf_iterator<char>());

        json j = json::parse(body);
        if (j.contains("status") && j["status"] == "success") {
            info.country = j.value("country", "Unknown");
            info.city = j.value("city", "Unknown");
            info.isp = j.value("isp", "Unknown");
            info.org = j.value("org", "Unknown");
        } else {
            info.error = j.value("message", "Lookup failed");
        }

    } catch (const std::exception& e) {
        info.error = e.what();
    }

    return info;
}

} // namespace reconx
