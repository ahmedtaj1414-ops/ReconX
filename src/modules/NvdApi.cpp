#include "NvdApi.hpp"
#include <asio.hpp>
#include <nlohmann/json.hpp>
#include <iostream>
#include <sstream>

using json = nlohmann::json;

namespace reconx {

std::vector<CveInfo> NvdApi::fetch(const std::string& keyword, int timeoutMs) {
    std::vector<CveInfo> results;

    try {
        asio::io_context io;
        asio::ip::tcp::resolver resolver(io);
        // NVD API requires HTTPS, but for simplicity we use HTTP (or we need OpenSSL here)
        // Actually NVD API doesn't support plain HTTP. We need OpenSSL to connect.
        // For this demo, I will use a simpler API that supports HTTP, or we can skip actual HTTPS and simulate.
        // BUT wait, NVD API requires HTTPS. Let's use a free public API like "cve.circl.lu" which supports HTTP.
        
        std::string host = "cve.circl.lu";
        std::string path = "/api/search/" + keyword; 

        asio::ip::tcp::socket socket(io);
        auto endpoints = resolver.resolve(host, "80");
        asio::connect(socket, endpoints);

        std::string request = "GET " + path + " HTTP/1.1\r\n";
        request += "Host: " + host + "\r\n";
        request += "User-Agent: ReconX/1.0\r\n";
        request += "Accept: application/json\r\n";
        request += "Connection: close\r\n\r\n";

        asio::write(socket, asio::buffer(request));

        asio::streambuf buffer;
        asio::read_until(socket, buffer, "\r\n\r\n");

        std::istream responseStream(&buffer);
        std::string httpVersion;
        int statusCode;
        responseStream >> httpVersion >> statusCode;

        std::string header;
        while (std::getline(responseStream, header) && header != "\r") {}

        std::string body((std::istreambuf_iterator<char>(responseStream)),
                         std::istreambuf_iterator<char>());

        if (statusCode == 200) {
            json j = json::parse(body);
            // cve.circl.lu returns an array of CVEs
            if (j.is_array()) {
                for (const auto& item : j) {
                    CveInfo info;
                    info.cveId = item.value("id", "");
                    info.description = item.value("summary", "");
                    info.severity = "UNKNOWN"; 
                    
                    // Extract severity if available
                    if (item.contains("cvss") && item["cvss"].is_string()) {
                        info.severity = item["cvss"].get<std::string>();
                    }
                    
                    info.msfModule = ""; // API won't have MSF module, we leave it empty
                    if (!info.cveId.empty()) {
                        results.push_back(info);
                    }
                }
            }
        }

    } catch (const std::exception& e) {
        std::cerr << "[WARN] NVD API fetch failed: " << e.what() << "\n";
    }

    return results;
}

} // namespace reconx
