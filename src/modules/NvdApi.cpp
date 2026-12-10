#include "NvdApi.hpp"
#include <asio.hpp>
#include <nlohmann/json.hpp>
#include <iostream>
#include <sstream>
#include <vector>
#include <cctype>
#include <iomanip>

using json = nlohmann::json;

namespace reconx {

// --- Semver-aware comparison -------------------------------------------------
// Compares dotted version strings numerically segment-by-segment instead of
// lexicographically, so "1.9" vs "1.20" (or "1.27.5" vs "1.20.0") compare
// correctly. Missing trailing segments are treated as 0.
static std::vector<long> parseVersionSegments(const std::string& v) {
    std::vector<long> parts;
    std::stringstream ss(v);
    std::string token;
    while (std::getline(ss, token, '.')) {
        // Strip any non-digit suffix (e.g. "5-beta" -> "5") so odd CPE/banner
        // strings don't throw; unparseable tokens become 0 rather than
        // aborting the whole comparison.
        std::string digits;
        for (char c : token) {
            if (std::isdigit(static_cast<unsigned char>(c))) digits += c;
            else break;
        }
        try { parts.push_back(digits.empty() ? 0 : std::stol(digits)); }
        catch (...) { parts.push_back(0); }
    }
    if (parts.empty()) parts.push_back(0);
    return parts;
}

// Returns true only if `a` and `b` refer to the exact same version.
static bool versionsEqual(const std::string& a, const std::string& b) {
    auto pa = parseVersionSegments(a);
    auto pb = parseVersionSegments(b);
    size_t n = std::max(pa.size(), pb.size());
    for (size_t i = 0; i < n; ++i) {
        long va = i < pa.size() ? pa[i] : 0;
        long vb = i < pb.size() ? pb[i] : 0;
        if (va != vb) return false;
    }
    return true;
}

// Percent-encodes a single path segment (RFC 3986 unreserved set kept as-is).
// Needed because product names can contain spaces/slashes (e.g. "F5 BIG-IP")
// which would otherwise produce a malformed HTTP request line.
static std::string urlEncodeSegment(const std::string& s) {
    std::ostringstream out;
    out << std::hex << std::uppercase;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out << c;
        } else {
            out << '%' << std::setw(2) << std::setfill('0') << static_cast<int>(c);
        }
    }
    return out.str();
}

// Extracts the version field (6th colon-separated component) from a CPE 2.3
// string, e.g. "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*" -> "1.18.0".
static std::string cpeVersionField(const std::string& cpe) {
    std::vector<std::string> fields;
    std::stringstream ss(cpe);
    std::string token;
    while (std::getline(ss, token, ':')) fields.push_back(token);
    if (fields.size() > 5) return fields[5];
    return "";
}

// Returns true if any CPE entry in a CVE's vulnerable-configuration list
// names exactly `version`. A wildcard ("*", "-") or missing field is treated
// as "cannot verify" and does NOT count as a match, so we never silently
// upgrade an unverifiable entry into a positive finding.
static bool cveCoversVersion(const json& cveItem, const std::string& version) {
    static const char* candidateKeys[] = {"vulnerable_configuration", "vulnerable_product"};
    for (const char* key : candidateKeys) {
        if (!cveItem.contains(key) || !cveItem[key].is_array()) continue;
        for (const auto& cpeEntry : cveItem[key]) {
            if (!cpeEntry.is_string()) continue;
            std::string cpe = cpeEntry.get<std::string>();
            std::string verField = cpeVersionField(cpe);
            if (verField.empty() || verField == "*" || verField == "-") continue;
            if (versionsEqual(verField, version)) return true;
        }
    }
    return false;
}

std::vector<CveInfo> NvdApi::fetch(const std::string& product, const std::string& version, int timeoutMs) {
    std::vector<CveInfo> results;

    try {
        asio::io_context io;
        asio::ip::tcp::resolver resolver(io);
        // NVD's own API requires HTTPS (needs OpenSSL, out of scope for this
        // lightweight checker), so we use the free "cve.circl.lu" mirror,
        // which serves plain HTTP and exposes per-CVE CPE configuration data
        // we can validate the detected version against.
        std::string host = "cve.circl.lu";
        std::string encodedProduct = urlEncodeSegment(product);
        // circl.lu's /api/search/<vendor>/<product> form only accepts a
        // product name, not a free-text "<product> <version>" string (which
        // also isn't valid in a URL path without encoding). We query by
        // product only and filter the returned CVEs by version ourselves.
        std::string path = "/api/search/" + encodedProduct + "/" + encodedProduct;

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
                    // CRITICAL: only keep this CVE if its own CPE data
                    // actually names the detected version. Without this
                    // check, every CVE that merely mentions the product
                    // name gets reported regardless of version, which is
                    // exactly the false-positive behavior this fetch used
                    // to produce (e.g. flagging CVE-2021-23017 on nginx
                    // 1.27.5, a version the bug was fixed in years ago).
                    if (!cveCoversVersion(item, version)) continue;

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
