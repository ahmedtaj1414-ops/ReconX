#include "CveMatcher.hpp"
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <regex>
#include <algorithm>
#include "NvdApi.hpp"

using json = nlohmann::json;

namespace reconx {

static json cveDatabase;
static bool loaded = false;

// --- Semver-aware comparison -------------------------------------------------
// Compares dotted version strings numerically segment-by-segment (not
// lexicographically, and not via substring/prefix checks). This fixes the
// false-positive class where e.g. "1.1" was treated as a prefix-match
// against DB entry "1.18.0", or a DB version string happened to appear
// as a substring elsewhere in the banner text.
static std::vector<long> parseVersionSegments(const std::string& v) {
    std::vector<long> parts;
    std::stringstream ss(v);
    std::string token;
    while (std::getline(ss, token, '.')) {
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

// Returns -1 if a<b, 0 if a==b, 1 if a>b (segment-wise numeric compare).
static int compareVersions(const std::string& a, const std::string& b) {
    auto pa = parseVersionSegments(a);
    auto pb = parseVersionSegments(b);
    size_t n = std::max(pa.size(), pb.size());
    for (size_t i = 0; i < n; ++i) {
        long va = i < pa.size() ? pa[i] : 0;
        long vb = i < pb.size() ? pb[i] : 0;
        if (va < vb) return -1;
        if (va > vb) return 1;
    }
    return 0;
}

bool CveMatcher::loadDatabase(const std::string& path) {
    try {
        std::ifstream file(path);
        if (!file.is_open()) {
            std::cerr << "[WARN] CVE database not found at: " << path << "\n";
            return false;
        }
        file >> cveDatabase;
        loaded = true;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[WARN] CVE DB load failed: " << e.what() << "\n";
        return false;
    }
}

std::vector<CveInfo> CveMatcher::match(const std::string& serviceName, const std::string& banner) {
    std::vector<CveInfo> results;
    if (!loaded || banner.empty()) return results;

    // --- 1. Extract version from banner ---
    std::string version;
    
    // Special handling for specific services to get accurate version
    if (serviceName == "ssh") {
        std::regex sshRegex(R"(OpenSSH_(\d+\.\d+(?:\.\d+)?))");
        std::smatch sshMatch;
        if (std::regex_search(banner, sshMatch, sshRegex)) {
            version = sshMatch[1];
        }
    } else if (serviceName == "ftp") {
        std::regex ftpRegex(R"((?:vsftpd|ProFTPD)\s+(\d+\.\d+(?:\.\d+)?))");
        std::smatch ftpMatch;
        if (std::regex_search(banner, ftpMatch, ftpRegex)) {
            version = ftpMatch[1];
        }
    }
    
    // Generic version fallback (e.g., "Apache/2.4.49" -> "2.4.49")
    if (version.empty()) {
        std::regex versionRegex(R"((\d+\.\d+(?:\.\d+)?))");
        std::smatch match;
        if (std::regex_search(banner, match, versionRegex)) {
            version = match[1];
        }
    }
    
    if (version.empty()) return results;

    // --- 2. Map service name to DB key ---
    std::string dbKey = serviceName;
    if (serviceName == "ssh") dbKey = "OpenSSH";
    else if (serviceName == "http" || serviceName == "http-alt") {
        if (banner.find("Apache") != std::string::npos) dbKey = "Apache";
        else if (banner.find("nginx") != std::string::npos) dbKey = "nginx";
        else if (banner.find("Tomcat") != std::string::npos) dbKey = "Tomcat";
        else if (banner.find("Exchange") != std::string::npos) dbKey = "Exchange";
    }
    else if (serviceName == "ftp") {
        if (banner.find("vsftpd") != std::string::npos) dbKey = "vsftpd";
        else if (banner.find("ProFTPD") != std::string::npos) dbKey = "ProFTPD";
    }
    else if (serviceName == "mysql") dbKey = "MySQL";
    else if (serviceName == "smb") dbKey = "SMB";
    else if (serviceName == "netbios-ssn") dbKey = "Samba";
    else if (serviceName == "postgresql") dbKey = "PostgreSQL";
    else if (serviceName == "rdp") dbKey = "RDP";
    else if (serviceName == "redis") dbKey = "Redis";

    // --- 3. Check if DB key exists ---
    if (!cveDatabase.contains(dbKey)) return results;

    // --- 4. Find matches ---
    // NOTE: the local DB currently stores one specific affected version per
    // entry (not a range), so matching must be EXACT. The previous
    // prefix/substring checks below were the source of false positives and
    // have been removed:
    //   - version.rfind(dbVersion, 0) == 0 / dbVersion.rfind(version, 0) == 0
    //     treat any version sharing a leading substring as a match, e.g.
    //     "1.1" would match DB entry "1.18.0" (literal prefix "1.1").
    //   - banner.find(dbVersion) matches the DB version string ANYWHERE in
    //     the raw banner text, including unrelated numbers (build IDs,
    //     dates in headers, etc.), not just the actual version field.
    // Comparison is done with compareVersions() (semver-aware: numeric
    // per-segment), not plain string equality, so "1.18.0" vs "1.18" still
    // match correctly and "1.9" is not lexicographically mistaken relative
    // to "1.20".
    for (const auto& entry : cveDatabase[dbKey]) {
        std::string dbVersion = entry.value("version", "");

        if (!dbVersion.empty() && compareVersions(version, dbVersion) == 0) {
            CveInfo info;
            info.cveId = entry.value("cve", "");
            info.severity = entry.value("severity", "");
            info.description = entry.value("desc", "");
            info.msfModule = entry.value("msf_module", "");
            results.push_back(info);
        }
    }
    // Agar local DB mein nahi mila, toh NVD-mirror (cve.circl.lu) se try
    // karein. fetch() ab khud detected `version` ko har candidate CVE ke CPE
    // data ke against verify karta hai aur sirf confirmed matches return
    // karta hai -- product-name-only keyword match ab nahi hota.
    if (results.empty() && !version.empty()) {
        auto apiResults = NvdApi::fetch(dbKey, version, 5000); // 5 sec timeout
        for (auto& cve : apiResults) {
            cve.description = "[API] " + cve.description;
            results.push_back(cve);
        }
    }
    return results;
}

} // namespace reconx
