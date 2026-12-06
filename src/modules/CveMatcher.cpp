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
    for (const auto& entry : cveDatabase[dbKey]) {
        std::string dbVersion = entry.value("version", "");
        
        // Flexible version matching: exact match or prefix match
        if (!dbVersion.empty()) {
            bool match = false;
            if (version == dbVersion) match = true;
            else if (version.rfind(dbVersion, 0) == 0) match = true; // Extracted "2.4.49" starts with DB "2.4"
            else if (dbVersion.rfind(version, 0) == 0) match = true; // Extracted "2.4" starts with DB "2.4.49"
            else if (banner.find(dbVersion) != std::string::npos) match = true; // Direct banner match

            if (match) {
                CveInfo info;
                info.cveId = entry.value("cve", "");
                info.severity = entry.value("severity", "");
                info.description = entry.value("desc", "");
                info.msfModule = entry.value("msf_module", ""); 
                results.push_back(info);
            }
        }
    }
    // Agar local DB mein nahi mila, toh NVD API se try karein
    if (results.empty() && !version.empty()) {
        std::string searchQuery = dbKey + " " + version;
        auto apiResults = NvdApi::fetch(searchQuery, 5000); // 5 sec timeout
        for (auto& cve : apiResults) {
            cve.description = "[API] " + cve.description;
            results.push_back(cve);
        }
    }
    return results;
}

} // namespace reconx
