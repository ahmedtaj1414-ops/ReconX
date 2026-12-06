#include "Reporter.hpp"
#include <fstream>
#include <iostream>
#include <iomanip>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace reconx {

// Helper to convert TLS/DNS structs to JSON
static json portToJson(const PortResult& p) {
    return json{
        {"port", p.port},
        {"state", portStateToString(p.state)},
        {"service", p.serviceName},
        {"banner", p.banner},
        {"confirmed", p.serviceConfirmed},
        {"response_time_ms", p.responseTimeMs}
    };
}

static json dnsToJson(const DnsResult& d) {
    json records = json::array();
    for (const auto& r : d.records) {
        records.push_back({{"type", r.type}, {"value", r.value}});
    }
    return json{{"target", d.target}, {"records", records}, {"error", d.error}};
}

static json httpToJson(const HttpResult& h) {
    json headers = json::array();
    for (const auto& [k, v] : h.headers) {
        headers.push_back({{"key", k}, {"value", v}});
    }
    return json{
        {"url", h.url},
        {"status_code", h.statusCode},
        {"status_text", h.statusText},
        {"server", h.serverHeader},
        {"headers", headers},
        {"error", h.error}
    };
}

static json tlsToJson(const TlsResult& t) {
    return json{
        {"hostname", t.hostname},
        {"port", t.port},
        {"subject", t.subject},
        {"issuer", t.issuer},
        {"valid_from", t.validFrom},
        {"valid_until", t.validUntil},
        {"tls_version", t.tlsVersion},
        {"cipher_suite", t.cipherSuite},
        {"hostname_verified", t.hostnameVerified},
        {"cert_valid", t.certValid},
        {"error", t.error}
    };
}

bool Reporter::saveJson(const ScanSummary& summary, const std::string& filepath) {
    try {
        json j;
        j["tool"] = summary.toolName;
        j["version"] = summary.version;
        j["target"] = summary.target;
        j["resolved_ip"] = summary.resolvedIp;
        j["scan_type"] = summary.scanType;
        j["start_time"] = summary.startTime;
        j["end_time"] = summary.endTime;
        j["duration_seconds"] = summary.durationSeconds;

        // Ports
        json portsArr = json::array();
        for (const auto& p : summary.ports) portsArr.push_back(portToJson(p));
        j["ports"] = portsArr;

        // DNS
        json dnsArr = json::array();
        for (const auto& d : summary.dns) dnsArr.push_back(dnsToJson(d));
        j["dns"] = dnsArr;

        // HTTP
        json httpArr = json::array();
        for (const auto& h : summary.http) httpArr.push_back(httpToJson(h));
        j["http"] = httpArr;

        // TLS
        json tlsArr = json::array();
        for (const auto& t : summary.tls) tlsArr.push_back(tlsToJson(t));
        j["tls"] = tlsArr;

        // Host Info
        j["host_info"] = {
            {"target", summary.hostInfo.target},
            {"resolved_ip", summary.hostInfo.resolvedIp},
            {"reverse_dns", summary.hostInfo.reverseDns},
            {"reachable", summary.hostInfo.reachable},
            {"error", summary.hostInfo.error}
        };

        j["errors"] = summary.errors;
        j["warnings"] = summary.warnings;

        std::ofstream file(filepath);
        if (!file.is_open()) return false;
        file << std::setw(4) << j << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "JSON save failed: " << e.what() << "\n";
        return false;
    }
}

bool Reporter::saveText(const ScanSummary& summary, const std::string& filepath) {
    try {
        std::ofstream file(filepath);
        if (!file.is_open()) return false;

        file << "=========================================\n";
        file << "  " << summary.toolName << " v" << summary.version << " Report\n";
        file << "=========================================\n\n";

        file << "[ TARGET INFORMATION ]\n";
        file << "Target:      " << summary.target << "\n";
        file << "Resolved IP: " << summary.resolvedIp << "\n";
        file << "Scan Type:   " << summary.scanType << "\n";
        file << "Start Time:  " << summary.startTime << "\n";
        file << "End Time:    " << summary.endTime << "\n";
        file << "Duration:    " << summary.durationSeconds << "s\n\n";

        if (!summary.ports.empty()) {
            file << "[ PORT SCAN RESULTS ]\n";
            file << std::left << std::setw(10) << "PORT" 
                 << std::setw(15) << "STATE" 
                 << std::setw(15) << "SERVICE" 
                 << "BANNER\n";
            file << "----------------------------------------------------------\n";
            for (const auto& p : summary.ports) {
                file << std::left << std::setw(10) << p.port 
                     << std::setw(15) << portStateToString(p.state)
                     << std::setw(15) << (p.serviceName.empty() ? "-" : p.serviceName)
                     << (p.banner.empty() ? "-" : p.banner.substr(0, 40)) << "\n";
            }
            file << "\n";
        }

        if (!summary.dns.empty()) {
            file << "[ DNS RECORDS ]\n";
            for (const auto& d : summary.dns) {
                for (const auto& r : d.records) {
                    file << std::left << std::setw(10) << r.type << r.value << "\n";
                }
            }
            file << "\n";
        }

        if (!summary.http.empty()) {
            file << "[ HTTP ANALYSIS ]\n";
            for (const auto& h : summary.http) {
                file << "URL:    " << h.url << "\n";
                file << "Status: " << h.statusCode << " " << h.statusText << "\n";
                file << "Server: " << h.serverHeader << "\n";
                if (!h.error.empty()) file << "Error:  " << h.error << "\n";
                file << "\n";
            }
        }

        if (!summary.tls.empty()) {
            file << "[ TLS CERTIFICATE ]\n";
            for (const auto& t : summary.tls) {
                file << "Subject:      " << t.subject << "\n";
                file << "Issuer:       " << t.issuer << "\n";
                file << "Valid From:   " << t.validFrom << "\n";
                file << "Valid Until:  " << t.validUntil << "\n";
                file << "TLS Version:  " << t.tlsVersion << "\n";
                file << "Cert Valid:   " << (t.certValid ? "Yes" : "No") << "\n";
                if (!t.error.empty()) file << "Error:        " << t.error << "\n";
                file << "\n";
            }
        }

        if (!summary.errors.empty() || !summary.warnings.empty()) {
            file << "[ ERRORS & WARNINGS ]\n";
            for (const auto& e : summary.errors) file << "[ERROR] " << e << "\n";
            for (const auto& w : summary.warnings) file << "[WARN]  " << w << "\n";
            file << "\n";
        }

        file << "=== End of Report ===\n";
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace reconx
