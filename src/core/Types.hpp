#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <cstdint>
#include <nlohmann/json.hpp>

namespace reconx {

// ─── Port States ──────────────────────────────────────────────────────────────
enum class PortState {
    Open,        // Connection successful
    Closed,      // Connection refused (RST received)
    Timeout,     // No response (possible firewall/drop)
    Error        // Network error
};

inline std::string portStateToString(PortState state) {
    switch (state) {
        case PortState::Open: return "open";
        case PortState::Closed: return "closed";
        case PortState::Timeout: return "timeout";
        case PortState::Error: return "error";
        default: return "unknown";
    }
}

// ─── Port Scan Result ─────────────────────────────────────────────────────────
struct PortResult {
    uint16_t port{0};
    PortState state{PortState::Error};
    std::string serviceName;      // e.g., "ssh", "http"
    std::string banner;           // Raw banner collected from service
    bool serviceConfirmed{false}; // true if banner/service actively probed & confirmed
    double responseTimeMs{0.0};
};

// ─── DNS Record Types ─────────────────────────────────────────────────────────
struct DnsRecord {
    std::string type;   // "A", "AAAA", "MX", "NS", "TXT", "PTR"
    std::string value;
};

struct DnsResult {
    std::string target;
    std::vector<DnsRecord> records;
    std::string error; // Empty if success
};

// ─── HTTP Result ──────────────────────────────────────────────────────────────
struct HttpResult {
    std::string url;
    int statusCode{0};
    std::string statusText;
    std::string serverHeader;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::string> redirects;
    std::string finalUrl;
    std::string error;
};

// ─── TLS Result ───────────────────────────────────────────────────────────────
struct TlsResult {
    std::string hostname;
    uint16_t port{443};
    std::string subject;
    std::string issuer;
    std::string validFrom;
    std::string validUntil;
    std::string tlsVersion;
    std::string cipherSuite;
    bool hostnameVerified{false};
    bool certValid{false};
    std::string error;
};

// ─── Host Information ─────────────────────────────────────────────────────────
struct HostInfo {
    std::string target;
    std::string resolvedIp;
    std::string reverseDns;
    bool reachable{false};
    std::vector<std::string> traceHops; // Basic traceroute hops
    std::string error;
};

// ─── Scan Summary ─────────────────────────────────────────────────────────────
struct ScanSummary {
    std::string toolName{"ReconX"};
    std::string version{"1.0.0"};
    std::string target;
    std::string resolvedIp;
    std::string scanType; // "scan", "dns", "http", "tls", "full"
    
    std::string startTime;
    std::string endTime;
    double durationSeconds{0.0};

    std::vector<PortResult> ports;
    std::vector<DnsResult> dns;
    std::vector<HttpResult> http;
    std::vector<TlsResult> tls;
    HostInfo hostInfo;

    // Errors and Warnings collected across modules
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

// ─── JSON Serialization Hooks (for Report Generator later) ────────────────────
// (We will use these in the JSON Reporter module)

} // namespace reconx
