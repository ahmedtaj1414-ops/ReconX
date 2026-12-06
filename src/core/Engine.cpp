#include "Engine.hpp"
#include "../modules/PortScanner.hpp"
#include "../modules/ServiceDetector.hpp"
#include "../modules/DnsRecon.hpp"
#include "../modules/HttpAnalyzer.hpp"
#include "../modules/TlsInspector.hpp"
#include "../modules/HostIntel.hpp"
#include "../modules/CveMatcher.hpp"
#include "../report/Reporter.hpp"
#include <chrono>
#include <ctime>
#include <iostream>

namespace reconx {

static std::string getCurrentTime() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_time = std::chrono::system_clock::to_time_t(now);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&now_time));
    return std::string(buf);
}

ScanSummary Engine::run(const CliOptions& opts) {
    ScanSummary summary;
    summary.target = opts.target;
    summary.scanType = opts.command;
    
    auto startTime = std::chrono::high_resolution_clock::now();
    summary.startTime = getCurrentTime();

    // Load CVE DB for full scan
    CveMatcher::loadDatabase("/home/kali/ReconX/cve_db.json");

    // Host Intelligence
    summary.hostInfo = HostIntel::gather(opts.target, opts.timeoutMs);

    // Resolve IP
    std::string ip = PortScanner::resolveIp(opts.target);
    if (ip.empty()) {
        summary.errors.push_back("Could not resolve target: " + opts.target);
        summary.endTime = getCurrentTime();
        return summary;
    }
    summary.resolvedIp = ip;

    // DNS
    auto dnsResult = DnsRecon::query(opts.target);
    if (!dnsResult.error.empty() && dnsResult.error != "No records found") {
        if (opts.target != ip) {
             summary.warnings.push_back("DNS: " + dnsResult.error);
        }
    }
    summary.dns.push_back(dnsResult);

    // Ports
    std::vector<uint16_t> ports;
    if (opts.portsStr.empty()) {
        ports = PortScanner::getTop100Ports();
    } else {
        ports = PortScanner::parsePorts(opts.portsStr);
    }

    if (!ports.empty()) {
        ScanConfig cfg{opts.target, ports, opts.threads, opts.timeoutMs};
        auto portResults = PortScanner::scan(cfg);
        summary.ports = portResults;

        bool anyOpen = false;
        for (auto& res : summary.ports) {
            if (res.state == PortState::Open) {
                anyOpen = true;
                res.serviceName = ServiceDetector::getServiceName(res.port);
                res.banner = ServiceDetector::grabBanner(ip, res.port, opts.timeoutMs);
                if (!res.banner.empty()) res.serviceConfirmed = true;

                // CVE Matching
                auto cves = CveMatcher::match(res.serviceName, res.banner);
                for (const auto& cve : cves) {
                    std::string warnStr = "[CVE] " + res.serviceName + ":" + std::to_string(res.port) 
                                        + " | " + cve.cveId + " | " + cve.severity + " | " + cve.description
                                        + " | " + cve.msfModule;
                    summary.warnings.push_back(warnStr);
                }
            }
        }
        
        if (!anyOpen) {
            summary.warnings.push_back("[WARN] Port scan returned 0 open ports. Target might be firewalled or rate-limiting. Try specifying ports with -p and lowering threads with -T.");
        }
    } // <-- YEH BRACKET MISSING THA

    // HTTP
    HttpResult httpRes = HttpAnalyzer::analyze("http://" + opts.target, opts.timeoutMs);
    if (httpRes.error.empty()) {
        summary.http.push_back(httpRes);
    }

    // TLS
    TlsResult tlsRes = TlsInspector::inspect(opts.target, 443, opts.timeoutMs);
    if (tlsRes.error.empty() || !tlsRes.subject.empty()) {
        summary.tls.push_back(tlsRes);
    }

    auto endTime = std::chrono::high_resolution_clock::now();
    summary.endTime = getCurrentTime();
    summary.durationSeconds = std::chrono::duration<double>(endTime - startTime).count();

    return summary;
}

} // namespace reconx
