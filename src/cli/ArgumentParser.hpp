#pragma once

#include <string>
#include <vector>
#include <iostream>
#include <CLI/CLI.hpp>

namespace reconx {

struct CliOptions {
    std::string command;
    std::string target;
    std::string portsStr;
    int threads{15};             // <-- Default threads 100 se 15 kar diye
    int timeoutMs{2000};
    std::string jsonOutput;
    std::string textOutput;
};

class ArgumentParser {
public:
    static CliOptions parse(int argc, char** argv) {
        CLI::App app{"ReconX v1.0.0 - Advanced Network Reconnaissance Framework"};
        app.require_subcommand(0, 1);
        
        app.get_formatter()->column_width(40);
        app.footer("Examples:\n"
                   "  reconx scan -t example.com -p 80,443\n"
                   "  reconx dns -t example.com\n"
                   "  reconx subdomain -t example.com -w wordlist.txt\n"
                   "  reconx geoip -t 8.8.8.8\n"
                   "  reconx full -t scanme.nmap.org -p 22,80,443\n\n"
                   "Created by: MAT14 (ReconX v1.0.0)");
        CliOptions opts;
        
        bool showVersion = false;
        app.add_flag("-v,--version", showVersion, "Show version information");

        auto* scan = app.add_subcommand("scan", "TCP Port Scanner");
        auto* dns = app.add_subcommand("dns", "DNS Reconnaissance");
        auto* http = app.add_subcommand("http", "HTTP/HTTPS Analyzer");
        auto* tls = app.add_subcommand("tls", "TLS Certificate Inspector");
        auto* full = app.add_subcommand("full", "Full Reconnaissance Pipeline");
        auto* subdomain = app.add_subcommand("subdomain", "Subdomain Enumeration");
        auto* geoip = app.add_subcommand("geoip", "GeoIP Lookup (Location & ISP)");

        auto addCommonArgs = [&](CLI::App* sub) {
            sub->add_option("-t,--target", opts.target, "Target IP or domain name (required)")
                ->required();
            sub->add_option("-p,--ports", opts.portsStr, "Ports to scan (e.g., 80,443 or 1-1000)");
            sub->add_option("-T,--threads", opts.threads, "Number of concurrent threads (default: 15)")
                ->default_val(15); // <-- Yahan bhi 15
            sub->add_option("--timeout", opts.timeoutMs, "Connection timeout in ms (default: 2000)")
                ->default_val(2000);
            sub->add_option("-J,--json", opts.jsonOutput, "Save output to JSON file")
                ->default_val("reports/scan.json");
            sub->add_option("-X,--text", opts.textOutput, "Save output to text file")
                ->default_val("reports/scan.txt");
        };

        addCommonArgs(scan);
        addCommonArgs(full);
        
        dns->add_option("-t,--target", opts.target, "Target domain (required)")->required();
        
        http->add_option("-t,--target", opts.target, "Target URL/domain (required)")->required();
        http->add_option("-J,--json", opts.jsonOutput, "Save output to JSON file")
            ->default_val("reports/http.json");
        
        tls->add_option("-t,--target", opts.target, "Target hostname (required)")->required();
        int tlsPort = 443;
        tls->add_option("--port", tlsPort, "TLS port (default: 443)")->default_val(443);

        subdomain->add_option("-t,--target", opts.target, "Target domain (required)")->required();
        subdomain->add_option("-w,--wordlist", opts.portsStr, "Wordlist path")
            ->default_val("wordlist.txt");

        geoip->add_option("-t,--target", opts.target, "Target IP or domain (required)")->required();

        try {
            app.parse(argc, argv);
            
            if (showVersion) {
                std::cout << "ReconX v1.0.0\n";
                std::cout << "Advanced Network Reconnaissance Framework\n";
                std::exit(0);
            }
            
            if (scan->parsed()) opts.command = "scan";
            else if (dns->parsed()) opts.command = "dns";
            else if (http->parsed()) opts.command = "http";
            else if (tls->parsed()) opts.command = "tls";
            else if (full->parsed()) opts.command = "full";
            else if (subdomain->parsed()) opts.command = "subdomain";
            else if (geoip->parsed()) opts.command = "geoip";
            
            if (opts.command == "tls") {
                opts.portsStr = std::to_string(tlsPort);
            }

        } catch (const CLI::ParseError& e) {
            if (app.exit(e) == 0) {
                std::exit(0);
            }
            throw;
        }

        return opts;
    }
};

} // namespace reconx
