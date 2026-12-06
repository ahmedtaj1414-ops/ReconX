#include <iostream>
#include <regex>
#include "src/modules/CveMatcher.hpp"

int main() {
    // 1. Check database load
    bool ok = reconx::CveMatcher::loadDatabase("/home/kali/ReconX/cve_db.json");
    std::cout << "DB Load: " << (ok ? "YES" : "NO") << "\n";

    // 2. Test version extraction manually
    std::string banner = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13 Protocol 2.0";
    std::regex versionRegex(R"((\d+\.\d+(?:\.\d+)?))");
    std::smatch match;
    std::string version;
    if (std::regex_search(banner, match, versionRegex)) {
        version = match[1];
    }
    std::cout << "Extracted Version: '" << version << "'\n";

    // 3. Call match
    auto results = reconx::CveMatcher::match("ssh", banner);
    std::cout << "Found " << results.size() << " CVEs\n";
    for (auto& c : results) {
        std::cout << "  " << c.cveId << " - " << c.description << "\n";
    }
    return 0;
}
