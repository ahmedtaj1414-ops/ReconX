#pragma once

#include <string>
#include <vector>
#include "../core/Types.hpp"

namespace reconx {

struct CveInfo {
    std::string cveId;
    std::string severity;
    std::string description;
    std::string msfModule; 
};

class CveMatcher {
public:
    // Loads CVE database from JSON file
    static bool loadDatabase(const std::string& path);
    
    // Matches a banner against known CVEs
    static std::vector<CveInfo> match(const std::string& serviceName, const std::string& banner);
};

} // namespace reconx
