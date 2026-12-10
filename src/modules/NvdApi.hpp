#pragma once

#include <string>
#include <vector>
#include "../core/Types.hpp"
#include "CveMatcher.hpp"  

namespace reconx {

class NvdApi {
public:
    // Fetches CVEs for a product from cve.circl.lu and returns ONLY the ones
    // whose reported vulnerable_configuration (CPE) list actually contains
    // `version`. A CVE with no verifiable version data for this product is
    // dropped rather than included, so an unmatched/unverifiable version
    // never silently appears as "vulnerable" in the results.
    static std::vector<CveInfo> fetch(const std::string& product, const std::string& version, int timeoutMs);
};

} // namespace reconx
