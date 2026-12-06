#pragma once

#include <string>
#include <vector>
#include "../core/Types.hpp"
#include "CveMatcher.hpp"  

namespace reconx {

class NvdApi {
public:
    // Fetches CVEs from NVD API based on keyword (e.g., "Apache 2.4.49")
    static std::vector<CveInfo> fetch(const std::string& keyword, int timeoutMs);
};

} // namespace reconx
