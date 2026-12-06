#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

class HttpAnalyzer {
public:
    // Analyzes an HTTP or HTTPS URL
    static HttpResult analyze(const std::string& url, int timeoutMs);
};

} // namespace reconx
