#pragma once

#include <string>
#include <vector>
#include "../core/Types.hpp"

namespace reconx {

class SubdomainEnum {
public:
    // Enumerates subdomains using a wordlist
    static std::vector<std::string> enumerate(const std::string& domain, 
                                              const std::string& wordlistPath, 
                                              int timeoutMs);
};

} // namespace reconx
