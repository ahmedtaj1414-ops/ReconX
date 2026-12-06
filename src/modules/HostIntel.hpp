#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

class HostIntel {
public:
    // Fills HostInfo (Reachability, Reverse DNS, etc.)
    static HostInfo gather(const std::string& target, int timeoutMs);
};

} // namespace reconx
