#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

class DnsRecon {
public:
    // Queries all standard records for a target
    static DnsResult query(const std::string& target);
};

} // namespace reconx
