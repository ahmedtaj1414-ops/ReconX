#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

class TlsInspector {
public:
    // Connects to host:port and extracts certificate metadata
    static TlsResult inspect(const std::string& host, uint16_t port, int timeoutMs);
};

} // namespace reconx
