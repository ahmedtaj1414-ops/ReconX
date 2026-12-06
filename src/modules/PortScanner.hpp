#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include "../core/Types.hpp"

namespace reconx {

struct ScanConfig {
    std::string target;
    std::vector<uint16_t> ports;
    int threads{100};
    int timeoutMs{2000};
};

class PortScanner {
public:
    // Parses string like "80,443" or "1-1000" into a vector of ports
    static std::vector<uint16_t> parsePorts(const std::string& portStr);

    // Returns a list of Top 100 common ports
    static std::vector<uint16_t> getTop100Ports();

    // Performs the actual TCP scan
    static std::vector<PortResult> scan(const ScanConfig& config);

    // Helper to resolve domain to IP
    static std::string resolveIp(const std::string& target);
};

} // namespace reconx
