#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

struct GeoInfo {
    std::string ip;
    std::string country;
    std::string city;
    std::string isp;
    std::string org;
    std::string error;
};

class GeoIP {
public:
    static GeoInfo lookup(const std::string& ip, int timeoutMs);
};

} // namespace reconx
