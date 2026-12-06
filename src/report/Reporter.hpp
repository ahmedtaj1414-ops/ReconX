#pragma once

#include <string>
#include "../core/Types.hpp"

namespace reconx {

class Reporter {
public:
    // Saves the summary as a JSON file
    static bool saveJson(const ScanSummary& summary, const std::string& filepath);
    
    // Saves the summary as a formatted TXT file
    static bool saveText(const ScanSummary& summary, const std::string& filepath);
};

} // namespace reconx
