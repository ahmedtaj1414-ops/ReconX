#pragma once

#include <string>
#include "Types.hpp"
#include "../cli/ArgumentParser.hpp"

namespace reconx {

class Engine {
public:
    // Runs the full pipeline based on CLI options
    static ScanSummary run(const CliOptions& opts);
};

} // namespace reconx
