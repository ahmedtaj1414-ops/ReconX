#pragma once

#include <iostream>
#include <string>

namespace reconx {

// ANSI Color Codes
namespace Color {
    constexpr const char* RESET   = "\033[0m";
    constexpr const char* RED     = "\033[31m";
    constexpr const char* GREEN   = "\033[32m";
    constexpr const char* YELLOW  = "\033[33m";
    constexpr const char* CYAN    = "\033[36m";
    constexpr const char* GREY    = "\033[90m"; // Bright black / dark grey
    constexpr const char* BOLD    = "\033[1m";
}

class Terminal {
public:
    // Branding & Info
    static void printBanner() {
        std::cout << Color::CYAN << "\n";
        std::cout << "  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗\n";
        std::cout << "  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝\n";
        std::cout << "  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ \n";
        std::cout << "  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ \n";
        std::cout << "  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗\n";
        std::cout << "  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝\n";
        std::cout << Color::RESET;
        std::cout << Color::GREY << "  Advanced Network Reconnaissance Framework \n" << Color::RESET;
 	std::cout << Color::GREY << "  Created by: MAT14 (v1.0.0)\n" << Color::RESET;
        std::cout << "\n";
    }

    // Success (Green)
    static void success(const std::string& msg) {
        std::cout << Color::GREEN << "[+] " << msg << Color::RESET << "\n";
    }

    // Error (Red)
    static void error(const std::string& msg) {
        std::cerr << Color::RED << "[-] " << msg << Color::RESET << "\n";
    }

    // Warning (Yellow)
    static void warning(const std::string& msg) {
        std::cout << Color::YELLOW << "[!] " << msg << Color::RESET << "\n";
    }

    // Info (Cyan)
    static void info(const std::string& msg) {
        std::cout << Color::CYAN << "[*] " << msg << Color::RESET << "\n";
    }

    // Metadata/Grey text
    static void metadata(const std::string& msg) {
        std::cout << Color::GREY << "    " << msg << Color::RESET << "\n";
    }
};

} // namespace reconx
