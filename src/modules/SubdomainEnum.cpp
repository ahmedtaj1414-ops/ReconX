#include "SubdomainEnum.hpp"
#include <fstream>
#include <iostream>
#include <thread>
#include <mutex>
#include <atomic>
#include <vector>
#include <netdb.h>
#include <arpa/inet.h>

namespace reconx {

// Helper to resolve a subdomain (returns true if it exists)
static bool resolveSubdomain(const std::string& subdomain) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int status = getaddrinfo(subdomain.c_str(), nullptr, &hints, &res);
    if (status == 0) {
        freeaddrinfo(res);
        return true;
    }
    return false;
}

std::vector<std::string> SubdomainEnum::enumerate(const std::string& domain, 
                                                  const std::string& wordlistPath, 
                                                  int timeoutMs) {
    std::vector<std::string> foundSubdomains;

    // 1. Read wordlist
    std::ifstream file(wordlistPath);
    if (!file.is_open()) {
        std::cerr << "Could not open wordlist: " << wordlistPath << "\n";
        return foundSubdomains;
    }

    std::vector<std::string> words;
    std::string line;
    while (std::getline(file, line)) {
        if (!line.empty() && line[0] != '#') {
            words.push_back(line);
        }
    }
    file.close();

    if (words.empty()) return foundSubdomains;

    // 2. Multi-threaded resolution
    std::atomic<size_t> index{0};
    std::mutex mutex;
    int threadCount = std::min(static_cast<int>(words.size()), 20);

    auto worker = [&]() {
        while (true) {
            size_t i = index.fetch_add(1);
            if (i >= words.size()) break;

            std::string subdomain = words[i] + "." + domain;
            if (resolveSubdomain(subdomain)) {
                std::lock_guard<std::mutex> lock(mutex);
                foundSubdomains.push_back(subdomain);
            }
        }
    };

    std::vector<std::thread> threads;
    for (int i = 0; i < threadCount; ++i) {
        threads.emplace_back(worker);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }

    return foundSubdomains;
}

} // namespace reconx
