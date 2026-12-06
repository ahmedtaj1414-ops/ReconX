# ReconX - Advanced Network Reconnaissance Framework

![Version](https://img.shields.io/badge/version-1.0.0-cyan)
![Language](https://img.shields.io/badge/language-C%2B%2B20-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)

ReconX is a professional CLI-based network reconnaissance framework built in C++20. It performs real TCP port scanning, service detection, DNS enumeration, HTTP analysis, and TLS certificate inspection.

## Features

- **TCP Port Scanner**: Real TCP connect scanning with configurable timeouts and bounded concurrency.
- **Service Detection**: Banner grabbing for open ports (HTTP, SSH, FTP, etc.).
- **DNS Reconnaissance**: A, AAAA, and PTR records.
- **HTTP/HTTPS Analyzer**: Status codes, server headers, redirects.
- **TLS Certificate Inspector**: Subject, Issuer, Validity, TLS version, Certificate trust.
- **Host Intelligence**: Reverse DNS, reachability check.
- **Report Generation**: JSON and TXT reports with structured data.
- **Authorization Prompt**: Explicit permission confirmation for remote targets.

## Prerequisites

- CMake 3.20+
- C++20 compiler (GCC 12+ / Clang 14+ / MSVC 2022)
- OpenSSL development libraries
- Git (for FetchContent)

### On Kali Linux:
```bash
sudo apt update
sudo apt install -y build-essential cmake git libssl-dev pkg-config
