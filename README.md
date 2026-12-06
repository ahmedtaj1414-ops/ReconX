# 🚀 ReconX: Advanced Network Reconnaissance Framework

![Version](https://img.shields.io/badge/version-1.0.0-cyan)
![Language](https://img.shields.io/badge/language-C%2B%2B20-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

**ReconX** is a professional, Command-Line Interface (CLI) based network reconnaissance framework developed in **C++20**. Designed for Red Teamers, security professionals, and network administrators, it performs genuine network operations to map the attack surface of authorized targets.

> **Created by:** [MAT14](https://github.com/ahmedtaj1414-ops)

---

## ✨ Key Features

*   **⚡ TCP Port Scanner:** Fast, concurrent scanning with configurable timeouts. Accurately identifies Open, Closed, and Timeout states.
*   **🔍 Service Detection:** Safe protocol-aware banner grabbing (SSH, HTTP, FTP, etc.).
*   **🛡️ CVE & Vulnerability Fingerprinting:** Cross-references service banners with a local database (50+ CVEs) and integrates with the NVD API for real-time vulnerability data.
*   **💣 Metasploit Integration:** Automatically generates ready-to-use `msfconsole` commands for detected vulnerabilities.
*   **🌐 DNS Reconnaissance:** Fetches A, AAAA, and PTR records.
*   **📡 HTTP/HTTPS Analyzer:** Analyzes status codes, server headers, and redirects.
*   **🔒 TLS Certificate Inspector:** Extracts certificate metadata (Subject, Issuer, Expiry, Trust).
*   **🕵️ Subdomain Enumeration:** Discovers hidden subdomains using custom wordlists.
*   **🌍 GeoIP Lookup:** Identifies geographical location (Country, City, ISP) of the target IP.
*   **📊 Professional Reporting:** Exports structured data into JSON and TXT formats.
*   **🔐 Ethical by Design:** Includes a mandatory authorization prompt for remote targets.

---

## 🛠️ Architecture (GUI-Ready)

ReconX follows a strictly **modular architecture**:
*   `cli/` - Argument parsing (CLI11)
*   `core/` - Orchestration engine and data models
*   `modules/` - Independent networking modules (Scanner, DNS, HTTP, TLS, CVE)
*   `ui/` - Terminal UI (Colors, Tables, Branding)
*   `report/` - JSON and TXT serialization

*Networking modules return structured data and have zero dependencies on terminal printing. This allows a future GUI to reuse the same core engine without rewriting any code.*

---

## 🚀 Installation (Kali Linux)

**Prerequisites:**
*   CMake 3.20+
*   C++20 Compiler (GCC 12+)
*   OpenSSL development headers

```bash
# Clone the repository
git clone https://github.com/ahmedtaj1414-ops/ReconX.git
cd ReconX

# Install dependencies (Kali/Debian)
sudo apt install -y build-essential cmake libssl-dev

# Build and Install
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
sudo cmake --install build
