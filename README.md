# 1X-C Defense Engine

![C++](https://img.shields.io/badge/C++-14%2B-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-lightgrey.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

1X-C is a lightweight, multithreaded Network Intrusion Detection and Prevention System (NIDS/NIPS) written in C++. It is designed to monitor raw network traffic, analyze packet velocity, and mitigate high-speed reconnaissance attacks such as Nmap Stealth Scans in real-time.

## 🛡️ Core Architecture

The engine operates on a dual-threaded architecture to separate the user interface from the high-performance packet sniffing loop, ensuring zero latency during traffic spikes.

* **Time-Windowed PPS Analyzer:** Instead of basic packet counting, the engine calculates the Packets Per Second (PPS) velocity with millisecond precision. It tracks the time delta between the first and the $n$-th packet, effectively distinguishing between legitimate slow traffic and aggressive automated scans.
* **Protocol-Specific Sniffing:** Optimized to strip down the OSI layers rapidly, focusing specifically on IPv4 and TCP headers to isolate `SYN` flags (`0x02`) without the overhead of deep packet inspection.
* **Auto-Mitigation Subsystem:** Upon detecting a PPS threshold breach, the engine automatically interacts with the host OS. On Windows architectures, it dynamically injects firewall rules (`netsh advfirewall`) to drop future packets from the attacker's IP address.
* **Privilege Enforcement:** Built-in safeguards ensure the sensor only initializes if the user possesses Root/Administrator privileges, preventing mid-execution capture crashes.

## ⚙️ Prerequisites

To build and run 1X-C, you need the following dependencies based on your OS:

**For macOS:**
* Apple Clang or GCC (C++14 support)
* `libpcap` (Usually pre-installed on macOS)

**For Windows (10/11):**
* MinGW-w64 or MSVC Compiler
* [Npcap](https://npcap.com/) (Installed in WinPcap API-compatible Mode)
* Npcap SDK (Headers and Libs configured in your include path)

## 🚀 Build Instructions

### macOS / Linux
Open your terminal and compile the engine using `g++`:
```bash
mkdir -p build
g++ -std=c++14 src/main.cpp src/firewall_ops.cpp -o build/1XC_mac -lpcap