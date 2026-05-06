#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <atomic>
#include <vector>
#include <chrono>      // For Time-Windowing precision

// Cross-platform networking headers
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <shlobj.h> // For Administrator privilege check
    #pragma comment(lib, "ws2_32.lib")
    #pragma comment(lib, "shell32.lib")
#else
    #include <arpa/inet.h>
    #include <unistd.h> // For root privilege check on macOS/Linux
#endif

#include <pcap.h> // The Npcap / libpcap library
#include "../include/protocol_headers.h"
#include "../include/firewall_ops.h"

// -- ADVANCED THREAT TRACKING STRUCTURE --
struct ThreatProfile {
    int packet_count = 0;
    std::chrono::steady_clock::time_point first_seen;
};

// Tracks the profile of each attacker IP
std::map<std::string, ThreatProfile> threat_tracker;
const int THREAT_THRESHOLD = 50;       // Threshold for Alpha Phase detection
const int TIME_WINDOW_MS = 1000;       // Must receive 50 packets within 1000ms (1 second)

// -- THREAD CONTROL VARIABLES --
std::atomic<bool> engine_running(false);
pcap_t *adhandle = nullptr;

// -- HELPER FUNCTIONS --
std::string ip_to_string(unsigned int ip) {
    struct in_addr ip_addr;
    ip_addr.s_addr = ip;
    return std::string(inet_ntoa(ip_addr));
}

void clear_screen() {
#ifdef _WIN32
    system("cls");
#else
    system("clear");
#endif
}

bool check_admin_privileges() {
#ifdef _WIN32
    return IsUserAnAdmin();
#else
    return (getuid() == 0); 
#endif
}

// -- THE CORE DETECTION ENGINE (Runs in the background thread) --
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data) {
    struct eth_header *eth = (struct eth_header *)pkt_data;
    
    if (ntohs(eth->eth_type) == 0x0800) { // IPv4
        struct ip_header *ip = (struct ip_header *)(pkt_data + 14);
        
        if (ip->proto == 6) { // TCP
            int ip_len = (ip->ver_ihl & 0xf) * 4;
            struct tcp_header *tcp = (struct tcp_header *)(pkt_data + 14 + ip_len);

            // Check for SYN Flag Only (Alpha Phase Detection)
            if (tcp->flags == 0x02) {
                std::string attacker_ip = ip_to_string(ip->saddr);
                int target_port = ntohs(tcp->dst_port);
                auto now = std::chrono::steady_clock::now();

                // Start the timer for a new attacker
                if (threat_tracker[attacker_ip].packet_count == 0) {
                    threat_tracker[attacker_ip].first_seen = now;
                }

                threat_tracker[attacker_ip].packet_count++;

                // Calculate the time difference in milliseconds
                auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    now - threat_tracker[attacker_ip].first_seen).count();

                // Trigger Black ICE if threshold reached within the time window
                if (threat_tracker[attacker_ip].packet_count >= THREAT_THRESHOLD && duration <= TIME_WINDOW_MS) {
                    std::cout << "\n\n[!] BLACK ICE PROTOCOL TRIGGERED [!]\n";
                    std::cout << "[>] HIGH-VELOCITY PPS DETECTED: NMAP Stealth Scan\n";
                    std::cout << "[>] Attacker IP: " << attacker_ip << " | Port: " << target_port << "\n";
                    std::cout << "[>] Speed: " << threat_tracker[attacker_ip].packet_count << " packets in " << duration << "ms\n";
                    
                    block_ip_windows(attacker_ip); // Execute Phase Gamma
                    
                    threat_tracker[attacker_ip].packet_count = 0; // Reset
                    std::cout << "1X-C > "; 
                    std::cout.flush();
                } 
                // Adapt to slow traffic (Evasion attempt): Reset window
                else if (duration > TIME_WINDOW_MS) {
                    threat_tracker[attacker_ip].packet_count = 1;
                    threat_tracker[attacker_ip].first_seen = now;
                }
            }
        }
    }
}

// -- FUNCTION TO RUN PCAP_LOOP IN A SEPARATE THREAD --
void start_capture_engine(pcap_if_t *selected_device) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    if ((adhandle = pcap_open_live(selected_device->name, 65536, 1, 1000, errbuf)) == NULL) {
        std::cerr << "\n[!] Engine failed to start on " << selected_device->name << std::endl;
        engine_running = false;
        return;
    }

    std::cout << "\n[*] 1X-C Engine Online. Monitoring in the background...\n1X-C > ";
    std::cout.flush();
    engine_running = true;
    
    pcap_loop(adhandle, 0, packet_handler, NULL);
    
    pcap_close(adhandle);
    engine_running = false;
    std::cout << "\n[*] 1X-C Engine Offline.\n1X-C > ";
    std::cout.flush();
}

// -- MAIN MENU UI (Runs on the Main Thread) --
int main() {
    // 1. ENFORCE PRIVILEGES IMMEDIATELY
    if (!check_admin_privileges()) {
        std::cerr << "\n[!] FATAL ERROR: 1X-C Engine requires Administrator/Root privileges.\n";
        std::cerr << "[!] Please right-click and 'Run as Administrator' or use 'sudo'.\n";
        return 1;
    }

    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
    std::vector<pcap_if_t*> devices;

    clear_screen();
    std::cout << "==========================================\n";
    std::cout << "     1X-C (BLACK ICE) DEFENSE ENGINE      \n";
    std::cout << "==========================================\n";

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::cerr << "Error finding devices: " << errbuf << std::endl;
        return 1;
    }

    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        devices.push_back(d);
    }

    std::thread capture_thread;
    int choice = 0;

    while (choice != 3) {
        std::cout << "\n[ COMMAND MENU ]\n";
        std::cout << "1. Initialize Defense Engine (Start)\n";
        std::cout << "2. Terminate Defense Engine (Stop)\n";
        std::cout << "3. Exit System\n";
        std::cout << "1X-C > ";
        
        std::cin >> choice;

        switch (choice) {
            case 1:
                if (engine_running) {
                    std::cout << "[!] Engine is already running!\n";
                } else {
                    std::cout << "\nAvailable Interfaces:\n";
                    for (int i = 0; i < devices.size(); ++i) {
                        std::cout << "[" << i << "] " << (devices[i]->description ? devices[i]->description : devices[i]->name) << "\n";
                    }
                    std::cout << "Select interface to monitor: ";
                    int dev_choice;
                    std::cin >> dev_choice;

                    if (dev_choice >= 0 && dev_choice < devices.size()) {
                        capture_thread = std::thread(start_capture_engine, devices[dev_choice]);
                        capture_thread.detach(); 
                    } else {
                        std::cout << "[!] Invalid selection.\n";
                    }
                }
                break;
            case 2:
                if (engine_running && adhandle != nullptr) {
                    std::cout << "[*] Sending shutdown signal to Engine...\n";
                    pcap_breakloop(adhandle); 
                } else {
                    std::cout << "[!] Engine is not running.\n";
                }
                break;
            case 3:
                std::cout << "[*] Shutting down system...\n";
                if (engine_running && adhandle != nullptr) {
                    pcap_breakloop(adhandle);
                }
                break;
            default:
                std::cout << "[!] Invalid command.\n";
        }
    }

    pcap_freealldevs(alldevs);
    return 0;
}