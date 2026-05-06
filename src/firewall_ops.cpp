#include "../include/firewall_ops.h"
#include <iostream>
#include <cstdlib>

// Gamma Phase Execution: Block the malicious IP using Windows Defender Firewall 
void block_ip_windows(const std::string& attacker_ip) {
    #ifdef _WIN32
    // CONSTRUCT the netsh command to drop all inbound traffic from the ATTACKER
    // Rule is named dynamically easily track it in the Firewall GUI
    std::string cmd = "netsh advFirewall firewall add rule name=\"1XC_Block_" + attacker_ip + "\" dir=in action=block remoteip=" + attacker_ip;
    std::cout << "\n[GAMMA PHASE] Executing Black ICE PROTOCOL...\n";
    std::cout << "[GAMMA PHASE] Command: " << cmd << "\n";

    // Execute the command in the Windows Command Prompt
    int result = system(cmd.c_str());

    // Check if the command was executed successfully
    if (result == 0) {
        std::cout << "[+] SUCCESS: Connection severed. IP " << attacker_ip << " is permanently blocked.\n";
    } else {
        std::cerr << "[-] FAILED: Could not block IP. Ensure 1X-C is running with Administrator privileges.\n";
    }
    #else
        // Failsafe if complied on macOS/Linux by MISTAKE.
        std::cerr << "[-] OS MISMATCH: Black ICE Gamma Phase requires Windows OS.\n";
        std::cerr << "[-] Attacker IP (" << attacker_ip << ") logged, but NOT blocked.\n";
    #endif
}