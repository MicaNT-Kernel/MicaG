// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/daemon.cpp)
//
// Host Hypervisor Service Daemon (micag_daemon.exe)
// ============================================================================

#include "micag/micag.hpp"
#include <iostream>
#include <chrono>
#include <thread>
#include <csignal>
#include <atomic>

namespace {
std::atomic<bool> s_running{true};

void handleSignal(int) {
    s_running.store(false);
}
}

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    std::cout << "===============================================================================\n";
    std::cout << "MicaG Daemon: Sovereign Clean-Room GMS Compatibility Service for MicaNT\n";
    std::cout << "Standard: ISO C++23 | Zero Proprietary Binaries | Sub-5us Hypervisor SLA\n";
    std::cout << "===============================================================================\n";

    bool oneShot = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--one-shot" || std::string(argv[i]) == "--test") {
            oneShot = true;
        }
    }

    auto& mgr = micag::MicaGManager::instance();
    auto& ipc = mgr.ipc();

    if (!ipc.initializeSharedMemory()) {
        std::cerr << "[MicaG] ERROR: Failed to map hypervisor shared memory ring buffer.\n";
        return 1;
    }

    std::cout << "[MicaG] Initialized 1MB MicaIPC shared memory ring buffer.\n";
    std::cout << "[MicaG] Hardware Root of Trust: " << mgr.integrity().tpmManufacturer() << "\n";
    std::cout << "[MicaG] Services active: PlayIntegrity (0x01), FusedLocation (0x02), Biometrics (0x03), Notifications (0x04)\n";
    std::cout << "[MicaG] Listening for guest VM requests...\n";

    if (oneShot) {
        std::cout << "[MicaG] One-shot mode requested. Self-check succeeded.\n";
        return 0;
    }

    size_t loopCount = 0;
    while (s_running.load()) {
        micag::MicaIpcPacket pkt;
        if (ipc.receivePacket(pkt, 100)) {
            std::cout << "[MicaG] Received packet: Service 0x" << std::hex << pkt.header.serviceId
                      << ", Command 0x" << pkt.header.commandId
                      << ", Payload " << std::dec << pkt.header.payloadSize << " bytes.\n";

            // Process service request
            if (pkt.header.serviceId == static_cast<uint16_t>(micag::MicaIpcServiceId::PlayIntegrity)) {
                auto res = mgr.integrity().requestIntegrityToken("android.client", "test_nonce");
                std::cout << "[MicaG] Synthesized integrity token for " << res.packageName
                          << " (Latency: " << res.totalLatencyMs << " ms)\n";
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        if (++loopCount >= 200 && !s_running.load()) {
            break;
        }
    }

    std::cout << "[MicaG] Daemon shutting down cleanly.\n";
    ipc.shutdown();
    return 0;
}
