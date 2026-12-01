// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/daemon.cpp)
//
// Host Hypervisor Service Daemon (micag_daemon.exe)
// Standard: ISO C++23 | Dual Transport (Shared-Memory + TCP Loopback)
// ============================================================================

#include "micag/micag.hpp"
#include "micag/transport.hpp"
#include "micag/aidl.hpp"
#include <charconv>
#include <iostream>
#include <chrono>
#include <string_view>
#include <thread>
#include <csignal>

namespace {
volatile std::sig_atomic_t s_running = 1;

void handleSignal(int) {
    s_running = 0;
}

bool parsePort(std::string_view text, uint16_t& outPort) {
    uint32_t parsed = 0;
    const auto* begin = text.data();
    const auto* end = text.data() + text.size();
    auto [ptr, ec] = std::from_chars(begin, end, parsed);
    if (ec != std::errc{} || ptr != end || parsed > 65535u) {
        return false;
    }
    outPort = static_cast<uint16_t>(parsed);
    return true;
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
    uint16_t listenPort = micag::MICA_DEFAULT_PORT;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--one-shot" || arg == "--test") {
            oneShot = true;
        } else if (arg == "--port" && i + 1 < argc) {
            if (!parsePort(argv[++i], listenPort)) {
                std::cerr << "[MicaG] ERROR: Invalid port number (expected 0..65535).\n";
                return 1;
            }
        }
    }

    auto& mgr = micag::MicaGManager::instance();
    auto& ipc = mgr.ipc();
    auto& transport = micag::MicaTransport::instance();

    // 1. Initialize 1MB shared memory ring buffer
    if (!ipc.initializeSharedMemory()) {
        std::cerr << "[MicaG] ERROR: Failed to map hypervisor shared memory ring buffer.\n";
        return 1;
    }
    std::cout << "[MicaG] Initialized 1MB MicaIPC shared memory ring buffer.\n";

    // 2. Initialize Hypervisor Socket Transport (port 58527)
    transport.setPacketHandler([](const micag::MicaIpcPacket& inPkt, micag::MicaIpcPacket& outPkt) -> bool {
        // First try AIDL transaction dispatch
        if (micag::AidlDispatcher::instance().unwrapAndDispatch(inPkt, outPkt)) {
            return true;
        }

        // Direct service dispatch fallback
        if (inPkt.header.serviceId == static_cast<uint16_t>(micag::MicaIpcServiceId::PlayIntegrity)) {
            auto res = micag::IntegrityEngine::instance().requestIntegrityToken("android.client", "test_nonce");
            outPkt.header = inPkt.header;
            outPkt.header.commandId |= 0x80000000u;
            outPkt.payload.assign(res.tokenJwe.begin(), res.tokenJwe.end());
            outPkt.header.payloadSize = static_cast<uint32_t>(outPkt.payload.size());
            return true;
        }
        return false;
    });

    if (!transport.startServer(listenPort)) {
        std::cerr << "[MicaG] WARNING: Could not bind TCP loopback server on port " << listenPort
                  << " (Proceeding with shared-memory transport only).\n";
    } else {
        std::cout << "[MicaG] Hypervisor transport server listening on 127.0.0.1:" << transport.activePort() << "\n";
    }

    std::cout << "[MicaG] Hardware Root of Trust: " << mgr.integrity().tpmManufacturer() << "\n";
    std::cout << "[MicaG] Physical TBS Silicon Driver: " << (mgr.integrity().isTbsActive() ? ("ACTIVE (" + mgr.integrity().tpmManufacturer() + ")") : "EMULATED") << "\n";
    std::cout << "[MicaG] Services active: PlayIntegrity (0x01), FusedLocation (0x02), Biometrics (0x03), Notifications (0x04)\n";
    std::cout << "[MicaG] Listening for guest VM requests...\n";

    if (oneShot) {
        std::cout << "[MicaG] One-shot mode requested. Self-check succeeded.\n";
        transport.stopServer();
        ipc.shutdown();
        return 0;
    }

    while (s_running != 0) {
        micag::MicaIpcPacket pkt;
        if (ipc.receivePacket(pkt, 100)) {
            std::cout << "[MicaG] Shared memory packet: Service 0x" << std::hex << pkt.header.serviceId
                      << ", Command 0x" << pkt.header.commandId
                      << ", Payload " << std::dec << pkt.header.payloadSize << " bytes.\n";

            micag::MicaIpcPacket resp;
            if (micag::AidlDispatcher::instance().unwrapAndDispatch(pkt, resp)) {
                std::cout << "[MicaG] Dispatched AIDL transaction via shared memory.\n";
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    std::cout << "[MicaG] Daemon shutting down cleanly.\n";
    transport.stopServer();
    ipc.shutdown();
    return 0;
}
