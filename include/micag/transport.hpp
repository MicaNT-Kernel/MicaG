// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/transport.hpp)
//
// Hypervisor Transport Bridge: TCP Loopback & AF_VSOCK Transport for WSA
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Sub-Millisecond VM Transport | Clean-Room Provenance
// ============================================================================

#ifndef MICAG_TRANSPORT_HPP
#define MICAG_TRANSPORT_HPP

#pragma once

#include "ipc.hpp"
#include <cstdint>
#include <string>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <memory>

namespace micag {

inline constexpr uint16_t MICA_DEFAULT_PORT = 58527; // Adjacent to WSA ADB 58526

using PacketHandler = std::function<bool(const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt)>;

class MicaTransport {
public:
    static MicaTransport& instance();

    MicaTransport();
    ~MicaTransport();

    // Host Server Operations
    bool startServer(uint16_t port = MICA_DEFAULT_PORT);
    void stopServer();
    [[nodiscard]] bool isServerRunning() const noexcept { return isRunning_; }
    void setPacketHandler(PacketHandler handler) { packetHandler_ = std::move(handler); }

    // Guest / Client Operations
    bool sendRequest(const std::string& hostIp, uint16_t port, const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt, uint32_t timeoutMs = 2000);

    [[nodiscard]] uint16_t activePort() const noexcept { return activePort_; }
    [[nodiscard]] size_t totalRequestsServiced() const noexcept { return totalRequestsServiced_; }

private:
    std::atomic<bool> isRunning_{false};
    uint16_t activePort_{MICA_DEFAULT_PORT};
    uintptr_t listenSocket_{static_cast<uintptr_t>(~0ULL)};
    std::thread serverThread_{};
    PacketHandler packetHandler_{};
    std::atomic<size_t> totalRequestsServiced_{0};
    mutable std::mutex transportMutex_{};

    void serverLoop();
};

} // namespace micag

#endif // MICAG_TRANSPORT_HPP
