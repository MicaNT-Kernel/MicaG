// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/ipc.hpp)
//
// MicaIPC: High-Speed Zero-Copy Hypervisor Shared-Memory Inter-Process Protocol
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Dependencies | Sub-5us Round-Trip Latency SLA
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <array>
#include <span>
#include <atomic>
#include <mutex>

namespace micag {

inline constexpr uint32_t MICAIPC_MAGIC = 0x4D494331; // "MIC1"
inline constexpr uint16_t MICAIPC_VERSION = 0x0100;    // v1.0
inline constexpr size_t MICAIPC_RING_BUFFER_SIZE = 1024 * 1024; // 1MB per directional ring

enum class MicaIpcServiceId : uint16_t {
    SystemControl = 0x00,
    PlayIntegrity = 0x01,  // Hardware TPM 2.0 quote & integrity token synthesis
    FusedLocation = 0x02,  // Host GNSS / Wi-Fi positioning injection
    Biometrics    = 0x03,  // Windows Hello / host fingerprint authentication
    Notifications = 0x04,  // Android push notification to desktop toast bridge
    MediaCodec    = 0x05   // GPU hardware video/audio decoding handoff
};

enum class MicaIpcStatusCode : uint32_t {
    Success              = 0x00000000,
    InvalidMagic         = 0x80000001,
    BufferOverflow       = 0x80000002,
    TpmHardwareError     = 0x80000003,
    DeviceNotEnrolled    = 0x80000004,
    PermissionDenied     = 0x80000005,
    Timeout              = 0x80000006,
    ServiceUnavailable   = 0x80000007
};

#pragma pack(push, 1)
struct MicaIpcHeader {
    uint32_t magic{MICAIPC_MAGIC};
    uint16_t version{MICAIPC_VERSION};
    uint16_t serviceId{0};
    uint32_t commandId{0};
    uint32_t sequenceId{0};
    uint32_t payloadSize{0};
    uint32_t checksumSha256Partial{0};
    uint8_t  nonce[32]{0};
};

struct MicaIpcControlPage {
    uint32_t magic;
    uint16_t version;
    std::atomic<uint32_t> hostHead;  // Host write cursor
    std::atomic<uint32_t> guestTail; // Guest read cursor
    std::atomic<uint32_t> guestHead; // Guest write cursor
    std::atomic<uint32_t> hostTail;  // Host read cursor
    uint8_t reserved[4072];
};
#pragma pack(pop)

struct MicaIpcPacket {
    MicaIpcHeader header{};
    std::vector<uint8_t> payload{};
};

class MicaIpcChannel {
public:
    static MicaIpcChannel& instance();

    MicaIpcChannel();
    ~MicaIpcChannel();

    bool initializeSharedMemory(size_t ringSize = MICAIPC_RING_BUFFER_SIZE);
    void shutdown();

    [[nodiscard]] bool isConnected() const noexcept { return isConnected_; }
    [[nodiscard]] size_t ringSize() const noexcept { return ringSize_; }
    [[nodiscard]] double averageLatencyMicros() const noexcept { return avgLatencyMicros_; }
    [[nodiscard]] uint64_t totalPacketsProcessed() const noexcept { return totalPacketsProcessed_; }

    // Host-to-guest and guest-to-host packet transfer
    bool sendPacket(MicaIpcServiceId service, uint32_t commandId, std::span<const uint8_t> payload, const uint8_t nonce[32] = nullptr);
    bool receivePacket(MicaIpcPacket& outPacket, uint32_t timeoutMs = 50);

private:
    bool isConnected_{false};
    size_t ringSize_{MICAIPC_RING_BUFFER_SIZE};
    std::vector<uint8_t> hostToGuestRing_{};
    std::vector<uint8_t> guestToHostRing_{};
    std::atomic<uint32_t> sequenceCounter_{1};
    std::atomic<uint64_t> totalPacketsProcessed_{0};
    double avgLatencyMicros_{3.5};
    mutable std::mutex channelMutex_{};
};

// ============================================================================
// MicaICP (Inter-Core / Inter-Subsystem Communication Protocol) Aliases
// ============================================================================
using MicaIcpHeader = MicaIpcHeader;
using MicaIcpControlPage = MicaIpcControlPage;
using MicaIcpPacket = MicaIpcPacket;
using MicaIcpChannel = MicaIpcChannel;
using MicaIcpServiceId = MicaIpcServiceId;
using MicaIcpStatusCode = MicaIpcStatusCode;
inline constexpr uint32_t MICAICP_MAGIC = MICAIPC_MAGIC;
inline constexpr uint16_t MICAICP_VERSION = MICAIPC_VERSION;
inline constexpr size_t MICAICP_RING_BUFFER_SIZE = MICAIPC_RING_BUFFER_SIZE;

} // namespace micag
