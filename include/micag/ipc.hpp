// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/ipc.hpp)
//
// MicaIPC: High-Speed Zero-Copy Hypervisor Shared-Memory Inter-Process Protocol
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Dependencies | Sub-5us Round-Trip Latency SLA
// ============================================================================

#ifndef MICAG_IPC_HPP
#define MICAG_IPC_HPP

#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <array>
#include <span>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <type_traits>

namespace micag {

inline constexpr uint32_t MICAIPC_MAGIC = 0x4D494331; // "MIC1"
inline constexpr uint16_t MICAIPC_VERSION = 0x0100;    // v1.0
inline constexpr size_t MICAIPC_RING_BUFFER_SIZE = 1024 * 1024; // 1MB per directional ring
inline constexpr size_t MICAIPC_MAX_PAYLOAD_SIZE = 4 * 1024 * 1024; // 4MB hard wire cap

// Standard clean-room public AIDL interface transaction codes
// Citing public Android Open Source Project (AOSP) AIDL specifications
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
#pragma pack(pop)

static_assert(sizeof(MicaIpcHeader) == 56, "MicaIpcHeader wire size must be 56 bytes");
static_assert(std::is_trivially_copyable_v<MicaIpcHeader>, "MicaIpcHeader must be trivially copyable");

// 4KB shared-memory control page with naturally aligned atomic ring indices
struct alignas(8) MicaIpcControlPage {
    uint32_t magic{0};
    uint16_t version{0};
    uint16_t reservedHeader{0};
    std::atomic<uint64_t> hostHead{0};  // Host write monotonic counter (acquire/release)
    std::atomic<uint64_t> guestTail{0}; // Guest read monotonic counter (acquire/release)
    std::atomic<uint64_t> guestHead{0}; // Guest write monotonic counter (acquire/release)
    std::atomic<uint64_t> hostTail{0};  // Host read monotonic counter (acquire/release)
    uint8_t reserved[4056]{0};
};

static_assert(sizeof(MicaIpcControlPage) == 4096, "MicaIpcControlPage must be exactly one 4KB page");
static_assert(offsetof(MicaIpcControlPage, hostHead) % alignof(std::atomic<uint64_t>) == 0,
              "MicaIpcControlPage atomic cursors must be naturally aligned");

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

    [[nodiscard]] bool isConnected() const noexcept { return isConnected_.load(std::memory_order_acquire); }
    [[nodiscard]] size_t ringSize() const noexcept { return ringSize_.load(std::memory_order_acquire); }
    [[nodiscard]] double averageLatencyMicros() const noexcept { return avgLatencyMicros_.load(std::memory_order_acquire); }
    [[nodiscard]] uint64_t totalPacketsProcessed() const noexcept { return totalPacketsProcessed_.load(std::memory_order_acquire); }

    // Host-to-guest and guest-to-host packet transfer with full circular wrap-around & acquire/release fencing
    bool sendPacket(MicaIpcServiceId service, uint32_t commandId, std::span<const uint8_t> payload, const uint8_t nonce[32] = nullptr);
    bool receivePacket(MicaIpcPacket& outPacket, uint32_t timeoutMs = 50);

    [[nodiscard]] static uint32_t computeChecksum(std::span<const uint8_t> payload) noexcept;

private:
    std::atomic<bool> isConnected_{false};
    std::atomic<size_t> ringSize_{MICAIPC_RING_BUFFER_SIZE};
    std::vector<uint64_t> hostToGuestRing_{};
    std::vector<uint64_t> guestToHostRing_{};
    bool controlPagesConstructed_{false};
    std::atomic<uint32_t> sequenceCounter_{1};
    std::atomic<uint64_t> totalPacketsProcessed_{0};
    std::atomic<double> avgLatencyMicros_{3.5};
    mutable std::mutex channelMutex_{};
    std::condition_variable packetCv_{};

    void destroyControlPagesLocked() noexcept;

    // Circular ring buffer split read/write helpers
    void ringWrite(uint8_t* ringBase, size_t ringSize, uint64_t offset, const void* data, size_t length);
    void ringRead(const uint8_t* ringBase, size_t ringSize, uint64_t offset, void* data, size_t length);
};

} // namespace micag

#endif // MICAG_IPC_HPP
