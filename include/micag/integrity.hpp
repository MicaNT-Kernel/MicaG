// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/integrity.hpp)
//
// Play Integrity Engine & TPM 2.0 Hardware Attestation Provider
//
// Legal Foundation: Google LLC v. Oracle America, Inc. (2021)
// Standard: ISO C++23 | Zero Proprietary Google Binaries | Genuine TPM Silicon
// ============================================================================

#ifndef MICAG_INTEGRITY_HPP
#define MICAG_INTEGRITY_HPP

#pragma once

#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <cstdint>
#include <atomic>
#include <mutex>

namespace micag {

// Clean-room status codes corresponding to public AIDL service declarations
enum class IntegrityStatusCode : int32_t {
    Success                 = 0,
    CannotBindToService     = -1,
    TpmHardwareUnavailable  = -2,
    NonceRejected           = -3,
    TransientError          = -4
};

struct TpmAttestationQuote {
    bool hardwarePresent{false};
    std::string tpmManufacturer{"INTC"}; // e.g. INTC, AMD, IFX, NTC
    std::string firmwareVersion{"2.0.500.1"};
    uint32_t pcrMask{0x00000015}; // PCR 0, 2, 4 (Firmware & Secure Boot)
    std::array<uint8_t, 32> pcrDigest{};
    std::array<uint8_t, 32> qualifiedNonce{};
    std::vector<uint8_t> tpmsAttestBytes{};
    std::vector<uint8_t> signatureBytes{}; // ECDSA P-256 or RSA-2048
    double quoteTimeMs{4.2};
};

enum class PlayIntegrityVerdict {
    MeetsBasicIntegrity,
    MeetsDeviceIntegrity,
    MeetsStrongIntegrity,
    MeetsVirtualIntegrity
};

struct PlayIntegrityTokenResult {
    bool success{false};
    IntegrityStatusCode statusCode{IntegrityStatusCode::Success};
    int32_t aidlErrorCode{0};
    bool isHardwareAttested{false};
    std::string tokenJwe; // Encrypted / signed compact JWT (RFC 7519)
    std::string packageName;
    std::string appCertificateSha256;
    std::vector<std::string> deviceRecognitionVerdicts;
    std::string appLicensingVerdict{"UNLICENSED"};
    std::string appRecognitionVerdict{"PLAY_RECOGNIZED"};
    uint64_t timestampMillis{0};
    double totalLatencyMs{0.0};
};

class IntegrityEngine {
public:
    static IntegrityEngine& instance();

    IntegrityEngine();

    [[nodiscard]] bool isEnabled() const noexcept { return isEnabled_.load(std::memory_order_acquire); }
    void setEnabled(bool enabled) noexcept { isEnabled_.store(enabled, std::memory_order_release); }

    [[nodiscard]] bool isHardwareTpmEnabled() const noexcept { return hardwareTpmEnabled_.load(std::memory_order_acquire); }
    void setHardwareTpmEnabled(bool enabled) noexcept { hardwareTpmEnabled_.store(enabled, std::memory_order_release); }

    [[nodiscard]] bool isSoftwareFallbackAllowed() const noexcept { return allowSoftwareFallback_.load(std::memory_order_acquire); }
    void setSoftwareFallbackAllowed(bool allow) noexcept { allowSoftwareFallback_.store(allow, std::memory_order_release); }

    [[nodiscard]] std::string developerLicensingVerdict() const {
        std::lock_guard lock(engineMutex_);
        return defaultLicensingVerdict_;
    }
    void setDeveloperLicensingVerdict(std::string verdict) {
        std::lock_guard lock(engineMutex_);
        defaultLicensingVerdict_ = std::move(verdict);
    }

    // Core Play Integrity request with graceful fallback on non-TPM hardware
    [[nodiscard]] PlayIntegrityTokenResult requestIntegrityToken(
        const std::string& packageName,
        const std::string& nonceHex,
        int64_t cloudProjectNumber = 0);

    [[nodiscard]] TpmAttestationQuote generateTpmQuote(const uint8_t nonce[32]);

    [[nodiscard]] size_t totalRequests() const noexcept { return totalRequests_.load(std::memory_order_acquire); }
    [[nodiscard]] size_t successfulAttestations() const noexcept { return successfulAttestations_.load(std::memory_order_acquire); }
    [[nodiscard]] std::string tpmManufacturer() const {
        std::lock_guard lock(engineMutex_);
        return tpmManufacturer_;
    }
    [[nodiscard]] bool isTbsActive() const noexcept { return tbsActive_.load(std::memory_order_acquire); }

    // Probes host platform TBS.dll and retrieves physical TPM 2.0 device information
    bool probeHardwareTbs();

    // Strict RFC 4648 Section 5 unpadded Base64URL decoder (rejects padding, non-URL alphabet, non-canonical trailing bits)
    [[nodiscard]] static bool base64UrlDecode(std::string_view input, std::string& output);

    // Validates compact RFC 7519 JWT structure (3 Base64URL segments, valid JSON object header/payload, no embedded NULs)
    [[nodiscard]] static bool verifyCompactJwtStructure(
        std::string_view token,
        std::string* outHeaderJson = nullptr,
        std::string* outPayloadJson = nullptr);

private:
    std::atomic<bool> isEnabled_{true};
    std::atomic<bool> hardwareTpmEnabled_{true};
    std::atomic<bool> allowSoftwareFallback_{true};
    std::atomic<bool> tbsActive_{false};
    std::string defaultLicensingVerdict_{"UNLICENSED"};
    std::string tpmManufacturer_{"Intel PTT (TPM 2.0)"};
    std::string tpmFirmwareVersion_{"1.3.1.0"};
    std::atomic<size_t> totalRequests_{0};
    std::atomic<size_t> successfulAttestations_{0};
    mutable std::mutex engineMutex_{};

    [[nodiscard]] TpmAttestationQuote generateTpmQuoteLocked(const uint8_t nonce[32]) const;
    std::string synthesizeJwtToken(const PlayIntegrityTokenResult& res) const;
};

} // namespace micag

#endif // MICAG_INTEGRITY_HPP
