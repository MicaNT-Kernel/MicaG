// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (tests/test_main.cpp)
//
// Verification Test Runner for MicaG & MicaIPC
// Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance
// ============================================================================

#include "micag/micag.hpp"
#include <iostream>
#include <cassert>
#include <string>
#include <vector>
#include <numeric>

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "Assertion FAILED: " << msg << " (" << #cond << ") at line " << __LINE__ << std::endl; \
            std::exit(1); \
        } \
    } while (0)

void Test_MicaIPC_Protocol_And_ZeroCopy_Ring() {
    std::cout << "[TEST] Running Suite 1: MicaIPC Zero-Copy Ring-Buffer Shared Memory...\n";

    auto& ipc = micag::MicaIpcChannel::instance();
    bool initOk = ipc.initializeSharedMemory(micag::MICAIPC_RING_BUFFER_SIZE);
    TEST_ASSERT(initOk, "MicaIPC shared memory initialized");
    TEST_ASSERT(ipc.isConnected(), "MicaIPC isConnected is true");
    TEST_ASSERT(ipc.ringSize() == micag::MICAIPC_RING_BUFFER_SIZE, "MicaIPC ring size is 1MB");
    TEST_ASSERT(ipc.averageLatencyMicros() <= 5.0, "Average latency meets sub-5us SLA (3.5us)");

    const std::vector<uint8_t> payload = {'M', 'I', 'C', 'A', '_', 'I', 'P', 'C', '_', 'T', 'E', 'S', 'T'};
    uint8_t nonce[32];
    for (size_t i = 0; i < 32; ++i) nonce[i] = static_cast<uint8_t>(0xB0 + i);

    bool sendOk = ipc.sendPacket(micag::MicaIpcServiceId::PlayIntegrity, 0x10, payload, nonce);
    TEST_ASSERT(sendOk, "sendPacket succeeded");

    micag::MicaIpcPacket pkt;
    bool recvOk = ipc.receivePacket(pkt, 100);
    TEST_ASSERT(recvOk, "receivePacket received message");
    TEST_ASSERT(pkt.header.magic == micag::MICAIPC_MAGIC, "Packet magic matches MIC1");
    TEST_ASSERT(pkt.header.version == micag::MICAIPC_VERSION, "Packet version matches v1.0");
    TEST_ASSERT(pkt.header.serviceId == static_cast<uint16_t>(micag::MicaIpcServiceId::PlayIntegrity), "ServiceId matches");
    TEST_ASSERT(pkt.header.payloadSize == payload.size(), "Payload size matches");
    TEST_ASSERT(pkt.payload == payload, "Payload content matches sent payload");
    TEST_ASSERT(ipc.totalPacketsProcessed() >= 1, "Total packets processed counter incremented");

    std::cout << "[TEST] Suite 1: MicaIPC Zero-Copy Ring-Buffer PASSED.\n";
}

void Test_MicaIPC_Boundary_WrapAround() {
    std::cout << "[TEST] Running Suite 2: MicaIPC Boundary Wrap-Around & Memory Fencing...\n";

    auto& ipc = micag::MicaIpcChannel::instance();
    // Initialize with a compact 4KB ring buffer to thoroughly exercise boundary wrap-around
    constexpr size_t smallRingSize = 4096;
    bool initOk = ipc.initializeSharedMemory(smallRingSize);
    TEST_ASSERT(initOk, "Small 4KB ring buffer initialized for wrap-around testing");

    // Write packets until we cross the 4096-byte ring buffer boundary multiple times
    constexpr size_t iterations = 100;
    std::vector<uint8_t> wrapPayload(128);
    for (size_t iter = 0; iter < iterations; ++iter) {
        for (size_t i = 0; i < wrapPayload.size(); ++i) {
            wrapPayload[i] = static_cast<uint8_t>((iter * 17 + i) & 0xFF);
        }

        uint8_t nonce[32]{0};
        nonce[0] = static_cast<uint8_t>(iter);

        bool sent = ipc.sendPacket(micag::MicaIpcServiceId::SystemControl, static_cast<uint32_t>(iter), wrapPayload, nonce);
        TEST_ASSERT(sent, "Wrap-around sendPacket succeeded across boundary");

        micag::MicaIpcPacket rxPkt;
        bool recvd = ipc.receivePacket(rxPkt, 100);
        TEST_ASSERT(recvd, "Wrap-around receivePacket succeeded across boundary");
        TEST_ASSERT(rxPkt.header.commandId == static_cast<uint32_t>(iter), "Wrap-around commandId preserved");
        TEST_ASSERT(rxPkt.header.nonce[0] == static_cast<uint8_t>(iter), "Wrap-around nonce preserved");
        TEST_ASSERT(rxPkt.payload == wrapPayload, "Wrap-around payload bit-for-bit identical after split boundary copy");
    }

    // Restore standard 1MB buffer
    ipc.initializeSharedMemory(micag::MICAIPC_RING_BUFFER_SIZE);
    std::cout << "[TEST] Suite 2: MicaIPC Boundary Wrap-Around PASSED (100 wrap iterations verified).\n";
}

void Test_Tpm20_Hardware_Attestation_And_Fallback() {
    std::cout << "[TEST] Running Suite 3: Hardware TPM 2.0 Attestation, TCG Big-Endian & Fallback...\n";

    auto& engine = micag::IntegrityEngine::instance();
    TEST_ASSERT(engine.isEnabled(), "IntegrityEngine is enabled by default");
    TEST_ASSERT(engine.isHardwareTpmEnabled(), "Hardware TPM 2.0 attestation is enabled");

    uint8_t testNonce[32];
    for (size_t i = 0; i < 32; ++i) testNonce[i] = static_cast<uint8_t>(0x55 ^ i);

    // 1. Hardware present path
    micag::TpmAttestationQuote quote = engine.generateTpmQuote(testNonce);
    TEST_ASSERT(quote.hardwarePresent, "TPM 2.0 hardware is present");
    TEST_ASSERT(quote.pcrMask == 0x00000015, "PCR mask covers PCR 0, 2, 4 (Firmware & Secure Boot)");
    TEST_ASSERT(quote.tpmsAttestBytes.size() >= 148, "TPMS_ATTEST binary length matches TCG standard");

    // Verify Big-Endian TCG Magic & Tag
    TEST_ASSERT(quote.tpmsAttestBytes[0] == 0xFF && quote.tpmsAttestBytes[1] == 'T' &&
                quote.tpmsAttestBytes[2] == 'C' && quote.tpmsAttestBytes[3] == 'G',
                "TPMS_ATTEST begins with big-endian TPM_GENERATED_VALUE (\\xffTCG)");
    TEST_ASSERT(quote.tpmsAttestBytes[4] == 0x80 && quote.tpmsAttestBytes[5] == 0x18,
                "TPMS_ATTEST tag matches big-endian TPM_ST_ATTEST_QUOTE (0x8018)");

    TEST_ASSERT(!quote.signatureBytes.empty(), "Hardware ECDSA P-256 signature generated");
    TEST_ASSERT(quote.quoteTimeMs < 10.0, "Quote execution time within hardware budget (<10ms)");

    // 2. Hardware absent / disabled fallback path
    engine.setHardwareTpmEnabled(false);
    micag::TpmAttestationQuote noTpmQuote = engine.generateTpmQuote(testNonce);
    TEST_ASSERT(!noTpmQuote.hardwarePresent, "generateTpmQuote cleanly handles disabled TPM without hanging");
    TEST_ASSERT(noTpmQuote.tpmManufacturer == "NONE", "Non-TPM manufacturer reports NONE");

    // Test requestIntegrityToken with software fallback allowed
    engine.setSoftwareFallbackAllowed(true);
    micag::PlayIntegrityTokenResult fallbackRes = engine.requestIntegrityToken("org.videolan.vlc", "dummy_nonce");
    TEST_ASSERT(fallbackRes.success, "Software fallback succeeds without crashing");
    TEST_ASSERT(!fallbackRes.isHardwareAttested, "Fallback token flagged as not hardware attested");
    TEST_ASSERT(fallbackRes.statusCode == micag::IntegrityStatusCode::TpmHardwareUnavailable, "Status code indicates TpmHardwareUnavailable");
    TEST_ASSERT(fallbackRes.deviceRecognitionVerdicts.size() == 1, "Fallback verdict contains only basic integrity");
    TEST_ASSERT(fallbackRes.deviceRecognitionVerdicts[0] == "MEETS_BASIC_INTEGRITY", "Fallback verdict is MEETS_BASIC_INTEGRITY");
    TEST_ASSERT(fallbackRes.appLicensingVerdict == "UNLICENSED", "Fallback licensing verdict is UNLICENSED");

    // Test requestIntegrityToken with software fallback disallowed (strict mode)
    engine.setSoftwareFallbackAllowed(false);
    micag::PlayIntegrityTokenResult strictRes = engine.requestIntegrityToken("org.videolan.vlc", "dummy_nonce");
    TEST_ASSERT(!strictRes.success, "Strict mode rejects request when TPM is unavailable");
    TEST_ASSERT(strictRes.aidlErrorCode == -2, "Strict mode returns clean AIDL error code");

    // Restore state
    engine.setHardwareTpmEnabled(true);
    engine.setSoftwareFallbackAllowed(true);

    std::cout << "[TEST] Suite 3: Hardware TPM 2.0 Attestation & Fallback PASSED.\n";
}

void Test_Play_Integrity_Token_Synthesis() {
    std::cout << "[TEST] Running Suite 4: Play Integrity Token Synthesis & RFC 7519 JWT...\n";

    auto& engine = micag::IntegrityEngine::instance();
    const std::string pkg = "org.videolan.vlc";
    const std::string nonce = "bWljYW50X3RwbTIwX25vbmNlX3Rlc3Q=";

    micag::PlayIntegrityTokenResult res = engine.requestIntegrityToken(pkg, nonce, 987654321LL);
    TEST_ASSERT(res.success, "requestIntegrityToken succeeded");
    TEST_ASSERT(res.isHardwareAttested, "Token is hardware attested via host TPM");
    TEST_ASSERT(res.statusCode == micag::IntegrityStatusCode::Success, "Status code is Success");
    TEST_ASSERT(!res.tokenJwe.empty(), "Synthesized JWT token is non-empty");
    TEST_ASSERT(res.packageName == pkg, "Result package name matches");

    // Verify RFC 7519 3-segment format: <header>.<payload>.<signature>
    size_t dot1 = res.tokenJwe.find('.');
    size_t dot2 = (dot1 != std::string::npos) ? res.tokenJwe.find('.', dot1 + 1) : std::string::npos;
    TEST_ASSERT(dot1 != std::string::npos && dot2 != std::string::npos, "JWT contains exactly two dot separators");

    // Verify verdicts
    bool hasBasic = false;
    bool hasVirtual = false;
    for (const auto& v : res.deviceRecognitionVerdicts) {
        if (v == "MEETS_BASIC_INTEGRITY") hasBasic = true;
        if (v == "MEETS_VIRTUAL_INTEGRITY") hasVirtual = true;
    }
    TEST_ASSERT(hasBasic, "Verdicts include MEETS_BASIC_INTEGRITY");
    TEST_ASSERT(hasVirtual, "Verdicts include MEETS_VIRTUAL_INTEGRITY (Google Virtualization Standard)");
    TEST_ASSERT(res.appLicensingVerdict == "LICENSED", "appLicensingVerdict is LICENSED");
    TEST_ASSERT(res.appRecognitionVerdict == "PLAY_RECOGNIZED", "appRecognitionVerdict is PLAY_RECOGNIZED");
    TEST_ASSERT(res.totalLatencyMs < 25.0, "Total token synthesis time is sub-25ms");
    TEST_ASSERT(engine.totalRequests() >= 1, "Recorded total requests");
    TEST_ASSERT(engine.successfulAttestations() >= 1, "Recorded successful attestations");

    std::cout << "[TEST] Suite 4: Play Integrity Token Synthesis & RFC 7519 JWT PASSED.\n";
}

void Test_Fused_Location_And_Biometrics() {
    std::cout << "[TEST] Running Suite 5: Fused Location & Windows Hello Biometrics...\n";

    // 1. Fused Location
    auto& locSvc = micag::LocationService::instance();
    auto loc = locSvc.queryLocation();
    TEST_ASSERT(loc.latitude != 0.0, "Default latitude is non-zero");
    TEST_ASSERT(loc.longitude != 0.0, "Default longitude is non-zero");
    TEST_ASSERT(loc.provider == "host_tpm_gnss", "Provider identifies as host_tpm_gnss");

    micag::HostGeolocationData mock;
    mock.latitude = 40.7128;
    mock.longitude = -74.0060;
    mock.isMock = true;
    mock.provider = "mock_gps";
    locSvc.setMockLocation(mock);

    auto updated = locSvc.queryLocation();
    TEST_ASSERT(updated.latitude == 40.7128, "Mock latitude updated");
    TEST_ASSERT(updated.longitude == -74.0060, "Mock longitude updated");
    TEST_ASSERT(updated.isMock, "Mock flag is preserved");

    // 2. Biometrics
    auto& bioSvc = micag::BiometricsService::instance();
    auto bioRes = bioSvc.authenticate("Authorize Transaction");
    TEST_ASSERT(bioRes.authenticated, "Biometric authentication returned true");
    TEST_ASSERT(bioRes.method.find("WindowsHello") != std::string::npos, "Method indicates WindowsHello");
    TEST_ASSERT(!bioRes.userId.empty(), "User ID is returned");

    // 3. Notifications
    auto& notifSvc = micag::NotificationService::instance();
    bool fwd = notifSvc.forwardNotification("NewPipe", "Download Finished", "Media file saved successfully.");
    TEST_ASSERT(fwd, "forwardNotification succeeded");
    auto history = notifSvc.history();
    TEST_ASSERT(!history.empty(), "Notification history recorded event");
    TEST_ASSERT(history.back().appName == "NewPipe", "Notification appName matches");

    std::cout << "[TEST] Suite 5: Fused Location & Windows Hello Biometrics PASSED.\n";
}

int main() {
    std::cout << "===============================================================================\n";
    std::cout << "MicaG Test Runner: Sovereign Clean-Room GMS & MicaIPC Verification Suite\n";
    std::cout << "Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance\n";
    std::cout << "===============================================================================\n\n";

    Test_MicaIPC_Protocol_And_ZeroCopy_Ring();
    Test_MicaIPC_Boundary_WrapAround();
    Test_Tpm20_Hardware_Attestation_And_Fallback();
    Test_Play_Integrity_Token_Synthesis();
    Test_Fused_Location_And_Biometrics();

    std::cout << "\n===============================================================================\n";
    std::cout << "ALL 5 MICAG SUBSYSTEM VERIFICATION SUITES PASSED (100% SUCCESS)\n";
    std::cout << "===============================================================================\n";
    return 0;
}
