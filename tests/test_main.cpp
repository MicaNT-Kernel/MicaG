// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (tests/test_main.cpp)
//
// Verification Test Runner for MicaG & MicaIPC
// Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance
// ============================================================================

#include "micag/micag.hpp"
#include "micag/aidl.hpp"
#include "micag/transport.hpp"
#include <iostream>
#include <cassert>
#include <cstring>
#include <atomic>
#include <chrono>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <map>
#include <numeric>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "Assertion FAILED: " << msg << " (" << #cond << ") at line " << __LINE__ << std::endl; \
            std::exit(1); \
        } \
    } while (0)

namespace {

bool base64UrlDecode(std::string_view input, std::string& output) {
    output.clear();
    auto decodeChar = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };

    if (input.size() % 4 == 1) return false;
    size_t i = 0;
    while (i < input.size()) {
        const size_t rem = input.size() - i;
        const int v0 = decodeChar(input[i]);
        const int v1 = decodeChar(input[i + 1]);
        if (v0 < 0 || v1 < 0) return false;
        const int v2 = (rem > 2) ? decodeChar(input[i + 2]) : 0;
        const int v3 = (rem > 3) ? decodeChar(input[i + 3]) : 0;
        if (v2 < 0 || v3 < 0) return false;

        const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                                (static_cast<uint32_t>(v1) << 12) |
                                (static_cast<uint32_t>(v2) << 6) |
                                static_cast<uint32_t>(v3);

        output.push_back(static_cast<char>((triple >> 16) & 0xFFu));
        if (rem > 2) output.push_back(static_cast<char>((triple >> 8) & 0xFFu));
        if (rem > 3) output.push_back(static_cast<char>(triple & 0xFFu));
        i += (rem >= 4) ? 4 : rem;
    }
    return true;
}

} // namespace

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
    TEST_ASSERT(res.appLicensingVerdict == "UNLICENSED", "Default appLicensingVerdict is UNLICENSED (DMCA § 1201 Safe)");
    TEST_ASSERT(res.appRecognitionVerdict == "PLAY_RECOGNIZED", "appRecognitionVerdict is PLAY_RECOGNIZED");
    TEST_ASSERT(res.appCertificateSha256.size() == 64, "Package certificate SHA-256 is valid 64-hex digest");

    // Test developer override for licensed testing
    engine.setDeveloperLicensingVerdict("LICENSED");
    micag::PlayIntegrityTokenResult devRes = engine.requestIntegrityToken(pkg, nonce, 987654321LL);
    TEST_ASSERT(devRes.appLicensingVerdict == "LICENSED", "Developer override sets appLicensingVerdict to LICENSED");
    engine.setDeveloperLicensingVerdict("UNLICENSED"); // reset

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

void Test_Hardware_TBS_Silicon_Driver() {
    std::cout << "[TEST] Running Suite 6: Host Platform TBS.dll & Physical TPM 2.0 Device Driver...\n";

    auto& engine = micag::IntegrityEngine::instance();
    bool tbsAvailable = engine.probeHardwareTbs();
    TEST_ASSERT(engine.isTbsActive() == tbsAvailable, "IntegrityEngine isTbsActive() matches probeHardwareTbs() result");
#if !defined(_WIN32)
    TEST_ASSERT(!tbsAvailable, "Non-Windows platforms gracefully report no TBS.dll");
#endif
    TEST_ASSERT(!engine.tpmManufacturer().empty(), "TPM manufacturer identifier is non-empty");
    if (tbsAvailable) {
        std::cout << "  [INFO] Physical Windows TBS TPM 2.0 detected: " << engine.tpmManufacturer() << "\n";
        TEST_ASSERT(engine.tpmManufacturer().find("TPM 2.0") != std::string::npos,
                    "Physical TBS manufacturer identifies TPM 2.0 silicon");
    } else {
        std::cout << "  [INFO] No physical TBS TPM available on this host/VM; verified clean fallback.\n";
    }

    uint8_t nonce[32]{0x12, 0x34};
    auto quote = engine.generateTpmQuote(nonce);
    TEST_ASSERT(quote.hardwarePresent, "Generated quote produced when hardwareTpmEnabled is true");
    TEST_ASSERT(quote.tpmsAttestBytes.size() == 168, "Attestation quote binary size is exactly 168 bytes");

    std::cout << "[TEST] Suite 6: Host Platform TBS.dll & Physical TPM 2.0 Device Driver PASSED.\n";
}

void Test_Aidl_Parcel_And_Dispatcher() {
    std::cout << "[TEST] Running Suite 7: Clean-Room AIDL Parcel Serialization & Dispatcher...\n";

    // 1. Primitive Parcel Serialization
    micag::AidlParcel parcel;
    parcel.writeInt32(0x12345678);
    parcel.writeInt64(0x1122334455667788LL);
    parcel.writeFloat(3.14159f);
    parcel.writeDouble(2.718281828459);
    parcel.writeString("Clean-Room MicaG Interoperability");
    parcel.writeInterfaceToken("com.google.android.gms.integrity.IIntegrityService");

    std::vector<uint8_t> rawBytes = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE};
    parcel.writeByteArray(rawBytes);

    std::map<std::string, std::string> mapIn = {{"vendor", "BarrerSoftware"}, {"os", "MicaNT"}};
    parcel.writeStringMap(mapIn);

    // Read back and verify
    micag::AidlParcel reader(parcel.data());
    int32_t val32 = 0;
    int64_t val64 = 0;
    float valF = 0;
    double valD = 0;
    std::string strVal;
    std::string ifaceVal;
    std::vector<uint8_t> bytesOut;
    std::map<std::string, std::string> mapOut;

    TEST_ASSERT(reader.readInt32(val32) && val32 == 0x12345678, "Parcel readInt32 matches written value");
    TEST_ASSERT(reader.readInt64(val64) && val64 == 0x1122334455667788LL, "Parcel readInt64 matches written value");
    TEST_ASSERT(reader.readFloat(valF) && (valF > 3.14f && valF < 3.15f), "Parcel readFloat matches written value");
    TEST_ASSERT(reader.readDouble(valD) && (valD > 2.71f && valD < 2.72f), "Parcel readDouble matches written value");
    TEST_ASSERT(reader.readString(strVal) && strVal == "Clean-Room MicaG Interoperability", "Parcel readString matches");
    TEST_ASSERT(reader.readString(ifaceVal) && ifaceVal == "com.google.android.gms.integrity.IIntegrityService", "Interface token matches");
    TEST_ASSERT(reader.readByteArray(bytesOut) && bytesOut == rawBytes, "Parcel readByteArray matches");
    TEST_ASSERT(reader.readStringMap(mapOut) && mapOut == mapIn, "Parcel readStringMap matches");

    // 2. AIDL Transaction Dispatch
    micag::AidlParcel inReq;
    inReq.writeString("org.schabi.newpipe");
    inReq.writeString("test_aidl_nonce_123");
    inReq.writeInt64(555666777LL);

    micag::AidlParcel outResp;
    bool dispatched = micag::AidlDispatcher::instance().dispatchTransaction(
        "com.google.android.gms.integrity.IIntegrityService",
        1,
        inReq,
        outResp);

    TEST_ASSERT(dispatched, "AidlDispatcher successfully dispatched IIntegrityService transaction");
    int32_t respStatus = -99;
    int32_t isHwAttested = 0;
    std::string tokenJwe;
    TEST_ASSERT(outResp.readInt32(respStatus) && respStatus == 0, "Response status code is Success (0)");
    TEST_ASSERT(outResp.readInt32(isHwAttested) && isHwAttested == 1, "Hardware attested is true");
    TEST_ASSERT(outResp.readString(tokenJwe) && !tokenJwe.empty(), "Synthesized JWT token returned in parcel");

    std::cout << "[TEST] Suite 7: Clean-Room AIDL Parcel Serialization & Dispatcher PASSED.\n";
}

void Test_Hypervisor_Transport_Loopback() {
    std::cout << "[TEST] Running Suite 8: Hypervisor Socket Transport & End-to-End Loopback...\n";

    auto& transport = micag::MicaTransport::instance();

    transport.setPacketHandler([](const micag::MicaIpcPacket& inPkt, micag::MicaIpcPacket& outPkt) -> bool {
        return micag::AidlDispatcher::instance().unwrapAndDispatch(inPkt, outPkt);
    });

    // Bind ephemeral port (0) to eliminate port collisions on parallel CI runners
    bool serverStarted = transport.startServer(0);
    TEST_ASSERT(serverStarted, "Hypervisor TCP transport server started on ephemeral loopback port");
    TEST_ASSERT(transport.isServerRunning(), "transport reports server running state");
    const uint16_t boundPort = transport.activePort();
    TEST_ASSERT(boundPort != 0, "OS assigned a non-zero ephemeral loopback port");

    // Prepare client AIDL request
    micag::AidlParcel clientIn;
    clientIn.writeString("org.videolan.vlc");
    clientIn.writeString("loopback_client_nonce_xyz");
    clientIn.writeInt64(999888777LL);

    micag::MicaIpcPacket clientReq = micag::AidlDispatcher::instance().wrapTransaction(
        micag::MicaIpcServiceId::PlayIntegrity,
        1,
        "com.google.android.gms.integrity.IIntegrityService",
        clientIn);

    micag::MicaIpcPacket clientResp;
    bool clientOk = transport.sendRequest("127.0.0.1", boundPort, clientReq, clientResp, 2000);
    TEST_ASSERT(clientOk, "Client successfully sent request and received response over hypervisor transport");
    TEST_ASSERT((clientResp.header.commandId & 0x80000000u) != 0, "Response flag set in commandId");
    TEST_ASSERT(!clientResp.payload.empty(), "Response payload is non-empty");

    // Unpack response
    micag::AidlParcel respParcel(clientResp.payload);
    int32_t status = -1;
    int32_t hwAttested = 0;
    std::string jwt;
    TEST_ASSERT(respParcel.readInt32(status) && status == 0, "Loopback response status is 0");
    TEST_ASSERT(respParcel.readInt32(hwAttested) && hwAttested == 1, "Loopback response hardware attested");
    TEST_ASSERT(respParcel.readString(jwt) && !jwt.empty(), "Loopback response contains valid compact JWT");
    TEST_ASSERT(jwt.find('.') != std::string::npos, "JWT contains dot separators");

    transport.stopServer();
    TEST_ASSERT(!transport.isServerRunning(), "Server stopped cleanly");

    std::cout << "[TEST] Suite 8: Hypervisor Socket Transport & End-to-End Loopback PASSED.\n";
}

void Test_MicaIPC_Hardening_And_Concurrency() {
    std::cout << "[TEST] Running Suite 9: MicaIPC Bounds, Backpressure, Shutdown & Concurrency...\n";

    micag::MicaIpcChannel ch;
    TEST_ASSERT(!ch.initializeSharedMemory(0), "Zero ring size must be rejected");
    TEST_ASSERT(!ch.initializeSharedMemory(sizeof(micag::MicaIpcHeader) - 1), "Sub-header ring size must be rejected");
    TEST_ASSERT(!ch.initializeSharedMemory(128ULL * 1024ULL * 1024ULL), "Oversized ring must be rejected");

    // Small ring: fits exactly 2 packets of (56 + 44 = 100 bytes) in 256 bytes
    TEST_ASSERT(ch.initializeSharedMemory(256), "256-byte ring initialized");
    std::vector<uint8_t> chunk(44, 0xAB);
    TEST_ASSERT(ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 1, chunk), "Packet 1 fits");
    TEST_ASSERT(ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 2, chunk), "Packet 2 fits");
    TEST_ASSERT(!ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 3, chunk), "Packet 3 rejected by backpressure");

    micag::MicaIpcPacket rx;
    TEST_ASSERT(ch.receivePacket(rx, 50) && rx.header.commandId == 1, "Drained packet 1");
    TEST_ASSERT(rx.header.checksumSha256Partial == micag::MicaIpcChannel::computeChecksum(rx.payload), "Checksum matches");
    TEST_ASSERT(ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 3, chunk), "Packet 3 fits after drain");
    TEST_ASSERT(ch.receivePacket(rx, 50) && rx.header.commandId == 2, "Drained packet 2");
    TEST_ASSERT(ch.receivePacket(rx, 50) && rx.header.commandId == 3, "Drained packet 3");
    TEST_ASSERT(!ch.receivePacket(rx, 5), "Empty ring times out cleanly");

    // Multi-threaded producer/consumer wrap-around stress
    TEST_ASSERT(ch.initializeSharedMemory(1024), "1KB ring initialized for threaded stress");
    constexpr uint32_t kTotalMessages = 200;
    std::thread producer([&]() {
        for (uint32_t i = 0; i < kTotalMessages; ++i) {
            std::vector<uint8_t> data(32, static_cast<uint8_t>(i & 0xFFu));
            while (!ch.sendPacket(micag::MicaIpcServiceId::Notifications, i, data)) {
                std::this_thread::yield();
            }
        }
    });
    for (uint32_t i = 0; i < kTotalMessages; ++i) {
        micag::MicaIpcPacket pkt;
        TEST_ASSERT(ch.receivePacket(pkt, 2000), "Concurrent consumer received packet");
        TEST_ASSERT(pkt.header.commandId == i, "Concurrent packet ordering preserved");
        TEST_ASSERT(pkt.payload.size() == 32 && pkt.payload[0] == static_cast<uint8_t>(i & 0xFFu), "Concurrent payload intact");
    }
    producer.join();

    // Shutdown cleanly rejects subsequent I/O
    ch.shutdown();
    TEST_ASSERT(!ch.isConnected(), "Channel disconnected after shutdown");
    TEST_ASSERT(!ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 99, chunk), "sendPacket fails after shutdown");
    TEST_ASSERT(!ch.receivePacket(rx, 5), "receivePacket fails after shutdown");

    std::cout << "[TEST] Suite 9: MicaIPC Bounds, Backpressure, Shutdown & Concurrency PASSED.\n";
}

void Test_Jwt_Base64Url_And_Json_Escape_Hardening() {
    std::cout << "[TEST] Running Suite 10: RFC 4648 Base64URL, JSON Escape & Odd-Nonce Regression...\n";

    auto& engine = micag::IntegrityEngine::instance();

    // Odd-length nonces & empty nonce must not over-read
    auto rEmpty = engine.requestIntegrityToken("com.example.a", "");
    TEST_ASSERT(rEmpty.success, "Empty nonce handled safely");
    auto rSingle = engine.requestIntegrityToken("com.example.ab", "Z");
    TEST_ASSERT(rSingle.success, "1-char odd nonce handled safely");
    auto rLong = engine.requestIntegrityToken("com.example.abc", std::string(129, 'F'));
    TEST_ASSERT(rLong.success, "Long odd nonce handled safely");

    // Verify exact RFC 4648 Base64URL decoding (zero spurious NUL padding) AND JSON injection escaping
    const std::string hostilePkg = "com.evil\",\"injected\":true,\"x\":\"a\\b\nc";
    auto res = engine.requestIntegrityToken(hostilePkg, "odd_nonce_12345");
    TEST_ASSERT(res.success, "Hostile package name token synthesized safely");

    const size_t dot1 = res.tokenJwe.find('.');
    const size_t dot2 = res.tokenJwe.find('.', dot1 + 1);
    const size_t dot3 = res.tokenJwe.find('.', dot2 + 1);
    TEST_ASSERT(dot1 != std::string::npos && dot2 != std::string::npos && dot3 == std::string::npos,
                "JWT has strictly 3 segments");

    std::string decodedHeader;
    std::string decodedPayload;
    std::string decodedSig;
    TEST_ASSERT(base64UrlDecode(std::string_view(res.tokenJwe).substr(0, dot1), decodedHeader), "Header Base64URL valid");
    TEST_ASSERT(base64UrlDecode(std::string_view(res.tokenJwe).substr(dot1 + 1, dot2 - dot1 - 1), decodedPayload), "Payload Base64URL valid");
    TEST_ASSERT(base64UrlDecode(std::string_view(res.tokenJwe).substr(dot2 + 1), decodedSig), "Signature Base64URL valid");

    // Ensure no trailing NUL bytes leaked from broken base64url padding
    TEST_ASSERT(decodedHeader.find('\0') == std::string::npos, "Decoded JWT header contains no spurious NUL bytes");
    TEST_ASSERT(decodedPayload.find('\0') == std::string::npos, "Decoded JWT payload contains no spurious NUL bytes");
    TEST_ASSERT(decodedHeader.front() == '{' && decodedHeader.back() == '}', "Decoded JWT header is complete JSON object");
    TEST_ASSERT(decodedPayload.front() == '{' && decodedPayload.back() == '}', "Decoded JWT payload is complete JSON object");
    TEST_ASSERT(decodedSig.size() == 64, "Decoded ES256 signature is exactly 64 bytes (no extra zero bytes)");

    // Ensure injected quotes/backslashes/newlines were escaped in JSON claims
    TEST_ASSERT(decodedPayload.find("\"injected\":true") == std::string::npos, "Raw JSON claim injection blocked");
    TEST_ASSERT(decodedPayload.find("\\\"injected\\\":true") != std::string::npos, "Quotes properly JSON-escaped");
    TEST_ASSERT(decodedPayload.find("a\\\\b\\nc") != std::string::npos, "Backslash and newline properly JSON-escaped");

    // Disabled engine check
    engine.setEnabled(false);
    auto disabledRes = engine.requestIntegrityToken("com.example.app", "abc");
    TEST_ASSERT(!disabledRes.success && disabledRes.statusCode == micag::IntegrityStatusCode::CannotBindToService,
                "Disabled engine rejects integrity token cleanly");
    engine.setEnabled(true);

    std::cout << "[TEST] Suite 10: RFC 4648 Base64URL, JSON Escape & Odd-Nonce Regression PASSED.\n";
}

void Test_Aidl_Security_Bounds_And_All_Services() {
    std::cout << "[TEST] Running Suite 11: AIDL Parcel Bounds, Malformed Input & Full Service Dispatch...\n";

    // 1. OOM DoS regression: crafted 4-byte parcel claiming 2GB byte array / string
    std::vector<uint8_t> hugeLenBuf(4);
    const int32_t hugeLen = 0x7FFFFFFF;
    std::memcpy(hugeLenBuf.data(), &hugeLen, sizeof(hugeLen));
    {
        micag::AidlParcel p(hugeLenBuf);
        std::vector<uint8_t> out;
        TEST_ASSERT(!p.readByteArray(out) && out.empty(), "Huge untrusted byte array length rejected before allocation");
    }
    {
        micag::AidlParcel p(hugeLenBuf);
        std::string out;
        TEST_ASSERT(!p.readString(out), "Huge untrusted string length rejected cleanly");
    }
    {
        micag::AidlParcel p(hugeLenBuf);
        std::map<std::string, std::string> out;
        TEST_ASSERT(!p.readStringMap(out), "Huge untrusted map count rejected cleanly");
    }

    // 2. Negative lengths rejected
    std::vector<uint8_t> negLenBuf(4);
    const int32_t negLen = -1;
    std::memcpy(negLenBuf.data(), &negLen, sizeof(negLen));
    {
        micag::AidlParcel p(negLenBuf);
        std::vector<uint8_t> out;
        TEST_ASSERT(!p.readByteArray(out), "Negative byte array length rejected");
    }
    {
        micag::AidlParcel p(negLenBuf);
        std::map<std::string, std::string> out;
        TEST_ASSERT(!p.readStringMap(out), "Negative map count rejected");
    }

    // 3. Position overflow protection
    {
        micag::AidlParcel p(hugeLenBuf);
        p.setPosition(std::numeric_limits<size_t>::max() - 1);
        int32_t v = 0;
        TEST_ASSERT(!p.readInt32(v), "Overflowed readPos_ rejected without wrap-around UB");
    }

    // 4. Non-NUL-terminated string rejected
    {
        std::vector<uint8_t> badStr(8, 'X');
        const int32_t len = 3;
        std::memcpy(badStr.data(), &len, sizeof(len));
        // badStr[4..6] = 'X', badStr[7] = 'X' (not '\0')
        micag::AidlParcel p(badStr);
        std::string s;
        TEST_ASSERT(!p.readString(s), "Missing NUL terminator rejected");
    }

    // 5. All 4 AIDL Services + malformed dispatch
    auto& disp = micag::AidlDispatcher::instance();
    {
        micag::AidlParcel inP, outP;
        TEST_ASSERT(disp.dispatchTransaction("com.google.android.gms.location.internal.IGoogleLocationManagerService", 1, inP, outP),
                    "FusedLocation AIDL transaction succeeded");
        int32_t st = -1;
        double lat = 0, lon = 0, alt = 0;
        float acc = 0;
        int64_t ts = 0;
        std::string prov;
        TEST_ASSERT(outP.readInt32(st) && st == 0, "Location status 0");
        TEST_ASSERT(outP.readDouble(lat) && outP.readDouble(lon) && outP.readDouble(alt) &&
                    outP.readFloat(acc) && outP.readInt64(ts) && outP.readString(prov) && !prov.empty(),
                    "Location parcel unpacked cleanly");
    }
    {
        micag::AidlParcel inP, outP;
        inP.writeString("Unlock Vault");
        TEST_ASSERT(disp.dispatchTransaction("com.google.android.gms.auth.api.identity.ISignInService", 1, inP, outP),
                    "Biometrics AIDL transaction succeeded");
        int32_t ok = 0;
        TEST_ASSERT(outP.readInt32(ok) && ok == 1, "Biometrics authenticated");

        micag::AidlParcel emptyIn, emptyOut;
        TEST_ASSERT(!disp.dispatchTransaction("com.google.android.gms.auth.api.identity.ISignInService", 1, emptyIn, emptyOut),
                    "Malformed Biometrics parcel rejected");
    }
    {
        micag::AidlParcel inP, outP;
        inP.writeString("Signal");
        inP.writeString("New Message");
        inP.writeString("Encrypted payload ready");
        TEST_ASSERT(disp.dispatchTransaction("com.google.android.gms.notifications.INotificationService", 1, inP, outP),
                    "Notifications AIDL transaction succeeded");
        int32_t fwd = 0;
        TEST_ASSERT(outP.readInt32(fwd) && fwd == 1, "Notification forwarded");

        micag::AidlParcel badIn, badOut;
        badIn.writeString("OnlyApp");
        TEST_ASSERT(!disp.dispatchTransaction("com.google.android.gms.notifications.INotificationService", 1, badIn, badOut),
                    "Truncated Notifications parcel rejected");
    }
    {
        micag::MicaIpcPacket badMagic{}, resp{};
        badMagic.header.magic = 0xDEADBEEFu;
        TEST_ASSERT(!disp.unwrapAndDispatch(badMagic, resp), "Bad magic rejected by unwrapAndDispatch");
    }

    std::cout << "[TEST] Suite 11: AIDL Parcel Bounds, Malformed Input & Full Service Dispatch PASSED.\n";
}

void Test_Transport_Security_And_Notification_Concurrency() {
    std::cout << "[TEST] Running Suite 12: Transport Bounds, Invalid IP & Notification Thread Safety...\n";

    auto& transport = micag::MicaTransport::instance();
    transport.setPacketHandler([](const micag::MicaIpcPacket& inPkt, micag::MicaIpcPacket& outPkt) -> bool {
        return micag::AidlDispatcher::instance().unwrapAndDispatch(inPkt, outPkt);
    });
    TEST_ASSERT(transport.startServer(0), "Ephemeral transport started");
    const uint16_t port = transport.activePort();

    // 1. Invalid IP string rejected cleanly (never silently connects to 0.0.0.0)
    micag::MicaIpcPacket req{}, resp{};
    TEST_ASSERT(!transport.sendRequest("not-a-valid-ip", port, req, resp, 500), "Invalid IP rejected cleanly");

    // 2. Oversized payload rejected client-side before allocation/wire write
    micag::MicaIpcPacket hugePkt{};
    hugePkt.payload.resize(micag::MICAIPC_MAX_PAYLOAD_SIZE + 1, 0);
    TEST_ASSERT(!transport.sendRequest("127.0.0.1", port, hugePkt, resp, 500), "Oversized client payload rejected");

    // 3. Invalid magic rejected server-side without crashing, server stays healthy
    micag::MicaIpcPacket badMagic{};
    badMagic.header.magic = 0xBAD0F00Du;
    TEST_ASSERT(!transport.sendRequest("127.0.0.1", port, badMagic, resp, 500), "Bad magic frame rejected by server");

    // Confirm server still responds cleanly to a valid request afterwards
    micag::AidlParcel locIn;
    auto validReq = micag::AidlDispatcher::instance().wrapTransaction(
        micag::MicaIpcServiceId::FusedLocation, 1,
        "com.google.android.gms.location.internal.IGoogleLocationManagerService", locIn);
    TEST_ASSERT(transport.sendRequest("127.0.0.1", port, validReq, resp, 2000), "Server recovered cleanly after bad frame");

    transport.stopServer();
    TEST_ASSERT(!transport.isServerRunning(), "Server stopped cleanly");

    // 4. Concurrent NotificationService write/read stress (verifies notifMutex_ guard)
    auto& notifSvc = micag::NotificationService::instance();
    std::thread writer([&]() {
        for (int i = 0; i < 150; ++i) {
            notifSvc.forwardNotification("App", "Title", "Body #" + std::to_string(i));
        }
    });
    for (int i = 0; i < 150; ++i) {
        auto snap = notifSvc.history();
        TEST_ASSERT(snap.size() <= 100, "Notification history bounded to 100 entries");
    }
    writer.join();
    TEST_ASSERT(notifSvc.history().size() == 100, "Notification ring buffer retained latest 100 notifications");

    std::cout << "[TEST] Suite 12: Transport Bounds, Invalid IP & Notification Thread Safety PASSED.\n";
}

void Test_Wave9_MicaIPC_MultiProducerConsumer_Stress() {
    std::cout << "[TEST] Running Suite 13: Wave-9 Multi-Threaded Ring-Buffer Producer/Consumer & Shutdown Stress...\n";

    micag::MicaIpcChannel ch;
    // Small 1KB ring forces frequent wrap-around and backpressure across multiple threads
    TEST_ASSERT(ch.initializeSharedMemory(1024), "1KB ring initialized for multi-producer/consumer stress");

    constexpr uint32_t kProducers = 4;
    constexpr uint32_t kConsumers = 4;
    constexpr uint32_t kMsgsPerProducer = 250;
    constexpr uint32_t kTotalExpected = kProducers * kMsgsPerProducer;

    std::atomic<uint32_t> consumedCount{0};
    std::atomic<bool> integrityError{false};
    std::atomic<uint64_t> sentChecksumXor{0};
    std::atomic<uint64_t> recvChecksumXor{0};

    std::vector<std::thread> consumers;
    consumers.reserve(kConsumers);
    for (uint32_t c = 0; c < kConsumers; ++c) {
        consumers.emplace_back([&]() {
            while (consumedCount.load(std::memory_order_acquire) < kTotalExpected) {
                micag::MicaIpcPacket pkt;
                if (ch.receivePacket(pkt, 20)) {
                    const uint32_t calc = micag::MicaIpcChannel::computeChecksum(pkt.payload);
                    if (calc != pkt.header.checksumSha256Partial || pkt.header.payloadSize != pkt.payload.size()) {
                        integrityError.store(true, std::memory_order_release);
                    }
                    const uint64_t tag = (static_cast<uint64_t>(pkt.header.commandId) << 32) ^ calc;
                    recvChecksumXor.fetch_xor(tag, std::memory_order_relaxed);
                    consumedCount.fetch_add(1, std::memory_order_release);
                }
            }
        });
    }

    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (uint32_t p = 0; p < kProducers; ++p) {
        producers.emplace_back([&, p]() {
            for (uint32_t i = 0; i < kMsgsPerProducer; ++i) {
                const uint32_t cmd = (p << 16) | i;
                const size_t payloadLen = static_cast<size_t>((p * 19 + i * 7) % 180);
                std::vector<uint8_t> data(payloadLen);
                for (size_t k = 0; k < payloadLen; ++k) {
                    data[k] = static_cast<uint8_t>((cmd + k * 13) & 0xFFu);
                }
                const uint64_t tag = (static_cast<uint64_t>(cmd) << 32) ^ micag::MicaIpcChannel::computeChecksum(data);
                sentChecksumXor.fetch_xor(tag, std::memory_order_relaxed);

                while (!ch.sendPacket(micag::MicaIpcServiceId::PlayIntegrity, cmd, data)) {
                    std::this_thread::yield();
                }
            }
        });
    }

    for (auto& t : producers) t.join();
    for (auto& t : consumers) t.join();

    TEST_ASSERT(!integrityError.load(), "Zero checksum or framing corruption under 4P/4C ring wrap-around");
    TEST_ASSERT(consumedCount.load() == kTotalExpected, "Every single produced packet consumed exactly once");
    TEST_ASSERT(sentChecksumXor.load() == recvChecksumXor.load(), "Multiset XOR digest matches between producers and consumers");

    // Verify oversized payload > MICAIPC_MAX_PAYLOAD_SIZE rejected cleanly
    std::vector<uint8_t> oversized(micag::MICAIPC_MAX_PAYLOAD_SIZE + 1, 0x5Au);
    TEST_ASSERT(!ch.sendPacket(micag::MicaIpcServiceId::SystemControl, 1, oversized), "Oversized IPC payload rejected");

    // Verify shutdown immediately wakes a consumer blocked in receivePacket with a long timeout
    std::atomic<bool> wakeDone{false};
    const auto t0 = std::chrono::steady_clock::now();
    std::thread blockedConsumer([&]() {
        micag::MicaIpcPacket pkt;
        bool ok = ch.receivePacket(pkt, 5000);
        TEST_ASSERT(!ok, "Blocked consumer must return false upon channel shutdown");
        wakeDone.store(true, std::memory_order_release);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    ch.shutdown();
    blockedConsumer.join();
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    TEST_ASSERT(wakeDone.load() && elapsedMs < 2000, "Shutdown must wake blocked consumer promptly via condition_variable");

    std::cout << "[TEST] Suite 13: Wave-9 Multi-Threaded Ring-Buffer Stress PASSED (" << kTotalExpected << " packets verified).\n";
}

void Test_Wave9_Aidl_Parcel_Fuzz() {
    std::cout << "[TEST] Running Suite 14: Wave-9 Malformed/Truncated/Oversized AIDL Parcel Fuzz Suite...\n";

    // 1. Verify cursor rollback on failed reads (readString, readByteArray, readStringMap, enforceInterface)
    {
        micag::AidlParcel valid;
        valid.writeInt32(42);
        valid.writeInt32(99999); // Lying length for subsequent string/byteArray/map

        {
            micag::AidlParcel p(valid.data());
            int32_t v = 0;
            TEST_ASSERT(p.readInt32(v) && v == 42, "Initial int32 read");
            const size_t posBefore = p.position();
            std::string s = "stale";
            TEST_ASSERT(!p.readString(s) && s.empty(), "Truncated string rejected and output cleared");
            TEST_ASSERT(p.position() == posBefore, "readString failure must roll back readPos_");

            std::vector<uint8_t> b = {1, 2, 3};
            TEST_ASSERT(!p.readByteArray(b) && b.empty(), "Truncated byte array rejected and output cleared");
            TEST_ASSERT(p.position() == posBefore, "readByteArray failure must roll back readPos_");

            std::map<std::string, std::string> m = {{"k", "v"}};
            TEST_ASSERT(!p.readStringMap(m) && m.empty(), "Truncated map rejected and output cleared");
            TEST_ASSERT(p.position() == posBefore, "readStringMap failure must roll back readPos_");
        }
        {
            micag::AidlParcel ifaceParcel;
            ifaceParcel.writeInterfaceToken("com.example.actual");
            micag::AidlParcel r(ifaceParcel.data());
            TEST_ASSERT(!r.enforceInterface("com.example.expected"), "Wrong interface token rejected");
            TEST_ASSERT(r.position() == 0, "Failed enforceInterface rolls back readPos_");
            TEST_ASSERT(r.enforceInterface("com.example.actual"), "Subsequent enforceInterface succeeds after rollback");
        }
    }

    // 2. Mismatched header payloadSize & corrupted checksum rejected by AidlDispatcher::unwrapAndDispatch
    {
        auto& disp = micag::AidlDispatcher::instance();
        micag::AidlParcel locIn;
        auto pkt = disp.wrapTransaction(
            micag::MicaIpcServiceId::FusedLocation, 1,
            "com.google.android.gms.location.internal.IGoogleLocationManagerService", locIn);
        TEST_ASSERT(pkt.header.checksumSha256Partial == micag::MicaIpcChannel::computeChecksum(pkt.payload),
                    "wrapTransaction populates valid checksum");

        micag::MicaIpcPacket out;
        auto badSizePkt = pkt;
        badSizePkt.header.payloadSize += 4;
        TEST_ASSERT(!disp.unwrapAndDispatch(badSizePkt, out), "Mismatched header.payloadSize rejected");

        auto badCsumPkt = pkt;
        badCsumPkt.header.checksumSha256Partial ^= 0x00FF00FFu;
        TEST_ASSERT(!disp.unwrapAndDispatch(badCsumPkt, out), "Corrupted payload checksum rejected");

        // Truncated valid wire parcel at every possible byte prefix
        for (size_t cut = 0; cut < pkt.payload.size(); ++cut) {
            micag::MicaIpcPacket truncPkt = pkt;
            truncPkt.payload.resize(cut);
            truncPkt.header.payloadSize = static_cast<uint32_t>(cut);
            truncPkt.header.checksumSha256Partial = micag::MicaIpcChannel::computeChecksum(truncPkt.payload);
            (void)disp.unwrapAndDispatch(truncPkt, out);
        }
    }

    // 3. Deterministic 512-buffer AIDL parcel & dispatcher fuzzing
    std::mt19937 rng(0xA1D1F022u);
    auto& disp = micag::AidlDispatcher::instance();
    const std::vector<std::string> ifaces = {
        "com.google.android.gms.integrity.IIntegrityService",
        "com.google.android.gms.location.internal.IGoogleLocationManagerService",
        "com.google.android.gms.auth.api.identity.ISignInService",
        "com.google.android.gms.notifications.INotificationService",
        "com.evil.UnknownInterface",
        ""
    };
    for (int iter = 0; iter < 512; ++iter) {
        const size_t len = static_cast<size_t>(rng() % 512u);
        std::vector<uint8_t> raw(len);
        for (size_t i = 0; i < len; ++i) {
            raw[i] = static_cast<uint8_t>(rng() & 0xFFu);
        }
        // Inject boundary int32 headers (INT32_MIN, -1, INT32_MAX, 0) on every 4th iteration
        if (len >= 4 && (iter % 4 == 0)) {
            static constexpr int32_t kEdgeVals[4] = {
                std::numeric_limits<int32_t>::min(), -1, std::numeric_limits<int32_t>::max(), 0
            };
            int32_t edge = kEdgeVals[(iter / 4) % 4];
            std::memcpy(raw.data(), &edge, sizeof(edge));
        }

        micag::AidlParcel p(raw);
        int32_t i32 = 0;
        int64_t i64 = 0;
        float fl = 0.0f;
        double dbl = 0.0;
        std::string s;
        std::vector<uint8_t> ba;
        std::map<std::string, std::string> mp;
        (void)p.readInt32(i32);
        (void)p.readInt64(i64);
        (void)p.readFloat(fl);
        (void)p.readDouble(dbl);
        p.setPosition(0);
        (void)p.readString(s);
        p.setPosition(0);
        (void)p.readByteArray(ba);
        p.setPosition(0);
        (void)p.readStringMap(mp);

        micag::AidlParcel inP(raw), outP;
        (void)disp.dispatchTransaction(ifaces[static_cast<size_t>(iter) % ifaces.size()], static_cast<uint32_t>(iter % 3), inP, outP);

        micag::MicaIpcPacket wirePkt{};
        wirePkt.header.magic = micag::MICAIPC_MAGIC;
        wirePkt.header.version = micag::MICAIPC_VERSION;
        wirePkt.header.commandId = static_cast<uint32_t>(iter % 3);
        wirePkt.payload = raw;
        wirePkt.header.payloadSize = static_cast<uint32_t>(raw.size());
        wirePkt.header.checksumSha256Partial = micag::MicaIpcChannel::computeChecksum(raw);
        micag::MicaIpcPacket outPkt{};
        (void)disp.unwrapAndDispatch(wirePkt, outPkt);
    }

    std::cout << "[TEST] Suite 14: Wave-9 AIDL Parcel Fuzz Suite PASSED (512 fuzz parcels + rollback verified).\n";
}

void Test_Wave9_Jwt_Base64Url_And_Injection_Fuzz() {
    std::cout << "[TEST] Running Suite 15: Wave-9 Corrupt/Padding/Non-Canonical/Injection JWT Base64URL Fuzz Suite...\n";

    auto& engine = micag::IntegrityEngine::instance();

    // 1. Strict Base64URL rejection cases
    std::string decoded;
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("A", decoded), "Length mod 4 == 1 rejected");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("AA==", decoded), "Padding '=' rejected in strict Base64URL");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("ab+c", decoded), "Standard Base64 '+' rejected");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("ab/c", decoded), "Standard Base64 '/' rejected");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("ab c", decoded), "Whitespace rejected");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("AB", decoded), "Non-canonical non-zero 4-bit tail rejected");
    TEST_ASSERT(!micag::IntegrityEngine::base64UrlDecode("AAB", decoded), "Non-canonical non-zero 2-bit tail rejected");
    TEST_ASSERT(micag::IntegrityEngine::base64UrlDecode("AA", decoded) && decoded.size() == 1 && decoded[0] == '\0',
                "Canonical 2-char Base64URL decoded accurately");

    // 2. Strict compact JWT structural verification rejection cases
    std::string hdrJson, payJson;
    const std::vector<std::string> invalidJwts = {
        "",
        "...",
        "eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfQ",             // Missing 3rd segment
        "eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfQ.",            // Empty signature
        "eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfQ.AAAA.extra",  // 4 segments
        ".eyJhIjoxfQ.AAAA",                            // Empty header
        "eyJhbGciOiJFUzI1NiJ9..AAAA",                  // Empty payload
        "eyJhbGciOiJFUzI1NiJ9==.eyJhIjoxfQ==.AAAA",    // Padded segments
        "bm90X2pzb24.eyJhIjoxfQ.AAAA",                 // Non-JSON header ("not_json")
        "eyJhbGciOiJFUzI1NiJ9.WyJhcnJheSJd.AAAA",      // JSON array payload (not object)
        "eyJhbGciOiJFUzI1NiJ9.eyJ1bmNsb3NlZCI6MX0=.AA",// Padded payload
        "eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfX0.AAAA",       // Unbalanced extra '}'
        "eyJhbGciOiJFUzI1NiJ9.eyJhIjogImJyb2tlbiJ9e30.AAAA" // Trailing JSON after object
    };
    for (size_t idx = 0; idx < invalidJwts.size(); ++idx) {
        TEST_ASSERT(!micag::IntegrityEngine::verifyCompactJwtStructure(invalidJwts[idx], &hdrJson, &payJson),
                    "Malformed JWT #" + std::to_string(idx) + " must be rejected");
    }

    // 3. Adversarial JSON claim injection corpus: every synthesized JWT must pass strict verifyCompactJwtStructure
    std::string allControls;
    for (int c = 0; c < 32; ++c) allControls.push_back(static_cast<char>(c));
    const std::vector<std::string> injectionPackages = {
        allControls,
        "\"}}],\"admin\":true,\"x\":\"",
        "\\\\\\\"\\u0000\\n\\r\\t\b\f",
        std::string("pkg\0hidden", 10),
        std::string(2048, '"')
    };
    for (const auto& pkg : injectionPackages) {
        auto res = engine.requestIntegrityToken(pkg, "fuzz_nonce_99");
        TEST_ASSERT(res.success, "Integrity token synthesized for adversarial package");
        TEST_ASSERT(micag::IntegrityEngine::verifyCompactJwtStructure(res.tokenJwe, &hdrJson, &payJson),
                    "Synthesized JWT for hostile package must pass strict RFC 7519 + RFC 8259 validation");
        TEST_ASSERT(payJson.find("\"admin\":true") == std::string::npos, "Injected raw claim absent");
    }

    // 4. Deterministic 256-case mutated JWT token fuzzing
    auto baselineRes = engine.requestIntegrityToken("org.micant.fuzz", "nonce_seed");
    TEST_ASSERT(micag::IntegrityEngine::verifyCompactJwtStructure(baselineRes.tokenJwe, &hdrJson, &payJson),
                "Baseline synthesized JWT passes verification");

    std::mt19937 rng(0x707F0221u);
    for (int iter = 0; iter < 256; ++iter) {
        std::string mutated = baselineRes.tokenJwe;
        const int mode = iter % 4;
        if (mode == 0 && !mutated.empty()) {
            mutated.resize(static_cast<size_t>(rng() % mutated.size()));
        } else if (mode == 1 && !mutated.empty()) {
            const size_t pos = static_cast<size_t>(rng() % mutated.size());
            mutated[pos] = static_cast<char>(rng() & 0xFFu);
        } else if (mode == 2) {
            mutated.push_back('=');
        } else {
            mutated.insert(mutated.begin() + static_cast<std::ptrdiff_t>(rng() % (mutated.size() + 1)), '.');
        }
        (void)micag::IntegrityEngine::verifyCompactJwtStructure(mutated, &hdrJson, &payJson);
    }

    std::cout << "[TEST] Suite 15: Wave-9 JWT Base64URL & Injection Fuzz Suite PASSED.\n";
}

void Test_Wave9_Transport_Boundary_And_Disconnect_Stress() {
    std::cout << "[TEST] Running Suite 16: Wave-9 Transport Boundary, Disconnect & Concurrent Client Stress...\n";

    micag::MicaTransport transport;
    transport.setPacketHandler([](const micag::MicaIpcPacket& inPkt, micag::MicaIpcPacket& outPkt) -> bool {
        return micag::AidlDispatcher::instance().unwrapAndDispatch(inPkt, outPkt);
    });

    TEST_ASSERT(transport.startServer(0), "Isolated transport server started on ephemeral port");
    const uint16_t port = transport.activePort();
    TEST_ASSERT(port != 0, "Ephemeral port non-zero");

    // 1. Port 0 and timeoutMs=0 boundary checks (timeoutMs=0 must be clamped and NOT hang)
    micag::MicaIpcPacket req{}, resp{};
    TEST_ASSERT(!transport.sendRequest("127.0.0.1", 0, req, resp, 50), "Port 0 rejected cleanly");

    // 2. Bad checksum frame and handler-rejected frame must both fail cleanly on client side
    {
        micag::AidlParcel locIn;
        auto badCsumReq = micag::AidlDispatcher::instance().wrapTransaction(
            micag::MicaIpcServiceId::FusedLocation, 1,
            "com.google.android.gms.location.internal.IGoogleLocationManagerService", locIn);
        badCsumReq.header.checksumSha256Partial ^= 0x12345678u;
        TEST_ASSERT(!transport.sendRequest("127.0.0.1", port, badCsumReq, resp, 500),
                    "Corrupted wire checksum rejected by transport server");

        // Valid wire header + checksum, but unknown AIDL interface -> handler returns false -> server closes without fake success
        auto unknownIfaceReq = micag::AidlDispatcher::instance().wrapTransaction(
            micag::MicaIpcServiceId::SystemControl, 99, "com.invalid.NoSuchService", locIn);
        TEST_ASSERT(!transport.sendRequest("127.0.0.1", port, unknownIfaceReq, resp, 500),
                    "Handler rejection must not synthesize fake empty success response");
    }

    // 3. Raw TCP abrupt disconnect / truncated header / oversized payloadSize / half-sent payload fuzzing
    auto sendRawBytesAndClose = [&](const std::vector<uint8_t>& rawBytes) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
#if defined(_WIN32)
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return;
        if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && !rawBytes.empty()) {
            send(s, reinterpret_cast<const char*>(rawBytes.data()), static_cast<int>(rawBytes.size()), 0);
        }
        closesocket(s);
#else
        int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s < 0) return;
        if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && !rawBytes.empty()) {
            (void)send(s, rawBytes.data(), rawBytes.size(), MSG_NOSIGNAL);
        }
        close(s);
#endif
    };

    // Immediate connect + close (0 bytes)
    sendRawBytesAndClose({});
    // Truncated 10-byte partial header
    sendRawBytesAndClose({0x31, 0x43, 0x49, 0x4D, 0x00, 0x01, 0x01, 0x00, 0x01, 0x00});
    // Header claiming 0xFFFFFFFF payloadSize (DoS attempt)
    {
        micag::MicaIpcHeader dosHdr{};
        dosHdr.magic = micag::MICAIPC_MAGIC;
        dosHdr.version = micag::MICAIPC_VERSION;
        dosHdr.payloadSize = 0xFFFFFFFFu;
        std::vector<uint8_t> raw(sizeof(dosHdr));
        std::memcpy(raw.data(), &dosHdr, sizeof(dosHdr));
        sendRawBytesAndClose(raw);
    }
    // Header claiming 1024-byte payload, client only sends 16 bytes then abruptly disconnects
    {
        micag::MicaIpcHeader halfHdr{};
        halfHdr.magic = micag::MICAIPC_MAGIC;
        halfHdr.version = micag::MICAIPC_VERSION;
        halfHdr.payloadSize = 1024u;
        std::vector<uint8_t> raw(sizeof(halfHdr) + 16, 0xAAu);
        std::memcpy(raw.data(), &halfHdr, sizeof(halfHdr));
        sendRawBytesAndClose(raw);
    }

    // 4. Concurrent valid + malformed clients hitting server simultaneously
    std::atomic<int> validSuccesses{0};
    constexpr int kClientThreads = 4;
    constexpr int kReqsPerThread = 10;
    std::vector<std::thread> clients;
    clients.reserve(kClientThreads);
    for (int t = 0; t < kClientThreads; ++t) {
        clients.emplace_back([&, t]() {
            for (int i = 0; i < kReqsPerThread; ++i) {
                if (t == 0 && (i % 2 == 0)) {
                    sendRawBytesAndClose({0xDE, 0xAD, 0xBE, 0xEF});
                } else {
                    micag::AidlParcel locIn;
                    auto vReq = micag::AidlDispatcher::instance().wrapTransaction(
                        micag::MicaIpcServiceId::FusedLocation, 1,
                        "com.google.android.gms.location.internal.IGoogleLocationManagerService", locIn);
                    micag::MicaIpcPacket vResp;
                    if (transport.sendRequest("127.0.0.1", port, vReq, vResp, 2000)) {
                        validSuccesses.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
        });
    }
    for (auto& c : clients) c.join();
    TEST_ASSERT(validSuccesses.load() == (kClientThreads * kReqsPerThread - kReqsPerThread / 2),
                "All valid concurrent transport requests succeeded despite concurrent disconnect fuzzing");

    // 5. Verify stopServer() terminates rapidly even if a half-open slow client stays connected!
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
#if defined(_WIN32)
    SOCKET slowSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bool slowConnected = (slowSock != INVALID_SOCKET) &&
        (connect(slowSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    if (slowConnected) {
        const char oneByte = 0x4D;
        send(slowSock, &oneByte, 1, 0);
    }
#else
    int slowSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bool slowConnected = (slowSock >= 0) &&
        (connect(slowSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    if (slowConnected) {
        const char oneByte = 0x4D;
        (void)send(slowSock, &oneByte, 1, MSG_NOSIGNAL);
    }
#endif
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const auto stopStart = std::chrono::steady_clock::now();
    transport.stopServer();
    const auto stopElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - stopStart).count();
#if defined(_WIN32)
    if (slowSock != INVALID_SOCKET) closesocket(slowSock);
#else
    if (slowSock >= 0) close(slowSock);
#endif
    TEST_ASSERT(!transport.isServerRunning(), "Server stopped cleanly with active slow-loris client");
    TEST_ASSERT(stopElapsedMs < 1000, "Cancelable read prevented slow-loris client from stalling stopServer()");

    std::cout << "[TEST] Suite 16: Wave-9 Transport Boundary & Disconnect Stress PASSED (stopServer=" << stopElapsedMs << "ms).\n";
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
    Test_Hardware_TBS_Silicon_Driver();
    Test_Aidl_Parcel_And_Dispatcher();
    Test_Hypervisor_Transport_Loopback();
    Test_MicaIPC_Hardening_And_Concurrency();
    Test_Jwt_Base64Url_And_Json_Escape_Hardening();
    Test_Aidl_Security_Bounds_And_All_Services();
    Test_Transport_Security_And_Notification_Concurrency();
    Test_Wave9_MicaIPC_MultiProducerConsumer_Stress();
    Test_Wave9_Aidl_Parcel_Fuzz();
    Test_Wave9_Jwt_Base64Url_And_Injection_Fuzz();
    Test_Wave9_Transport_Boundary_And_Disconnect_Stress();

    std::cout << "\n===============================================================================\n";
    std::cout << "ALL 16 MICAG SUBSYSTEM VERIFICATION SUITES PASSED (100% SUCCESS)\n";
    std::cout << "===============================================================================\n";
    return 0;
}
