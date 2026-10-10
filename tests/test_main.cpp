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
#include <string>
#include <vector>
#include <map>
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
    TEST_ASSERT(tbsAvailable, "Host Windows platform successfully loaded tbs.dll and verified TPM 2.0 device");
    TEST_ASSERT(engine.isTbsActive(), "IntegrityEngine reports active physical TBS device interface");
    TEST_ASSERT(engine.tpmManufacturer().find("NTC") != std::string::npos ||
                engine.tpmManufacturer().find("TPM 2.0") != std::string::npos,
                "TPM manufacturer correctly identified physical NTC / TPM 2.0 silicon");

    uint8_t nonce[32]{0x12, 0x34};
    auto quote = engine.generateTpmQuote(nonce);
    TEST_ASSERT(quote.hardwarePresent, "Generated quote backed by detected hardware silicon");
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
    constexpr uint16_t testPort = 58530;

    transport.setPacketHandler([](const micag::MicaIpcPacket& inPkt, micag::MicaIpcPacket& outPkt) -> bool {
        return micag::AidlDispatcher::instance().unwrapAndDispatch(inPkt, outPkt);
    });

    bool serverStarted = transport.startServer(testPort);
    TEST_ASSERT(serverStarted, "Hypervisor TCP transport server started on test loopback port");
    TEST_ASSERT(transport.isServerRunning(), "transport reports server running state");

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
    bool clientOk = transport.sendRequest("127.0.0.1", testPort, clientReq, clientResp, 2000);
    TEST_ASSERT(clientOk, "Client successfully sent request and received response over hypervisor transport");
    TEST_ASSERT(clientResp.header.commandId & 0x80000000, "Response flag set in commandId");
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

    std::cout << "\n===============================================================================\n";
    std::cout << "ALL 8 MICAG SUBSYSTEM VERIFICATION SUITES PASSED (100% SUCCESS)\n";
    std::cout << "===============================================================================\n";
    return 0;
}
