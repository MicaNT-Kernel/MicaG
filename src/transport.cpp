// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/transport.cpp)
//
// Hypervisor Transport Bridge Implementation (Winsock TCP / VSOCK Loopback)
// Standard: ISO C++23 | Zero Bloat | Non-Blocking Socket Server
// ============================================================================

#include "micag/transport.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
using SOCKET = int;
#endif

namespace micag {

namespace {

inline constexpr uintptr_t kInvalidSocketHandle = static_cast<uintptr_t>(~0ULL);
inline constexpr size_t kIoChunkSize = 65536;
inline constexpr uint32_t kServerClientIoTimeoutMs = 2000;

void closeSocket(SOCKET sock) noexcept {
    if (sock == INVALID_SOCKET) return;
#if defined(_WIN32)
    closesocket(sock);
#else
    close(sock);
#endif
}

void setSocketTimeouts(SOCKET sock, uint32_t timeoutMs) noexcept {
    // Clamp to >= 1ms because 0 means infinite blocking wait in both Winsock and POSIX!
    const uint32_t clampedMs = std::max<uint32_t>(timeoutMs, 1u);
#if defined(_WIN32)
    DWORD tv = clampedMs;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(clampedMs / 1000);
    tv.tv_usec = static_cast<suseconds_t>((clampedMs % 1000) * 1000);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool waitSocketReady(SOCKET sock, bool forWrite, uint32_t waitMs) noexcept {
#if defined(_WIN32)
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sock, &fds);
    timeval tv{};
    tv.tv_sec = static_cast<long>(waitMs / 1000);
    tv.tv_usec = static_cast<long>((waitMs % 1000) * 1000);
    int sel = forWrite
        ? select(0, nullptr, &fds, nullptr, &tv)
        : select(0, &fds, nullptr, nullptr, &tv);
    return sel > 0;
#else
    pollfd pfd{};
    pfd.fd = sock;
    pfd.events = forWrite ? POLLOUT : POLLIN;
    int sel = poll(&pfd, 1, static_cast<int>(waitMs));
    return sel > 0 && ((pfd.revents & (forWrite ? POLLOUT : POLLIN)) != 0 || (pfd.revents & (POLLHUP | POLLERR)) != 0);
#endif
}

bool readAllCancelable(SOCKET sock, uint8_t* buffer, size_t totalBytes, const std::atomic<bool>& isRunning, uint32_t maxTimeoutMs) {
    size_t received = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<uint32_t>(maxTimeoutMs, 1u));
    while (received < totalBytes) {
        if (!isRunning.load(std::memory_order_acquire)) return false;
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const auto remMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const uint32_t sliceMs = static_cast<uint32_t>(std::min<int64_t>(std::max<int64_t>(remMs, 1), 25));
        if (!waitSocketReady(sock, false, sliceMs)) {
            continue;
        }
        const size_t chunk = std::min(totalBytes - received, kIoChunkSize);
#if defined(_WIN32)
        int n = recv(sock, reinterpret_cast<char*>(buffer + received), static_cast<int>(chunk), 0);
        if (n <= 0) return false;
        received += static_cast<size_t>(n);
#else
        ssize_t n = recv(sock, reinterpret_cast<char*>(buffer + received), chunk, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        received += static_cast<size_t>(n);
#endif
    }
    return true;
}

bool ensureWinsock() {
#if defined(_WIN32)
    static const bool s_wsaInit = []() {
        WSADATA wsaData{};
        return WSAStartup(MAKEWORD(2, 2), &wsaData) == 0;
    }();
    return s_wsaInit;
#else
    return true;
#endif
}

bool readAll(SOCKET sock, uint8_t* buffer, size_t totalBytes) {
    size_t received = 0;
    while (received < totalBytes) {
        const size_t chunk = std::min(totalBytes - received, kIoChunkSize);
#if defined(_WIN32)
        int n = recv(sock, reinterpret_cast<char*>(buffer + received), static_cast<int>(chunk), 0);
        if (n <= 0) return false;
        received += static_cast<size_t>(n);
#else
        ssize_t n = recv(sock, reinterpret_cast<char*>(buffer + received), chunk, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        received += static_cast<size_t>(n);
#endif
    }
    return true;
}

bool writeAll(SOCKET sock, const uint8_t* buffer, size_t totalBytes) {
    size_t sent = 0;
#if defined(MSG_NOSIGNAL)
    constexpr int sendFlags = MSG_NOSIGNAL;
#else
    constexpr int sendFlags = 0;
#endif
    while (sent < totalBytes) {
        const size_t chunk = std::min(totalBytes - sent, kIoChunkSize);
#if defined(_WIN32)
        int n = send(sock, reinterpret_cast<const char*>(buffer + sent), static_cast<int>(chunk), sendFlags);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
#else
        ssize_t n = send(sock, reinterpret_cast<const char*>(buffer + sent), chunk, sendFlags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
#endif
    }
    return true;
}

} // namespace

MicaTransport& MicaTransport::instance() {
    static MicaTransport s_inst;
    return s_inst;
}

MicaTransport::MicaTransport() {
    ensureWinsock();
}

MicaTransport::~MicaTransport() {
    stopServer();
}

bool MicaTransport::startServer(uint16_t port) {
    std::lock_guard lock(transportMutex_);
    if (isRunning_.load(std::memory_order_acquire)) return true;

    if (!ensureWinsock()) {
        return false;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        return false;
    }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // 127.0.0.1 loopback
    serverAddr.sin_port = htons(port);

    if (bind(sock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) == SOCKET_ERROR) {
        closeSocket(sock);
        return false;
    }

    if (listen(sock, 16) == SOCKET_ERROR) {
        closeSocket(sock);
        return false;
    }

    // Resolve actual bound port (supports ephemeral port 0)
    sockaddr_in boundAddr{};
#if defined(_WIN32)
    int boundLen = sizeof(boundAddr);
#else
    socklen_t boundLen = sizeof(boundAddr);
#endif
    if (getsockname(sock, reinterpret_cast<sockaddr*>(&boundAddr), &boundLen) == 0) {
        activePort_.store(ntohs(boundAddr.sin_port), std::memory_order_release);
    } else {
        activePort_.store(port, std::memory_order_release);
    }

    listenSocket_ = static_cast<uintptr_t>(sock);
    isRunning_.store(true, std::memory_order_release);

    serverThread_ = std::thread(&MicaTransport::serverLoop, this, listenSocket_);
    return true;
}

void MicaTransport::stopServer() {
    std::lock_guard lock(transportMutex_);
    if (!isRunning_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }

    // Join server thread BEFORE closing the listen descriptor to avoid POSIX fd-reuse races
    if (serverThread_.joinable()) {
        serverThread_.join();
    }

    if (listenSocket_ != kInvalidSocketHandle) {
        closeSocket(static_cast<SOCKET>(listenSocket_));
        listenSocket_ = kInvalidSocketHandle;
    }
}

void MicaTransport::serverLoop(uintptr_t listenSock) {
    SOCKET lSock = static_cast<SOCKET>(listenSock);

    while (isRunning_.load(std::memory_order_acquire)) {
#if defined(_WIN32)
        fd_set readFds;
        FD_ZERO(&readFds);
        FD_SET(lSock, &readFds);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 25000; // 25ms poll interval

        int sel = select(0, &readFds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;
#else
        pollfd pfd{};
        pfd.fd = lSock;
        pfd.events = POLLIN;
        int sel = poll(&pfd, 1, 25); // 25ms poll interval, immune to FD_SETSIZE limits
        if (sel <= 0 || (pfd.revents & POLLIN) == 0) continue;
#endif

        if (!isRunning_.load(std::memory_order_acquire)) {
            break;
        }

        sockaddr_in clientAddr{};
#if defined(_WIN32)
        int clientLen = sizeof(clientAddr);
#else
        socklen_t clientLen = sizeof(clientAddr);
#endif
        SOCKET cSock = accept(lSock, reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
        if (cSock == INVALID_SOCKET) continue;

        setSocketTimeouts(cSock, kServerClientIoTimeoutMs);

        // Read incoming frame with strict magic, version, checksum, and bounded payload size validation
        MicaIpcHeader hdr{};
        if (readAllCancelable(cSock, reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr), isRunning_, kServerClientIoTimeoutMs)) {
            if (hdr.magic == MICAIPC_MAGIC &&
                hdr.version == MICAIPC_VERSION &&
                hdr.payloadSize <= MICAIPC_MAX_PAYLOAD_SIZE) {
                MicaIpcPacket inPkt;
                inPkt.header = hdr;
                inPkt.payload.resize(hdr.payloadSize);

                bool readPayloadOk = true;
                if (hdr.payloadSize > 0) {
                    readPayloadOk = readAllCancelable(cSock, inPkt.payload.data(), hdr.payloadSize, isRunning_, kServerClientIoTimeoutMs);
                }

                const bool checksumOk = readPayloadOk &&
                    (hdr.checksumSha256Partial == 0 ||
                     MicaIpcChannel::computeChecksum(inPkt.payload) == hdr.checksumSha256Partial);

                if (checksumOk) {
                    MicaIpcPacket outPkt{};
                    outPkt.header = hdr;
                    outPkt.header.commandId |= 0x80000000u; // Response flag

                    PacketHandler handlerCopy;
                    {
                        std::lock_guard lock(handlerMutex_);
                        handlerCopy = packetHandler_;
                    }
                    bool handlerOk = true;
                    if (handlerCopy) {
                        handlerOk = handlerCopy(inPkt, outPkt);
                    }

                    if (handlerOk && outPkt.payload.size() <= MICAIPC_MAX_PAYLOAD_SIZE) {
                        outPkt.header.magic = MICAIPC_MAGIC;
                        outPkt.header.version = MICAIPC_VERSION;
                        outPkt.header.payloadSize = static_cast<uint32_t>(outPkt.payload.size());
                        outPkt.header.checksumSha256Partial = MicaIpcChannel::computeChecksum(outPkt.payload);
                        bool writeOk = writeAll(cSock, reinterpret_cast<const uint8_t*>(&outPkt.header), sizeof(outPkt.header));
                        if (writeOk && !outPkt.payload.empty()) {
                            writeOk = writeAll(cSock, outPkt.payload.data(), outPkt.payload.size());
                        }
                        if (writeOk) {
                            totalRequestsServiced_.fetch_add(1, std::memory_order_release);
                        }
                    }
                }
            }
        }

        closeSocket(cSock);
    }
}

bool MicaTransport::sendRequest(const std::string& hostIp, uint16_t port, const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt, uint32_t timeoutMs) {
    if (!ensureWinsock()) return false;
    if (port == 0) return false;
    if (inPkt.payload.size() > MICAIPC_MAX_PAYLOAD_SIZE) return false;

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(port);
    if (inet_pton(AF_INET, hostIp.c_str(), &serverAddr.sin_addr) != 1) {
        return false;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    setSocketTimeouts(sock, timeoutMs);

    if (connect(sock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) == SOCKET_ERROR) {
        closeSocket(sock);
        return false;
    }

    // Send Header (with payloadSize synced to payload.size()) and Payload
    MicaIpcHeader wireHdr = inPkt.header;
    wireHdr.payloadSize = static_cast<uint32_t>(inPkt.payload.size());
    if (wireHdr.checksumSha256Partial == 0) {
        wireHdr.checksumSha256Partial = MicaIpcChannel::computeChecksum(inPkt.payload);
    }

    if (!writeAll(sock, reinterpret_cast<const uint8_t*>(&wireHdr), sizeof(wireHdr))) {
        closeSocket(sock);
        return false;
    }

    if (!inPkt.payload.empty()) {
        if (!writeAll(sock, inPkt.payload.data(), inPkt.payload.size())) {
            closeSocket(sock);
            return false;
        }
    }

    // Read Response Header
    MicaIpcHeader respHdr{};
    if (!readAll(sock, reinterpret_cast<uint8_t*>(&respHdr), sizeof(respHdr))) {
        closeSocket(sock);
        return false;
    }

    if (respHdr.magic != MICAIPC_MAGIC ||
        respHdr.version != MICAIPC_VERSION ||
        respHdr.payloadSize > MICAIPC_MAX_PAYLOAD_SIZE) {
        closeSocket(sock);
        return false;
    }

    // Read Response Payload
    std::vector<uint8_t> respPayload(respHdr.payloadSize);
    if (respHdr.payloadSize > 0) {
        if (!readAll(sock, respPayload.data(), respHdr.payloadSize)) {
            closeSocket(sock);
            return false;
        }
    }

    if (respHdr.checksumSha256Partial != 0 &&
        MicaIpcChannel::computeChecksum(respPayload) != respHdr.checksumSha256Partial) {
        closeSocket(sock);
        return false;
    }

    closeSocket(sock);
    outPkt.header = respHdr;
    outPkt.payload = std::move(respPayload);
    return true;
}

} // namespace micag
