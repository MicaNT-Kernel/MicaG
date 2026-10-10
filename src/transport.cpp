// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/transport.cpp)
//
// Hypervisor Transport Bridge Implementation (Winsock TCP / VSOCK Loopback)
// Standard: ISO C++23 | Zero Bloat | Non-Blocking Socket Server
// ============================================================================

#include "micag/transport.hpp"
#include <iostream>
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
#include <unistd.h>
#define INVALID_SOCKET -1
#define SOCKET_ERROR -1
using SOCKET = int;
#endif

namespace micag {

namespace {

bool ensureWinsock() {
#if defined(_WIN32)
    static bool s_wsaInit = false;
    if (!s_wsaInit) {
        WSADATA wsaData;
        int res = WSAStartup(MAKEWORD(2, 2), &wsaData);
        if (res == 0) {
            s_wsaInit = true;
        }
    }
    return s_wsaInit;
#else
    return true;
#endif
}

bool readAll(SOCKET sock, uint8_t* buffer, size_t totalBytes) {
    size_t received = 0;
    while (received < totalBytes) {
        int n = recv(sock, reinterpret_cast<char*>(buffer + received), static_cast<int>(totalBytes - received), 0);
        if (n <= 0) return false;
        received += static_cast<size_t>(n);
    }
    return true;
}

bool writeAll(SOCKET sock, const uint8_t* buffer, size_t totalBytes) {
    size_t sent = 0;
    while (sent < totalBytes) {
        int n = send(sock, reinterpret_cast<const char*>(buffer + sent), static_cast<int>(totalBytes - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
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
    if (isRunning_) return true;

    ensureWinsock();
    activePort_ = port;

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
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }

    if (listen(sock, 16) == SOCKET_ERROR) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }

    listenSocket_ = static_cast<uintptr_t>(sock);
    isRunning_ = true;

    serverThread_ = std::thread(&MicaTransport::serverLoop, this);
    return true;
}

void MicaTransport::stopServer() {
    if (!isRunning_) return;

    isRunning_ = false;
    SOCKET sock = static_cast<SOCKET>(listenSocket_);
    listenSocket_ = static_cast<uintptr_t>(~0ULL);

    if (sock != INVALID_SOCKET) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
    }

    if (serverThread_.joinable()) {
        serverThread_.join();
    }
}

void MicaTransport::serverLoop() {
    SOCKET lSock = static_cast<SOCKET>(listenSocket_);

    while (isRunning_) {
        fd_set readFds;
        FD_ZERO(&readFds);
        FD_SET(lSock, &readFds);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000; // 100ms timeout

        int sel = select(static_cast<int>(lSock + 1), &readFds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        sockaddr_in clientAddr{};
        int clientLen = sizeof(clientAddr);
        SOCKET cSock = accept(lSock, reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
        if (cSock == INVALID_SOCKET) continue;

        // Read incoming frame
        MicaIpcHeader hdr{};
        if (readAll(cSock, reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr))) {
            if (hdr.magic == MICAIPC_MAGIC) {
                MicaIpcPacket inPkt;
                inPkt.header = hdr;
                inPkt.payload.resize(hdr.payloadSize);

                bool readPayloadOk = true;
                if (hdr.payloadSize > 0) {
                    readPayloadOk = readAll(cSock, inPkt.payload.data(), hdr.payloadSize);
                }

                if (readPayloadOk) {
                    MicaIpcPacket outPkt{};
                    outPkt.header = hdr;
                    outPkt.header.commandId |= 0x80000000; // Response flag

                    if (packetHandler_) {
                        packetHandler_(inPkt, outPkt);
                    }

                    outPkt.header.payloadSize = static_cast<uint32_t>(outPkt.payload.size());
                    writeAll(cSock, reinterpret_cast<const uint8_t*>(&outPkt.header), sizeof(outPkt.header));
                    if (!outPkt.payload.empty()) {
                        writeAll(cSock, outPkt.payload.data(), outPkt.payload.size());
                    }

                    totalRequestsServiced_.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }

#if defined(_WIN32)
        closesocket(cSock);
#else
        close(cSock);
#endif
    }
}

bool MicaTransport::sendRequest(const std::string& hostIp, uint16_t port, const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt, uint32_t timeoutMs) {
    ensureWinsock();

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

#if defined(_WIN32)
    DWORD tv = timeoutMs;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(port);
    inet_pton(AF_INET, hostIp.c_str(), &serverAddr.sin_addr);

    if (connect(sock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) == SOCKET_ERROR) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }

    // Send Header and Payload
    if (!writeAll(sock, reinterpret_cast<const uint8_t*>(&inPkt.header), sizeof(inPkt.header))) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }

    if (!inPkt.payload.empty()) {
        if (!writeAll(sock, inPkt.payload.data(), inPkt.payload.size())) {
#if defined(_WIN32)
            closesocket(sock);
#else
            close(sock);
#endif
            return false;
        }
    }

    // Read Response Header
    if (!readAll(sock, reinterpret_cast<uint8_t*>(&outPkt.header), sizeof(outPkt.header))) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }

    // Read Response Payload
    outPkt.payload.resize(outPkt.header.payloadSize);
    if (outPkt.header.payloadSize > 0) {
        if (!readAll(sock, outPkt.payload.data(), outPkt.header.payloadSize)) {
#if defined(_WIN32)
            closesocket(sock);
#else
            close(sock);
#endif
            return false;
        }
    }

#if defined(_WIN32)
    closesocket(sock);
#else
    close(sock);
#endif
    return true;
}

} // namespace micag
