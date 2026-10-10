// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/aidl.hpp)
//
// Clean-Room Android AIDL Parcel Serialization & Interface Dispatcher
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Legal Foundation: Google LLC v. Oracle America, Inc. (2021) Fair Use Safe Harbor
// Standard: ISO C++23 | Zero Proprietary Binaries | Clean-Room Provenance
// ============================================================================

#ifndef MICAG_AIDL_HPP
#define MICAG_AIDL_HPP

#pragma once

#include "ipc.hpp"
#include <string>
#include <vector>
#include <map>
#include <span>
#include <cstdint>

namespace micag {

class AidlParcel {
public:
    AidlParcel() = default;
    explicit AidlParcel(std::vector<uint8_t> buffer);

    [[nodiscard]] const std::vector<uint8_t>& data() const noexcept { return buffer_; }
    [[nodiscard]] size_t size() const noexcept { return buffer_.size(); }
    [[nodiscard]] size_t position() const noexcept { return readPos_; }
    void setPosition(size_t pos) noexcept { readPos_ = pos; }

    // Writing primitives (4-byte aligned wire layout)
    void writeInt32(int32_t val);
    void writeInt64(int64_t val);
    void writeFloat(float val);
    void writeDouble(double val);
    void writeString(const std::string& str);
    void writeInterfaceToken(const std::string& token);
    void writeByteArray(std::span<const uint8_t> bytes);
    void writeStringMap(const std::map<std::string, std::string>& map);

    // Reading primitives
    bool readInt32(int32_t& val);
    bool readInt64(int64_t& val);
    bool readFloat(float& val);
    bool readDouble(double& val);
    bool readString(std::string& str);
    bool enforceInterface(const std::string& expectedToken);
    bool readByteArray(std::vector<uint8_t>& outBytes);
    bool readStringMap(std::map<std::string, std::string>& outMap);

private:
    std::vector<uint8_t> buffer_{};
    size_t readPos_{0};

    void alignWrite(size_t boundary = 4);
    void alignRead(size_t boundary = 4);
};

class AidlDispatcher {
public:
    static AidlDispatcher& instance();

    AidlDispatcher() = default;

    // Dispatches an incoming AIDL Binder transaction and generates the response parcel
    bool dispatchTransaction(
        const std::string& interfaceDescriptor,
        uint32_t transactionCode,
        AidlParcel& inParcel,
        AidlParcel& outParcel);

    // Converts an AIDL Parcel transaction into a MicaIpcPacket frame
    MicaIpcPacket wrapTransaction(
        MicaIpcServiceId serviceId,
        uint32_t commandId,
        const std::string& interfaceDescriptor,
        AidlParcel& parcel);

    // Unwraps and routes a MicaIpcPacket frame to the AIDL dispatcher
    bool unwrapAndDispatch(const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt);
};

} // namespace micag

#endif // MICAG_AIDL_HPP
