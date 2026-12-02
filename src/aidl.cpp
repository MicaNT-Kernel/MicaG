// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/aidl.cpp)
//
// Clean-Room Android AIDL Parcel Serialization & Interface Dispatcher
// Standard: ISO C++23 | Zero Proprietary Code | Fair-Use Interface Stubs
// ============================================================================

#include "micag/aidl.hpp"
#include "micag/integrity.hpp"
#include "micag/location.hpp"
#include "micag/biometrics.hpp"
#include "micag/notifications.hpp"
#include <cstring>
#include <limits>

namespace micag {

AidlParcel::AidlParcel(std::vector<uint8_t> buffer)
    : buffer_(std::move(buffer)), readPos_(0) {}

void AidlParcel::alignWrite(size_t boundary) {
    if (boundary <= 1) return;
    size_t rem = buffer_.size() % boundary;
    if (rem != 0) {
        buffer_.insert(buffer_.end(), boundary - rem, 0);
    }
}

void AidlParcel::alignRead(size_t boundary) {
    if (boundary <= 1) return;
    size_t rem = readPos_ % boundary;
    if (rem != 0) {
        const size_t pad = boundary - rem;
        if (pad > buffer_.size() || readPos_ > buffer_.size() - pad) {
            readPos_ = buffer_.size();
        } else {
            readPos_ += pad;
        }
    }
}

void AidlParcel::writeInt32(int32_t val) {
    alignWrite(4);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&val);
    buffer_.insert(buffer_.end(), p, p + sizeof(val));
}

void AidlParcel::writeInt64(int64_t val) {
    alignWrite(4);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&val);
    buffer_.insert(buffer_.end(), p, p + sizeof(val));
}

void AidlParcel::writeFloat(float val) {
    alignWrite(4);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&val);
    buffer_.insert(buffer_.end(), p, p + sizeof(val));
}

void AidlParcel::writeDouble(double val) {
    alignWrite(4);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&val);
    buffer_.insert(buffer_.end(), p, p + sizeof(val));
}

void AidlParcel::writeString(const std::string& str) {
    const size_t clampedLen = (str.size() <= static_cast<size_t>(std::numeric_limits<int32_t>::max()))
        ? str.size()
        : static_cast<size_t>(std::numeric_limits<int32_t>::max());
    writeInt32(static_cast<int32_t>(clampedLen));
    if (clampedLen > 0) {
        buffer_.insert(buffer_.end(), str.begin(), str.begin() + static_cast<std::ptrdiff_t>(clampedLen));
        buffer_.push_back(0); // Null terminator
        alignWrite(4);
    }
}

void AidlParcel::writeInterfaceToken(const std::string& token) {
    writeString(token);
}

void AidlParcel::writeByteArray(std::span<const uint8_t> bytes) {
    const size_t clampedLen = (bytes.size() <= static_cast<size_t>(std::numeric_limits<int32_t>::max()))
        ? bytes.size()
        : static_cast<size_t>(std::numeric_limits<int32_t>::max());
    writeInt32(static_cast<int32_t>(clampedLen));
    if (clampedLen > 0) {
        buffer_.insert(buffer_.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(clampedLen));
        alignWrite(4);
    }
}

void AidlParcel::writeStringMap(const std::map<std::string, std::string>& map) {
    writeInt32(static_cast<int32_t>(map.size()));
    for (const auto& [k, v] : map) {
        writeString(k);
        writeString(v);
    }
}

bool AidlParcel::readInt32(int32_t& val) {
    if (readPos_ > buffer_.size()) return false;
    alignRead(4);
    if (buffer_.size() - readPos_ < sizeof(int32_t)) return false;
    std::memcpy(&val, buffer_.data() + readPos_, sizeof(int32_t));
    readPos_ += sizeof(int32_t);
    return true;
}

bool AidlParcel::readInt64(int64_t& val) {
    if (readPos_ > buffer_.size()) return false;
    alignRead(4);
    if (buffer_.size() - readPos_ < sizeof(int64_t)) return false;
    std::memcpy(&val, buffer_.data() + readPos_, sizeof(int64_t));
    readPos_ += sizeof(int64_t);
    return true;
}

bool AidlParcel::readFloat(float& val) {
    if (readPos_ > buffer_.size()) return false;
    alignRead(4);
    if (buffer_.size() - readPos_ < sizeof(float)) return false;
    std::memcpy(&val, buffer_.data() + readPos_, sizeof(float));
    readPos_ += sizeof(float);
    return true;
}

bool AidlParcel::readDouble(double& val) {
    if (readPos_ > buffer_.size()) return false;
    alignRead(4);
    if (buffer_.size() - readPos_ < sizeof(double)) return false;
    std::memcpy(&val, buffer_.data() + readPos_, sizeof(double));
    readPos_ += sizeof(double);
    return true;
}

bool AidlParcel::readString(std::string& str) {
    const size_t savedPos = readPos_;
    int32_t len = 0;
    if (!readInt32(len)) {
        readPos_ = savedPos;
        str.clear();
        return false;
    }
    if (len < 0) {
        readPos_ = savedPos;
        str.clear();
        return false;
    }
    if (len == 0) {
        str.clear();
        return true;
    }
    const size_t ulen = static_cast<size_t>(len);
    // Overflow-safe check for ulen + 1 bytes remaining (payload + NUL terminator)
    if (readPos_ > buffer_.size() || ulen >= buffer_.size() - readPos_) {
        readPos_ = savedPos;
        str.clear();
        return false;
    }
    if (buffer_[readPos_ + ulen] != 0) {
        readPos_ = savedPos;
        str.clear();
        return false; // Enforce NUL terminator integrity
    }
    str.assign(reinterpret_cast<const char*>(buffer_.data() + readPos_), ulen);
    readPos_ += ulen + 1; // skip null terminator
    alignRead(4);
    return true;
}

bool AidlParcel::enforceInterface(const std::string& expectedToken) {
    const size_t savedPos = readPos_;
    std::string token;
    if (!readString(token)) {
        readPos_ = savedPos;
        return false;
    }
    if (token != expectedToken) {
        readPos_ = savedPos;
        return false;
    }
    return true;
}

bool AidlParcel::readByteArray(std::vector<uint8_t>& outBytes) {
    const size_t savedPos = readPos_;
    int32_t len = 0;
    if (!readInt32(len)) {
        readPos_ = savedPos;
        outBytes.clear();
        return false;
    }
    if (len < 0) {
        readPos_ = savedPos;
        outBytes.clear();
        return false;
    }
    const size_t ulen = static_cast<size_t>(len);
    // Bounds check BEFORE allocation to prevent untrusted length OOM/DoS
    if (readPos_ > buffer_.size() || buffer_.size() - readPos_ < ulen) {
        readPos_ = savedPos;
        outBytes.clear();
        return false;
    }
    outBytes.resize(ulen);
    if (ulen > 0) {
        std::memcpy(outBytes.data(), buffer_.data() + readPos_, ulen);
        readPos_ += ulen;
        alignRead(4);
    }
    return true;
}

bool AidlParcel::readStringMap(std::map<std::string, std::string>& outMap) {
    const size_t savedPos = readPos_;
    int32_t count = 0;
    if (!readInt32(count)) {
        readPos_ = savedPos;
        outMap.clear();
        return false;
    }
    if (count < 0) {
        readPos_ = savedPos;
        outMap.clear();
        return false;
    }
    // Each entry requires at least two 4-byte length prefixes (8 bytes)
    if (readPos_ > buffer_.size() || static_cast<size_t>(count) > (buffer_.size() - readPos_) / 8) {
        readPos_ = savedPos;
        outMap.clear();
        return false;
    }
    std::map<std::string, std::string> parsed;
    for (int32_t i = 0; i < count; ++i) {
        std::string k, v;
        if (!readString(k) || !readString(v)) {
            readPos_ = savedPos;
            outMap.clear();
            return false;
        }
        parsed[std::move(k)] = std::move(v);
    }
    outMap = std::move(parsed);
    return true;
}

// ============================================================================
// AidlDispatcher Implementation
// ============================================================================

AidlDispatcher& AidlDispatcher::instance() {
    static AidlDispatcher s_inst;
    return s_inst;
}

bool AidlDispatcher::dispatchTransaction(
    const std::string& interfaceDescriptor,
    uint32_t transactionCode,
    AidlParcel& inParcel,
    AidlParcel& outParcel) {

    // 1. Play Integrity Service (com.google.android.gms.integrity.IIntegrityService)
    if (interfaceDescriptor == "com.google.android.gms.integrity.IIntegrityService") {
        if (transactionCode == 1) { // requestIntegrityToken
            std::string packageName;
            std::string nonce;
            int64_t cloudProjectNumber = 0;

            if (!inParcel.readString(packageName) || !inParcel.readString(nonce)) {
                outParcel.writeInt32(static_cast<int32_t>(IntegrityStatusCode::NonceRejected));
                return false;
            }
            if (!inParcel.readInt64(cloudProjectNumber)) {
                cloudProjectNumber = 0;
            }

            auto res = IntegrityEngine::instance().requestIntegrityToken(packageName, nonce, cloudProjectNumber);
            outParcel.writeInt32(static_cast<int32_t>(res.statusCode));
            outParcel.writeInt32(res.isHardwareAttested ? 1 : 0);
            outParcel.writeString(res.tokenJwe);
            outParcel.writeInt32(static_cast<int32_t>(res.deviceRecognitionVerdicts.size()));
            for (const auto& v : res.deviceRecognitionVerdicts) {
                outParcel.writeString(v);
            }
            outParcel.writeString(res.appLicensingVerdict);
            outParcel.writeString(res.appRecognitionVerdict);
            return true;
        }
        return false;
    }

    // 2. Fused Location Provider (com.google.android.gms.location.internal.IGoogleLocationManagerService)
    if (interfaceDescriptor == "com.google.android.gms.location.internal.IGoogleLocationManagerService") {
        if (transactionCode == 1) { // getLastLocation
            auto loc = LocationService::instance().queryLocation();
            outParcel.writeInt32(0); // SUCCESS
            outParcel.writeDouble(loc.latitude);
            outParcel.writeDouble(loc.longitude);
            outParcel.writeDouble(loc.altitudeMeters);
            outParcel.writeFloat(loc.accuracyMeters);
            outParcel.writeInt64(static_cast<int64_t>(loc.timestampMillis));
            outParcel.writeString(loc.provider);
            return true;
        }
        return false;
    }

    // 3. Biometric Service (com.google.android.gms.auth.api.identity.ISignInService)
    if (interfaceDescriptor == "com.google.android.gms.auth.api.identity.ISignInService") {
        if (transactionCode == 1) { // authenticateBiometric
            std::string prompt;
            if (!inParcel.readString(prompt)) {
                return false;
            }
            auto auth = BiometricsService::instance().authenticate(prompt);
            outParcel.writeInt32(auth.authenticated ? 1 : 0);
            outParcel.writeString(auth.method);
            outParcel.writeString(auth.userId);
            outParcel.writeInt64(static_cast<int64_t>(auth.authTimestamp));
            return true;
        }
        return false;
    }

    // 4. Notifications Service (com.google.android.gms.notifications.INotificationService)
    if (interfaceDescriptor == "com.google.android.gms.notifications.INotificationService") {
        if (transactionCode == 1) { // postNotification
            std::string appName, title, body;
            if (!inParcel.readString(appName) || !inParcel.readString(title) || !inParcel.readString(body)) {
                return false;
            }
            bool forwarded = NotificationService::instance().forwardNotification(appName, title, body);
            outParcel.writeInt32(forwarded ? 1 : 0);
            return true;
        }
        return false;
    }

    return false;
}

MicaIpcPacket AidlDispatcher::wrapTransaction(
    MicaIpcServiceId serviceId,
    uint32_t commandId,
    const std::string& interfaceDescriptor,
    AidlParcel& parcel) {

    MicaIpcPacket pkt;
    pkt.header.magic = MICAIPC_MAGIC;
    pkt.header.version = MICAIPC_VERSION;
    pkt.header.serviceId = static_cast<uint16_t>(serviceId);
    pkt.header.commandId = commandId;

    AidlParcel wireParcel;
    wireParcel.writeInterfaceToken(interfaceDescriptor);
    wireParcel.writeByteArray(parcel.data());

    pkt.payload = wireParcel.data();
    pkt.header.payloadSize = static_cast<uint32_t>(pkt.payload.size());
    pkt.header.checksumSha256Partial = MicaIpcChannel::computeChecksum(pkt.payload);
    return pkt;
}

bool AidlDispatcher::unwrapAndDispatch(const MicaIpcPacket& inPkt, MicaIpcPacket& outPkt) {
    if (inPkt.header.magic != MICAIPC_MAGIC || inPkt.header.version != MICAIPC_VERSION) {
        return false;
    }
    if (inPkt.payload.size() > MICAIPC_MAX_PAYLOAD_SIZE ||
        inPkt.header.payloadSize != inPkt.payload.size()) {
        return false;
    }
    if (inPkt.header.checksumSha256Partial != 0 &&
        MicaIpcChannel::computeChecksum(inPkt.payload) != inPkt.header.checksumSha256Partial) {
        return false;
    }

    AidlParcel wireParcel(inPkt.payload);
    std::string interfaceToken;
    if (!wireParcel.readString(interfaceToken)) {
        return false;
    }

    std::vector<uint8_t> payloadBytes;
    if (!wireParcel.readByteArray(payloadBytes)) {
        return false;
    }

    AidlParcel inParcel(std::move(payloadBytes));
    AidlParcel outParcel;

    bool dispatched = dispatchTransaction(interfaceToken, inPkt.header.commandId, inParcel, outParcel);
    if (!dispatched) {
        return false;
    }

    outPkt.header = inPkt.header;
    outPkt.header.commandId |= 0x80000000u; // Response flag
    outPkt.payload = outParcel.data();
    outPkt.header.payloadSize = static_cast<uint32_t>(outPkt.payload.size());
    outPkt.header.checksumSha256Partial = MicaIpcChannel::computeChecksum(outPkt.payload);
    return true;
}

} // namespace micag
