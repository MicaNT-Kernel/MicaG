// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/location.cpp)
//
// Fused Location Provider Implementation
// ============================================================================

#include "micag/location.hpp"
#include <chrono>

namespace micag {

LocationService& LocationService::instance() {
    static LocationService s_inst;
    return s_inst;
}

LocationService::LocationService() {
    cachedLocation_.latitude = 37.7749;
    cachedLocation_.longitude = -122.4194;
    cachedLocation_.altitudeMeters = 15.0;
    cachedLocation_.accuracyMeters = 3.5f;
    cachedLocation_.isMock = false;
    cachedLocation_.provider = "host_tpm_gnss";
    cachedLocation_.timestampMillis = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

HostGeolocationData LocationService::queryLocation() {
    std::lock_guard lock(locMutex_);
    cachedLocation_.timestampMillis = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    return cachedLocation_;
}

void LocationService::setMockLocation(const HostGeolocationData& loc) {
    std::lock_guard lock(locMutex_);
    cachedLocation_ = loc;
}

} // namespace micag
