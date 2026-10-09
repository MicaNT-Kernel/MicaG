// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/location.hpp)
//
// Fused Location Provider Bridge (Clean-Room IFusedLocationProvider)
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance
// ============================================================================

#ifndef MICAG_LOCATION_HPP
#define MICAG_LOCATION_HPP

#pragma once

#include <string>
#include <cstdint>
#include <mutex>

namespace micag {

struct HostGeolocationData {
    double latitude{37.7749};
    double longitude{-122.4194};
    double altitudeMeters{15.0};
    float accuracyMeters{3.5f};
    float speedMps{0.0f};
    float bearingDegrees{0.0f};
    uint64_t timestampMillis{0};
    bool isMock{false};
    std::string provider{"host_tpm_gnss"};
};

class LocationService {
public:
    static LocationService& instance();

    LocationService();

    [[nodiscard]] HostGeolocationData queryLocation();
    void setMockLocation(const HostGeolocationData& loc);

private:
    HostGeolocationData cachedLocation_{};
    mutable std::mutex locMutex_{};
};

} // namespace micag

#endif // MICAG_LOCATION_HPP
