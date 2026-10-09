// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/biometrics.hpp)
//
// Biometric Authentication Bridge (Clean-Room IBiometricService)
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance
// ============================================================================

#ifndef MICAG_BIOMETRICS_HPP
#define MICAG_BIOMETRICS_HPP

#pragma once

#include <string>
#include <cstdint>
#include <mutex>

namespace micag {

struct BiometricAuthResult {
    bool authenticated{false};
    std::string method{"WindowsHello.Fingerprint"};
    std::string userId;
    uint64_t authTimestamp{0};
};

class BiometricsService {
public:
    static BiometricsService& instance();

    BiometricsService() = default;

    [[nodiscard]] BiometricAuthResult authenticate(const std::string& promptTitle);
};

} // namespace micag

#endif // MICAG_BIOMETRICS_HPP
