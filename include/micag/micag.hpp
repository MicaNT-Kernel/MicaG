// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/micag.hpp)
//
// Master Umbrella Header & Unified GMS Compatibility Engine
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Proprietary Binaries | Sub-5us Hypervisor SLA
// ============================================================================

#ifndef MICAG_MICAG_HPP
#define MICAG_MICAG_HPP

#pragma once

#include "ipc.hpp"
#include "integrity.hpp"
#include "location.hpp"
#include "biometrics.hpp"
#include "notifications.hpp"

namespace micag {

class MicaGManager {
public:
    static MicaGManager& instance() {
        static MicaGManager s_inst;
        return s_inst;
    }

    MicaGManager() = default;

    [[nodiscard]] bool isEnabled() const noexcept {
        return IntegrityEngine::instance().isEnabled();
    }
    void setEnabled(bool enabled) {
        IntegrityEngine::instance().setEnabled(enabled);
    }

    [[nodiscard]] MicaIpcChannel& ipc() noexcept {
        return MicaIpcChannel::instance();
    }

    [[nodiscard]] IntegrityEngine& integrity() noexcept {
        return IntegrityEngine::instance();
    }

    [[nodiscard]] LocationService& location() noexcept {
        return LocationService::instance();
    }

    [[nodiscard]] BiometricsService& biometrics() noexcept {
        return BiometricsService::instance();
    }

    [[nodiscard]] NotificationService& notifications() noexcept {
        return NotificationService::instance();
    }
};

} // namespace micag

#endif // MICAG_MICAG_HPP
