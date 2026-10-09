// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (include/micag/notifications.hpp)
//
// Desktop Push Notification Bridge
//
// Organization: Barrer Software | Ecosystem: MicaNT-Kernel (GitHub)
// Standard: ISO C++23 | Zero Dependencies | Clean-Room Provenance
// ============================================================================

#ifndef MICAG_NOTIFICATIONS_HPP
#define MICAG_NOTIFICATIONS_HPP

#pragma once

#include <string>
#include <mutex>
#include <vector>

namespace micag {

struct ForwardedNotification {
    std::string appName;
    std::string title;
    std::string body;
    uint64_t timestampMillis{0};
};

class NotificationService {
public:
    static NotificationService& instance();

    NotificationService() = default;

    bool forwardNotification(const std::string& appName, const std::string& title, const std::string& body);
    [[nodiscard]] std::vector<ForwardedNotification> history() const;

private:
    std::vector<ForwardedNotification> history_{};
    mutable std::mutex notifMutex_{};
};

} // namespace micag

#endif // MICAG_NOTIFICATIONS_HPP
