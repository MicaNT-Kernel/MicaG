// ============================================================================
// MicaG: Sovereign Clean-Room GMS Compatibility Layer & MicaIPC Bridge
// (src/notifications.cpp)
//
// Desktop Push Notification Bridge Implementation
// ============================================================================

#include "micag/notifications.hpp"
#include <chrono>

namespace micag {

NotificationService& NotificationService::instance() {
    static NotificationService s_inst;
    return s_inst;
}

bool NotificationService::forwardNotification(const std::string& appName, const std::string& title, const std::string& body) {
    std::lock_guard lock(notifMutex_);
    ForwardedNotification n;
    n.appName = appName;
    n.title = title;
    n.body = body;
    n.timestampMillis = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    history_.push_back(n);
    if (history_.size() > 100) {
        history_.erase(history_.begin());
    }
    return true;
}

std::vector<ForwardedNotification> NotificationService::history() const {
    std::lock_guard lock(notifMutex_);
    return history_;
}

} // namespace micag
