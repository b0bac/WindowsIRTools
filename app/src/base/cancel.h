#pragma once
#include <atomic>
#include <memory>

namespace wh {

// Cooperative cancellation flag. Copies share the same flag, so background work can
// keep one while the owner resets its own.
class CancellationToken {
public:
    using Ptr = std::shared_ptr<CancellationToken>;

    CancellationToken() : cancelled_(std::make_shared<std::atomic_bool>(false)) {}
    bool Cancelled() const noexcept { return cancelled_->load(std::memory_order_relaxed); }
    void Cancel() noexcept { cancelled_->store(true, std::memory_order_relaxed); }

private:
    std::shared_ptr<std::atomic_bool> cancelled_;
};

}  // namespace wh
