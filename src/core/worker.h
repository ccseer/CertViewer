#pragma once

#include <QMetaObject>
#include <QObject>
#include <functional>
#include <memory>
#include <mutex>
#include <qt_windows.h>

namespace cert {

// Shared state between the launching side and a detached worker. The worker
// only ever touches this struct plus plain values, never plugin objects.
struct TaskState {
    std::mutex m;
    bool cancelled    = false;
    QObject *receiver = nullptr;  // set/cleared under the lock only
    HMODULE hMod      = nullptr;

    // The thread handle. Closed by the destructor as well as by cancelTask(),
    // because a cancel that races a fast worker must not leak the kernel handle.
    HANDLE thread = nullptr;

    ~TaskState()
    {
        if (thread) {
            CloseHandle(thread);
            thread = nullptr;
        }
    }
};

using TaskStatePtr = std::shared_ptr<TaskState>;

// Runs `work` on a raw CreateThread. The thread holds an extra module reference
// and releases it with FreeLibraryAndExitThread once every C++ local is gone,
// so a detached (timed-out) worker can never execute unmapped code.
bool startTask(const TaskStatePtr &state, std::function<void()> work);

// Marks the task cancelled, clears the receiver and closes the thread handle.
// The default timeout is zero: a detached worker keeps its own module reference,
// so waiting is never required for correctness, and a pending KDF (up to
// kMaxKdfIterations) would freeze whichever thread waits. Pass a timeout only
// from a thread that is allowed to block.
void cancelTask(const TaskStatePtr &state, int timeout_ms = 0);

// Posts `fn` to the receiver if it is still alive and the task is not
// cancelled. `fn` must capture only plain values / shared_ptr results.
template <typename Fn>
void postToReceiver(const TaskStatePtr &state, Fn &&fn)
{
    std::lock_guard<std::mutex> lock(state->m);
    if (state->cancelled || !state->receiver) {
        return;
    }
    QMetaObject::invokeMethod(state->receiver, std::forward<Fn>(fn),
                              Qt::QueuedConnection);
}

}  // namespace cert
