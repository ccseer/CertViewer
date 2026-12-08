#include "worker.h"

namespace cert {

namespace {

struct ThreadPayload {
    TaskStatePtr state;
    std::function<void()> work;
};

DWORD WINAPI taskThreadProc(LPVOID raw)
{
    HMODULE module = nullptr;
    {
        // Everything C++-touched happens inside this scope; the scope must end
        // before FreeLibraryAndExitThread.
        std::unique_ptr<std::shared_ptr<ThreadPayload>> hold(
            static_cast<std::shared_ptr<ThreadPayload> *>(raw));
        const auto payload = *hold;
        module             = payload->state->hMod;
        if (payload->work) {
            payload->work();
        }
    }
    FreeLibraryAndExitThread(module, 0);
    return 0;
}

}  // namespace

bool startTask(const TaskStatePtr &state, std::function<void()> work)
{
    if (!state) {
        return false;
    }
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(
                reinterpret_cast<void *>(&taskThreadProc)),
            &module)) {
        return false;
    }
    state->hMod = module;

    auto payload = std::make_shared<ThreadPayload>();
    payload->state = state;
    payload->work  = std::move(work);
    auto *heap = new std::shared_ptr<ThreadPayload>(payload);

    HANDLE thread = CreateThread(nullptr, 0, taskThreadProc, heap, 0, nullptr);
    if (!thread) {
        delete heap;
        FreeLibrary(module);
        state->hMod = nullptr;
        return false;
    }
    {
        // Publish under the lock: cancelTask() reads the same field under it, so
        // a fast cancel either sees the handle or the ~TaskState closes it.
        std::lock_guard<std::mutex> lock(state->m);
        state->thread = thread;
    }
    return true;
}

void cancelTask(const TaskStatePtr &state, int timeout_ms)
{
    if (!state) {
        return;
    }
    HANDLE thread = nullptr;
    {
        std::lock_guard<std::mutex> lock(state->m);
        state->cancelled = true;
        state->receiver  = nullptr;
        thread           = state->thread;
    }
    if (!thread) {
        return;
    }
    // A detached (timed-out) worker keeps running: closing the handle only
    // stops the handle from leaking, it never terminates the thread.
    WaitForSingleObject(thread, static_cast<DWORD>(timeout_ms));
    std::lock_guard<std::mutex> lock(state->m);
    if (state->thread) {
        CloseHandle(state->thread);
        state->thread = nullptr;
    }
}

}  // namespace cert
