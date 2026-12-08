#pragma once

#include <QByteArray>
#include <QList>
#include <utility>

namespace cert {

// Zeroes a byte buffer when the scope exits, including on early returns.
// QByteArray detaches on write, so every owner must be guarded separately.
struct ScrubBytes {
    QByteArray &bytes;
    ~ScrubBytes()
    {
        bytes.fill('\0');
        bytes.clear();
    }
};

// Same guarantee for the line buffers a splitter keeps alongside the raw file.
struct ScrubByteList {
    QList<QByteArray> &list;
    ~ScrubByteList()
    {
        for (auto &bytes : list) {
            bytes.fill('\0');
            bytes.clear();
        }
    }
};

template <typename Fn>
struct ScopeGuard {
    Fn fn;
    ~ScopeGuard()
    {
        fn();
    }
};

template <typename Fn>
ScopeGuard<Fn> makeScopeGuard(Fn fn)
{
    return ScopeGuard<Fn>{std::move(fn)};
}

}  // namespace cert
