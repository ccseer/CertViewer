#include "derwalk.h"

#include <QList>
#include <QStringList>

namespace cert::der {

namespace {
constexpr int kMaxDepth = 64;

bool readLength(const QByteArray &buf, int offset, int *length, int *used)
{
    if (offset < 0 || offset >= buf.size()) {
        return false;
    }
    const auto *p = reinterpret_cast<const quint8 *>(buf.constData());
    const quint8 first = p[offset];
    if ((first & 0x80) == 0) {
        *length = first;
        *used   = 1;
        return true;
    }
    const int count = first & 0x7F;
    // 0x80 is indefinite length (invalid DER); >4 bytes never fits our limits.
    if (count == 0 || count > 4) {
        return false;
    }
    if (offset + 1 + count > buf.size()) {
        return false;
    }
    quint64 value = 0;
    for (int i = 0; i < count; ++i) {
        value = (value << 8) | p[offset + 1 + i];
    }
    if (value > static_cast<quint64>(INT_MAX)) {
        return false;
    }
    *length = static_cast<int>(value);
    *used   = 1 + count;
    return true;
}
}  // namespace

int valueOffset(const Tlv &tlv, const QByteArray &buf)
{
    return static_cast<int>(tlv.value
                            - reinterpret_cast<const quint8 *>(buf.constData()));
}

int endOffset(const Tlv &tlv, const QByteArray &buf)
{
    return valueOffset(tlv, buf) + tlv.length;
}

QByteArray stripLeadingZeros(const QByteArray &bytes)
{
    int i = 0;
    while (i + 1 < bytes.size() && bytes.at(i) == 0) {
        ++i;
    }
    return bytes.mid(i);
}

bool read(const QByteArray &buf, int offset, Tlv *out)
{
    return next(buf, offset, out, nullptr);
}

bool next(const QByteArray &buf, int offset, Tlv *out, int *nextOffset)
{
    if (!out || offset < 0 || offset + 2 > buf.size()) {
        return false;
    }
    const auto *p = reinterpret_cast<const quint8 *>(buf.constData());
    int len        = 0;
    int len_bytes  = 0;
    if (!readLength(buf, offset + 1, &len, &len_bytes)) {
        return false;
    }
    const int header = 1 + len_bytes;
    // Rearranged so a huge length cannot wrap: readLength accepts up to
    // INT_MAX, and `offset + header + len` would overflow that into a value
    // that passes every bound check downstream.
    if (len < 0 || len > buf.size() - offset - header) {
        return false;
    }
    out->tag          = p[offset];
    out->headerLength = header;
    out->length       = len;
    out->value        = p + offset + header;
    if (nextOffset) {
        *nextOffset = offset + header + len;
    }
    return true;
}

bool forEachChild(const QByteArray &buf,
                  const Tlv &parent,
                  const std::function<bool(const Tlv &)> &fn)
{
    if (!fn) {
        return false;
    }
    const int base  = valueOffset(parent, buf);
    const int end   = endOffset(parent, buf);
    int offset      = base;
    while (offset < end) {
        Tlv child;
        int next_offset = 0;
        if (!next(buf, offset, &child, &next_offset) || next_offset > end) {
            return false;
        }
        if (!fn(child)) {
            return true;
        }
        offset = next_offset;
    }
    return offset == end;
}

QByteArray slice(const QByteArray &buf, const Tlv &tlv)
{
    if (!tlv.value || tlv.length < 0) {
        return {};
    }
    const int start = valueOffset(tlv, buf);
    const int begin = start - tlv.headerLength;
    if (begin < 0 || tlv.totalLength() > buf.size() - begin) {
        return {};
    }
    return buf.mid(begin, tlv.totalLength());
}

QByteArray sliceValue(const QByteArray &buf, const Tlv &tlv)
{
    if (!tlv.value || tlv.length < 0) {
        return {};
    }
    const int start = valueOffset(tlv, buf);
    if (start < 0 || tlv.length > buf.size() - start) {
        return {};
    }
    return buf.mid(start, tlv.length);
}

QString oidToString(const quint8 *value, int length)
{
    if (!value || length <= 0) {
        return {};
    }
    QStringList parts;
    quint64 acc = 0;
    bool first  = true;
    for (int i = 0; i < length; ++i) {
        acc = (acc << 7) | (value[i] & 0x7F);
        if (acc > (1ULL << 48)) {
            return {};
        }
        if (value[i] & 0x80) {
            continue;
        }
        if (first) {
            const quint64 head = acc;
            const quint64 a    = head < 40 ? 0 : (head < 80 ? 1 : 2);
            parts << QString::number(a) << QString::number(head - a * 40);
            first = false;
        }
        else {
            parts << QString::number(acc);
        }
        acc = 0;
    }
    if (first || (value[length - 1] & 0x80)) {
        return {};
    }
    return parts.join(QLatin1Char('.'));
}

bool readUInt(const Tlv &tlv, quint64 *out)
{
    if (!out || !tlv.value || tlv.length <= 0) {
        return false;
    }
    // A DER INTEGER is signed and minimally encoded. A high bit on the first
    // byte is a negative value, and a redundant 0x00 pad is malformed; neither
    // may be reinterpreted as an unsigned iteration count.
    if ((tlv.value[0] & 0x80) != 0) {
        return false;
    }
    if (tlv.length > 1 && tlv.value[0] == 0 && (tlv.value[1] & 0x80) == 0) {
        return false;
    }
    int start = 0;
    while (start < tlv.length - 1 && tlv.value[start] == 0) {
        ++start;
    }
    const int bytes = tlv.length - start;
    if (bytes > 8) {
        return false;
    }
    quint64 value = 0;
    for (int i = 0; i < bytes; ++i) {
        value = (value << 8) | tlv.value[start + i];
    }
    *out = value;
    return true;
}

int firstSequenceLength(const QByteArray &bytes)
{
    Tlv seq;
    if (!read(bytes, 0, &seq) || seq.tag != 0x30) {
        return -1;
    }
    return seq.totalLength();
}

}  // namespace cert::der
