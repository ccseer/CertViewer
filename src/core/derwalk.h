#pragma once

#include <QByteArray>
#include <QString>
#include <functional>

namespace cert::der {

// Minimal ASN.1 TLV view. Not a general parser: value/header point into the
// owning buffer and are valid only while that buffer is alive.
struct Tlv {
    quint8 tag        = 0;
    const quint8 *value = nullptr;
    int length        = 0;
    int headerLength  = 0;

    int totalLength() const
    {
        return headerLength + length;
    }
    bool constructed() const
    {
        return (tag & 0x20) != 0;
    }
};

// Byte position of a TLV's value (and one past its last value byte) within
// `buf`. Shared by all ASN.1 consumers so bounds checks use one convention.
int valueOffset(const Tlv &tlv, const QByteArray &buf);
int endOffset(const Tlv &tlv, const QByteArray &buf);

// Removes BIT/INTEGER sign padding while preserving a single zero byte.
QByteArray stripLeadingZeros(const QByteArray &bytes);

// Reads one TLV starting at `offset`. Returns false on truncation or when the
// header uses unsupported length forms (indefinite length is never valid DER).
bool read(const QByteArray &buf, int offset, Tlv *out);

// Reads one TLV at `offset` and reports where the next sibling starts.
bool next(const QByteArray &buf, int offset, Tlv *out, int *nextOffset);

// Iterates the direct children of a constructed TLV. Stops at the first
// malformed child and reports whether every child was walked.
bool forEachChild(const QByteArray &buf,
                  const Tlv &parent,
                  const std::function<bool(const Tlv &)> &fn);

// Copies the raw bytes covered by `tlv` out of `buf`.
QByteArray slice(const QByteArray &buf, const Tlv &tlv);
QByteArray sliceValue(const QByteArray &buf, const Tlv &tlv);

// Decodes an OBJECT IDENTIFIER value into dotted form. Empty on failure.
QString oidToString(const quint8 *value, int length);

// Reads an unsigned INTEGER (up to 8 bytes) tolerating a leading 0x00 pad.
bool readUInt(const Tlv &tlv, quint64 *out);

// Total byte length of the first top-level SEQUENCE; -1 when unavailable.
// Used to trim the X509_AUX tail that follows an OpenSSL TRUSTED CERTIFICATE.
int firstSequenceLength(const QByteArray &bytes);

}  // namespace cert::der
