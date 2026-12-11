#include "pfxloader.h"

#include <QHash>
#include <QVarLengthArray>
#include <cstring>
#include <qt_windows.h>

#include "certmodel.h"
#include "derwalk.h"
#include "pemsplitter.h"

namespace cert {

namespace {

using der::Tlv;
using der::endOffset;
using der::next;
using der::oidToString;
using der::read;
using der::readUInt;
using der::valueOffset;

// What the pre-import walk accumulates while it descends the container: the KDF
// cost the anti-DoS guard sums, plus the first algorithm this build cannot name.
// An unrecognised algorithm is not a malformed file, but it is also not a file
// whose password can be judged, so the two have to stay separate.
struct KdfTally {
    quint64 iterations = 0;
    bool unsupported = false;
    QString unsupported_oid;
};

// Clamp above the anti-DoS threshold rather than wrapping at UINT64_MAX: two
// large DER counts must never sum back below the limit.
void addToKdfTotal(KdfTally *tally, quint64 n)
{
    constexpr quint64 cap = kMaxKdfIterations + 1;
    if (tally->iterations >= cap || n >= cap - tally->iterations) {
        tally->iterations = cap;
        return;
    }
    tally->iterations += n;
}

// Records (once) an algorithm identifier outside the set this build can reason
// about. Named for what it means to the caller: the container is not judged.
void markUnsupported(KdfTally *tally, const QString &oid)
{
    if (tally->unsupported) {
        return;
    }
    tally->unsupported     = true;
    tally->unsupported_oid = oid;
}

// Every nested read must stay inside its parent TLV. A zero-length or forged
// child otherwise lets the next walk continue into a sibling's bytes.
bool nextIn(const QByteArray &bytes, int *cursor, int parent_end, Tlv *out)
{
    if (!cursor || *cursor < 0 || parent_end > bytes.size()
        || *cursor >= parent_end) {
        return false;
    }
    int after = 0;
    if (!der::next(bytes, *cursor, out, &after) || after > parent_end
        || endOffset(*out, bytes) > parent_end) {
        return false;
    }
    *cursor = after;
    return true;
}

QByteArray encodeLength(int length)
{
    QByteArray out;
    if (length < 128) {
        out.append(static_cast<char>(length));
        return out;
    }
    int bytes = 0;
    for (int value = length; value > 0; value >>= 8) {
        ++bytes;
    }
    out.append(static_cast<char>(0x80 | bytes));
    for (int i = bytes - 1; i >= 0; --i) {
        out.append(static_cast<char>((length >> (8 * i)) & 0xFF));
    }
    return out;
}

// RFC 7292 permits BER indefinite lengths. Re-encode those containers with
// definite lengths before the bounded walkers; primitive content (including
// embedded certificates) is copied verbatim.
constexpr int kMaxBerDepth = 64;

QByteArray normalizeTlv(const QByteArray &bytes, int *offset, int limit,
                        int depth, bool *ok)
{
    if (!ok || !offset || *offset < 0 || *offset + 2 > limit
        || depth > kMaxBerDepth) {
        if (ok) {
            *ok = false;
        }
        return {};
    }
    const int start   = *offset;
    const quint8 tag  = static_cast<quint8>(bytes.at(start));
    const quint8 byte = static_cast<quint8>(bytes.at(start + 1));
    const bool constructed = (tag & 0x20) != 0;
    int content = 0;
    int content_end = 0;
    bool indefinite = false;
    if (byte == 0x80) {
        if (!constructed) {
            *ok = false;
            return {};
        }
        indefinite = true;
        content    = start + 2;
        content_end = -1;
    }
    else {
        // Short-form lengths have no trailing octets; their value is the
        // length itself, not a count of length bytes.
        const int count = (byte & 0x80) ? (byte & 0x7F) : 0;
        if ((byte & 0x80) && (count == 0 || count > 4)) {
            *ok = false;
            return {};
        }
        if (start + 2 + count > limit) {
            *ok = false;
            return {};
        }
        quint64 length = (byte & 0x80) ? 0 : byte;
        for (int i = 0; i < count; ++i) {
            length = (length << 8)
                     | static_cast<quint8>(bytes.at(start + 2 + i));
        }
        if (length > static_cast<quint64>(limit - start - 2 - count)) {
            *ok = false;
            return {};
        }
        content     = start + 2 + count;
        content_end = content + static_cast<int>(length);
    }

    QByteArray children;
    bool use_children = false;
    if (indefinite) {
        int p = content;
        bool eoc = false;
        while (p + 2 <= limit) {
            if (bytes.at(p) == 0 && bytes.at(p + 1) == 0) {
                content_end = p + 2;
                eoc = true;
                break;
            }
            children += normalizeTlv(bytes, &p, limit, depth + 1, ok);
            if (!*ok) {
                return {};
            }
        }
        if (!eoc) {
            *ok = false;
            return {};
        }
        use_children = true;
    }
    else if (constructed) {
        // A definite constructed value may still carry opaque content. Keep
        // the original bytes unless every child parses cleanly.
        bool children_ok = true;
        int p = content;
        QByteArray trial;
        while (p < content_end) {
            const int before = p;
            trial += normalizeTlv(bytes, &p, content_end, depth + 1,
                                  &children_ok);
            if (!children_ok || p <= before) {
                children_ok = false;
                break;
            }
        }
        if (children_ok) {
            children     = trial;
            use_children = true;
        }
        else {
            // Opaque definite content is legal; do not propagate the trial
            // failure to the caller.
            children_ok = true;
        }
    }

    QByteArray out;
    out.append(static_cast<char>(tag));
    if (!use_children) {
        if (content_end > limit) {
            *ok = false;
            return {};
        }
        out.append(bytes.mid(start + 1, content_end - start - 1));
        *offset = content_end;
        return out;
    }
    out += encodeLength(children.size());
    out += children;
    if (out.size() > bytes.size() * 4 + 64) {
        *ok = false;
        return {};
    }
    *offset = content_end;
    return out;
}

QByteArray normalizeBer(const QByteArray &bytes, bool *ok)
{
    int offset = 0;
    bool valid = true;
    QByteArray out = normalizeTlv(bytes, &offset, bytes.size(), 0, &valid);
    if (!valid || offset != bytes.size()) {
        *ok = false;
        return bytes;
    }
    *ok = true;
    return out;
}

// PKCS#12 [0] EXPLICIT wrappers may carry the inner SEQUENCE directly or inside
// an OCTET STRING (id-data ContentInfo). Accept both forms, bounded by the
// wrapper so a forged length cannot escape its TLV. Both forms hold exactly one
// value: a legal SEQUENCE followed by a junk TLV is not a wrapper this viewer
// can read, and must not reach password verification.
bool unwrapExplicit(const QByteArray &bytes, const Tlv &wrapper, Tlv *inner)
{
    if (!inner || wrapper.tag != 0xA0) {
        return false;
    }
    const int p   = valueOffset(wrapper, bytes);
    const int end = endOffset(wrapper, bytes);
    Tlv candidate;
    int after     = 0;
    // `after` is the offset just past the candidate, so equality also rejects
    // trailing bytes between the value and the end of the wrapper.
    if (!der::next(bytes, p, &candidate, &after) || after != end) {
        return false;
    }
    if (candidate.tag == 0x04) {
        const int q     = valueOffset(candidate, bytes);
        const int q_end = endOffset(candidate, bytes);
        if (q_end > end) {
            return false;
        }
        Tlv nested;
        int nested_after = 0;
        if (!der::next(bytes, q, &nested, &nested_after) || nested.tag != 0x30
            || nested_after != q_end) {
            return false;
        }
        *inner = nested;
        return true;
    }
    if (candidate.tag == 0x30) {
        *inner = candidate;
        return true;
    }
    return false;
}

// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
//
// PBEParameter ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER }
// PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier,
//                             encryptionScheme AlgorithmIdentifier }
// PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER,
//                              keyLength INTEGER OPTIONAL,
//                              prf AlgorithmIdentifier OPTIONAL }
//
// Only the exact openSSL/Windows-recognised shapes contribute to the tally, so
// a certificate serial inside an unrelated SEQUENCE can never be mistaken for
// an iteration count.
// PKCS#12 and PKCS#5 v1 PBE OIDs whose parameters are PBEParameter
// { salt OCTET STRING, iterationCount INTEGER }.
bool isSupportedPbeOid(const QString &alg)
{
    return alg == QLatin1String("1.2.840.113549.1.12.1.1")  // SHA-128 RC4
           || alg == QLatin1String("1.2.840.113549.1.12.1.2")  // SHA-40 RC4
           || alg == QLatin1String("1.2.840.113549.1.12.1.3")  // SHA 3DES
           || alg == QLatin1String("1.2.840.113549.1.12.1.4")  // SHA 2DES
           || alg == QLatin1String("1.2.840.113549.1.12.1.5")  // SHA-128 RC2
           || alg == QLatin1String("1.2.840.113549.1.12.1.6")  // SHA-40 RC2
           || alg == QLatin1String("1.2.840.113549.1.5.3")  // MD5 DES
           || alg == QLatin1String("1.2.840.113549.1.5.6")  // MD5 RC2
           || alg == QLatin1String("1.2.840.113549.1.5.10")  // SHA-1 DES
           || alg == QLatin1String("1.2.840.113549.1.5.11");  // SHA-1 RC2
}

// Digest algorithms Crypt32 accepts as a PKCS#12 MAC.
bool isSupportedMacDigest(const QString &alg)
{
    return alg == QLatin1String("1.3.14.3.2.26")            // SHA-1
           || alg == QLatin1String("2.16.840.1.101.3.4.2.1")   // SHA-256
           || alg == QLatin1String("2.16.840.1.101.3.4.2.2")   // SHA-384
           || alg == QLatin1String("2.16.840.1.101.3.4.2.3")   // SHA-512
           || alg == QLatin1String("2.16.840.1.101.3.4.2.4")   // SHA-224
           || alg == QLatin1String("1.2.840.113549.2.5");  // MD5 (legacy files)
}

// Content-encryption schemes Crypt32 opens inside a PBES2 container.
bool isSupportedEncryptionOid(const QString &alg)
{
    return alg == QLatin1String("2.16.840.1.101.3.4.1.2")   // AES-128-CBC
           || alg == QLatin1String("2.16.840.1.101.3.4.1.22")  // AES-192-CBC
           || alg == QLatin1String("2.16.840.1.101.3.4.1.42")  // AES-256-CBC
           || alg == QLatin1String("1.2.840.113549.3.7")    // 3DES-CBC
           || alg == QLatin1String("1.2.840.113549.3.2")    // RC2-CBC
           || alg == QLatin1String("1.2.840.113549.3.4")    // RC4 (legacy files)
           || alg == QLatin1String("1.3.14.3.2.7");  // DES-CBC
}

// PBKDF2 PRFs Crypt32 exposes through a PKCS#12 container.
bool isSupportedPrfOid(const QString &alg)
{
    return alg == QLatin1String("1.2.840.113549.2.7")    // hmacWithSHA1
           || alg == QLatin1String("1.2.840.113549.2.8")    // hmacWithSHA224
           || alg == QLatin1String("1.2.840.113549.2.9")    // hmacWithSHA256
           || alg == QLatin1String("1.2.840.113549.2.10")   // hmacWithSHA384
           || alg == QLatin1String("1.2.840.113549.2.11");  // hmacWithSHA512
}

// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }.
// The OID is read through nextIn(), so it is bounded by *this* sequence: a
// forged length cannot borrow bytes from the field that follows it.
bool readAlgorithmOid(const QByteArray &bytes, const Tlv &algorithm_id,
                      QString *oid, int *after_oid = nullptr)
{
    if (algorithm_id.tag != 0x30) {
        return false;
    }
    int p     = valueOffset(algorithm_id, bytes);
    Tlv value;
    if (!nextIn(bytes, &p, endOffset(algorithm_id, bytes), &value)
        || value.tag != 0x06) {
        return false;
    }
    if (oid) {
        *oid = der::oidToString(value.value, value.length);
    }
    if (after_oid) {
        *after_oid = p;
    }
    return true;
}

bool addKdfIterations(const QByteArray &bytes, const Tlv &algorithm_id,
                      KdfTally *tally, int depth)
{
    if (depth > 4) {
        return false;
    }
    QString alg;
    int next = 0;
    if (!readAlgorithmOid(bytes, algorithm_id, &alg, &next)) {
        return false;
    }
    const bool pbes2  = alg == QLatin1String("1.2.840.113549.1.5.13");
    const bool pbkdf2 = alg == QLatin1String("1.2.840.113549.1.5.12");
    if (!pbes2 && !pbkdf2 && !isSupportedPbeOid(alg)) {
        // No KDF score to apply, but also no basis for a password verdict: the
        // container cannot be opened by this build's Crypt32.
        markUnsupported(tally, alg);
        return true;
    }

    // A recognised KDF/PBE has mandatory parameters; their absence means the
    // container is malformed, not that the iteration count is zero.
    const int end = endOffset(algorithm_id, bytes);
    Tlv params;
    if (!nextIn(bytes, &next, end, &params) || params.tag != 0x30) {
        return false;
    }

    if (pbes2) {
        // PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier,
        //                             encryptionScheme AlgorithmIdentifier }.
        const int p_base = valueOffset(params, bytes);
        const int p_end  = p_base + params.length;
        int cursor       = p_base;
        Tlv kdf;
        Tlv encryption;
        if (!nextIn(bytes, &cursor, p_end, &kdf) || kdf.tag != 0x30
            || !nextIn(bytes, &cursor, p_end, &encryption)
            || encryption.tag != 0x30) {
            return false;
        }
        // Both AlgorithmIdentifiers must be the only members of the sequence.
        if (cursor != p_end) {
            return false;
        }
        // The scheme the derived key is used with is outside the KDF tally, but
        // an unrecognised one still makes the container unopenable.
        QString scheme_oid;
        if (readAlgorithmOid(bytes, encryption, &scheme_oid)
            && !isSupportedEncryptionOid(scheme_oid)) {
            markUnsupported(tally, scheme_oid);
        }
        return addKdfIterations(bytes, kdf, tally, depth + 1);
    }
    if (pbkdf2) {
        // PBKDF2-params: salt (OCTET STRING or AlgorithmIdentifier),
        // iterationCount INTEGER, keyLength INTEGER OPTIONAL,
        // prf AlgorithmIdentifier OPTIONAL. keyLength is optional *and routinely
        // omitted* (OpenSSL, and anything using a fixed-length cipher such as
        // AES-CBC), which puts prf at position 2 — so both positions have to be
        // inspected, and the whole list is walked so the prf is never skipped.
        int q = valueOffset(params, bytes);
        const int p_end = q + params.length;
        int field       = 0;
        bool counted    = false;
        bool prf_seen   = false;
        while (q < p_end) {
            Tlv member;
            if (!nextIn(bytes, &q, p_end, &member)) {
                return false;
            }
            // Nothing may follow the prf: a member after it is a keyLength (or
            // something else) in a position RFC 8018 does not define.
            if (prf_seen) {
                return false;
            }
            if (field == 1 && member.tag == 0x02) {
                quint64 n = 0;
                if (!der::readUInt(member, &n)) {
                    return false;
                }
                addToKdfTotal(tally, n);
                counted = true;
            }
            else if ((field == 2 || field == 3) && member.tag == 0x30) {
                // The prf AlgorithmIdentifier; a PRF this build cannot name is
                // as unopenable as an unknown cipher.
                QString prf_oid;
                if (readAlgorithmOid(bytes, member, &prf_oid)
                    && !isSupportedPrfOid(prf_oid)) {
                    markUnsupported(tally, prf_oid);
                }
                prf_seen = true;
            }
            ++field;
        }
        return counted;
    }

    // PBEParameter: salt OCTET STRING, iterationCount INTEGER.
    int q = valueOffset(params, bytes);
    const int p_end = q + params.length;
    Tlv salt;
    Tlv count;
    if (!der::next(bytes, q, &salt, &q) || !der::next(bytes, q, &count, nullptr)
        || salt.tag != 0x04 || count.tag != 0x02
        || endOffset(count, bytes) > p_end) {
        return false;
    }
    quint64 n = 0;
    if (!der::readUInt(count, &n)) {
        return false;
    }
    addToKdfTotal(tally, n);
    return true;
}

// EncryptedData ::= SEQUENCE { version INTEGER,
//                              encryptedContentInfo EncryptedContentInfo,
//                              unprotectedAttrs [1] OPTIONAL }
bool scanEncryptedData(const QByteArray &bytes, const Tlv &explicit_content,
                       KdfTally *tally)
{
    Tlv seq;
    if (!unwrapExplicit(bytes, explicit_content, &seq)) {
        return false;
    }
    const int end = endOffset(seq, bytes);
    int q         = valueOffset(seq, bytes);

    Tlv version;
    Tlv info;
    if (!nextIn(bytes, &q, end, &version) || version.tag != 0x02
        || !nextIn(bytes, &q, end, &info) || info.tag != 0x30) {
        return false;
    }

    // EncryptedContentInfo ::= SEQUENCE { contentType OID,
    //   contentEncryptionAlgorithm AlgorithmIdentifier,
    //   encryptedContent [0] IMPLICIT OCTET STRING OPTIONAL }
    int r              = valueOffset(info, bytes);
    const int info_end = endOffset(info, bytes);
    Tlv content_type;
    Tlv algorithm;
    if (!nextIn(bytes, &r, info_end, &content_type)
        || content_type.tag != 0x06
        || !nextIn(bytes, &r, info_end, &algorithm)
        || algorithm.tag != 0x30) {
        return false;
    }
    if (r < info_end) {
        // Only the optional encryptedContent may follow the algorithm, and it
        // has to be the last member of the sequence.
        Tlv content;
        if (!nextIn(bytes, &r, info_end, &content)
            || (content.tag != 0x80 && content.tag != 0xA0)
            || r != info_end) {
            return false;
        }
    }
    return addKdfIterations(bytes, algorithm, tally, 0);
}

// SafeContents ::= SEQUENCE OF SafeBag
// SafeBag ::= SEQUENCE { bagId OID, bagValue [0] EXPLICIT, attrs SET OPTIONAL }
// pkcs8ShroudedKeyBag (1.2.840.113549.1.12.10.1.2) exposes
// EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm, encryptedData }
bool scanSafeContents(const QByteArray &bytes, const Tlv &explicit_content,
                      KdfTally *tally)
{
    Tlv seq;
    if (!unwrapExplicit(bytes, explicit_content, &seq)) {
        return false;
    }
    const int end = endOffset(seq, bytes);
    int q         = valueOffset(seq, bytes);
    while (q < end) {
        Tlv bag;
        if (!nextIn(bytes, &q, end, &bag) || bag.tag != 0x30) {
            return false;
        }
        const int bag_end = endOffset(bag, bytes);
        int b             = valueOffset(bag, bytes);
        Tlv bag_id;
        Tlv bag_value;
        if (!nextIn(bytes, &b, bag_end, &bag_id) || bag_id.tag != 0x06
            || !nextIn(bytes, &b, bag_end, &bag_value)
            || bag_value.tag != 0xA0) {
            return false;
        }
        if (der::oidToString(bag_id.value, bag_id.length)
            == QLatin1String("1.2.840.113549.1.12.10.1.2")) {
            int v   = valueOffset(bag_value, bytes);
            Tlv epki;
            if (!nextIn(bytes, &v, endOffset(bag_value, bytes), &epki)
                || epki.tag != 0x30) {
                return false;
            }
            int e = valueOffset(epki, bytes);
            Tlv algorithm;
            if (!nextIn(bytes, &e, endOffset(epki, bytes), &algorithm)
                || algorithm.tag != 0x30) {
                return false;
            }
            if (!addKdfIterations(bytes, algorithm, tally, 0)) {
                return false;
            }
        }
    }
    return true;
}

// DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier,
//                           digest OCTET STRING }
// MacData.mac is a DigestInfo, not just any SEQUENCE: a container whose mac
// field has another shape cannot be imported and must not reach a password
// prompt.
bool isDigestInfo(const QByteArray &bytes, const Tlv &member, int parent_end,
                  QString *digest_oid = nullptr)
{
    const int digest_end = endOffset(member, bytes);
    if (member.tag != 0x30 || digest_end > parent_end) {
        return false;
    }
    int d = valueOffset(member, bytes);
    Tlv algorithm;
    Tlv digest;
    if (!nextIn(bytes, &d, digest_end, &algorithm) || algorithm.tag != 0x30
        || !nextIn(bytes, &d, digest_end, &digest) || digest.tag != 0x04
        || d != digest_end) {
        return false;
    }
    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID,
    //                                    parameters ANY OPTIONAL }
    int a              = valueOffset(algorithm, bytes);
    const int algo_end = endOffset(algorithm, bytes);
    Tlv oid;
    if (!nextIn(bytes, &a, algo_end, &oid) || oid.tag != 0x06) {
        return false;
    }
    if (digest_oid) {
        *digest_oid = der::oidToString(oid.value, oid.length);
    }
    if (a < algo_end) {
        Tlv parameters;
        if (!nextIn(bytes, &a, algo_end, &parameters) || a != algo_end) {
            return false;
        }
    }
    return true;
}

// PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo,
//                    macData MacData OPTIONAL }
// ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
// MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING,
//                        iterations INTEGER DEFAULT 1 }
bool walkOuter(const QByteArray &bytes, Tlv *auth_safe, quint64 *mac_iterations,
               KdfTally *tally)
{
    Tlv pfx;
    if (!der::read(bytes, 0, &pfx) || pfx.tag != 0x30) {
        return false;
    }
    const int base = valueOffset(pfx, bytes);
    const int end  = base + pfx.length;
    int offset     = base;

    Tlv item;
    if (!nextIn(bytes, &offset, end, &item) || item.tag != 0x02) {
        return false;  // version
    }
    // RFC 7292 fixes the PFX version at 3; another value is a different
    // structure, not a PFX this viewer can import.
    quint64 version = 0;
    if (!der::readUInt(item, &version) || version != 3) {
        return false;
    }
    if (!nextIn(bytes, &offset, end, &item) || item.tag != 0x30) {
        return false;  // authSafe
    }
    *auth_safe = item;

    if (offset == end) {
        return true;  // macData is optional
    }

    Tlv mac;
    int mac_offset = offset;
    if (!nextIn(bytes, &mac_offset, end, &mac) || mac.tag != 0x30
        || endOffset(mac, bytes) != end) {
        return false;
    }
    const int mac_base = valueOffset(mac, bytes);
    const int mac_end  = endOffset(mac, bytes);
    mac_offset         = mac_base;
    // MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING,
    //                        iterations INTEGER DEFAULT 1 }. An omitted field
    // still costs one iteration, so the default must be counted.
    *mac_iterations = 1;
    int field       = 0;
    while (mac_offset < mac_end) {
        Tlv member;
        if (!nextIn(bytes, &mac_offset, mac_end, &member)) {
            return false;
        }
        if (field == 0) {
            QString mac_oid;
            if (!isDigestInfo(bytes, member, mac_end, &mac_oid)) {
                return false;
            }
            // A MAC digest this build cannot compute makes every later password
            // check meaningless; record it so the verdict is not "wrong
            // password".
            if (!isSupportedMacDigest(mac_oid)) {
                markUnsupported(tally, mac_oid);
            }
        }
        else if (field == 1) {
            if (member.tag != 0x04) {
                return false;  // macSalt
            }
        }
        else if (field == 2) {
            if (member.tag != 0x02) {
                return false;
            }
            quint64 n = 0;
            if (!der::readUInt(member, &n)) {
                return false;
            }
            *mac_iterations = n;
        }
        else {
            return false;  // no fourth member exists in MacData
        }
        ++field;
    }
    // RFC 7292 lets a conforming encoder omit the default iterations, so 2 or 3
    // members are both valid; fewer than 2 is malformed.
    return field >= 2;
}

// authSafe ContentInfo wraps AuthenticatedSafe ::= SEQUENCE OF ContentInfo.
// Seq ::= SEQUENCE OF TLV, used for the outer AuthenticatedSafe list.
bool walkAuthenticatedSafe(const QByteArray &bytes, const Tlv &auth_safe,
                           KdfTally *tally)
{
    int p = valueOffset(auth_safe, bytes);
    const int end = p + auth_safe.length;

    Tlv content_type;
    Tlv content;
    if (!nextIn(bytes, &p, end, &content_type) || content_type.tag != 0x06
        || !nextIn(bytes, &p, end, &content) || content.tag != 0xA0) {
        return false;
    }
    // The outer ContentInfo of a PFX is always id-data; any other content type
    // means these bytes are not the structure this walker understands.
    if (der::oidToString(content_type.value, content_type.length)
        != QLatin1String("1.2.840.113549.1.7.1")) {
        return false;
    }
    if (p != end) {
        return false;  // trailing bytes inside the ContentInfo
    }

    // ContentInfo content is [0] EXPLICIT wrapping AuthenticatedSafe, either
    // directly or through an id-data OCTET STRING.
    Tlv authenticated_safe;
    if (!unwrapExplicit(bytes, content, &authenticated_safe)) {
        return false;
    }

    const int safe_base = valueOffset(authenticated_safe, bytes);
    const int safe_end  = endOffset(authenticated_safe, bytes);
    int q               = safe_base;
    while (q < safe_end) {
        Tlv ci;
        if (!nextIn(bytes, &q, safe_end, &ci) || ci.tag != 0x30) {
            return false;
        }
        int c            = valueOffset(ci, bytes);
        const int ci_end = endOffset(ci, bytes);
        Tlv oid;
        Tlv ci_content;
        if (!nextIn(bytes, &c, ci_end, &oid) || oid.tag != 0x06
            || !nextIn(bytes, &c, ci_end, &ci_content)
            || ci_content.tag != 0xA0) {
            return false;
        }
        if (c != ci_end) {
            return false;  // ContentInfo carries exactly two members
        }
        const QString type = der::oidToString(oid.value, oid.length);
        bool valid = true;
        if (type == QLatin1String("1.2.840.113549.1.7.6")) {
            valid = scanEncryptedData(bytes, ci_content, tally);
        }
        else if (type == QLatin1String("1.2.840.113549.1.7.1")) {
            valid = scanSafeContents(bytes, ci_content, tally);
        }
        if (!valid) {
            return false;
        }
        q = endOffset(ci, bytes);
    }
    return true;
}

}  // namespace

PfxBlob makePfxBlob(const QByteArray &bytes)
{
    PfxBlob out;
    out.holder      = bytes;
    out.blob.cbData = static_cast<DWORD>(out.holder.size());
    out.blob.pbData = reinterpret_cast<BYTE *>(out.holder.data());
    return out;
}

PfxScan scanPfx(const QByteArray &bytes)
{
    PfxScan scan;
    bool ber_ok = false;
    const QByteArray normalized = normalizeBer(bytes, &ber_ok);
    if (!ber_ok) {
        scan.error = QStringLiteral("Corrupted PKCS#12");
        return scan;
    }
    Tlv auth_safe;
    quint64 mac_iterations = 0;
    KdfTally tally;
    if (!walkOuter(normalized, &auth_safe, &mac_iterations, &tally)) {
        scan.error = QStringLiteral("Corrupted PKCS#12");
        return scan;
    }
    // The outer SEQUENCE alone is not enough: a truncated or malformed
    // AuthenticatedSafe must be rejected before password verification, or the
    // viewer offers a password prompt for a file that can never be imported.
    scan.ok = walkAuthenticatedSafe(normalized, auth_safe, &tally);
    if (!scan.ok) {
        scan.error = QStringLiteral("Corrupted PKCS#12");
        return scan;
    }
    addToKdfTotal(&tally, mac_iterations);
    scan.iterationTotal          = tally.iterations;
    scan.iterationsOverLimit     = scan.iterationTotal > kMaxKdfIterations;
    scan.unsupportedAlgorithm    = tally.unsupported;
    scan.unsupportedAlgorithmOid = tally.unsupported_oid;
    return scan;
}

namespace {

// Only these two codes mean "the password is wrong". Everything else (NTE_*,
// CRYPT_E_*, provider failures) describes a container that could not be
// evaluated at all. Measured on this platform: a wrong password is
// ERROR_INVALID_PASSWORD (86) for legacy and PBES2 containers alike, while a
// truncated container reports CRYPT_E_ASN1_EOD (0x80092002). NOTE: an
// unsupported MAC algorithm also reports 86 with the *correct* password, which
// is why scanPfx() classifies the algorithms separately instead of trusting the
// error code alone.
PfxPasswordVerdict verdictFromLastError()
{
    const DWORD err = GetLastError();
    if (err == ERROR_INVALID_PASSWORD || err == ERROR_WRONG_PASSWORD) {
        return PfxPasswordVerdict::BadPassword;
    }
    return PfxPasswordVerdict::Rejected;
}

}  // namespace

PfxPasswordVerdict probeEmptyPassword(CRYPT_DATA_BLOB *blob,
                                      EmptyPasswordForm *opened_with)
{
    if (!blob) {
        return PfxPasswordVerdict::Rejected;
    }
    // NULL and L"" are both legal and may behave differently; either opening
    // counts as "no password set".
    SetLastError(ERROR_SUCCESS);
    if (PFXVerifyPassword(blob, nullptr, 0)) {
        if (opened_with) {
            *opened_with = EmptyPasswordForm::NullPointer;
        }
        return PfxPasswordVerdict::Verified;
    }
    const PfxPasswordVerdict null_verdict = verdictFromLastError();
    SetLastError(ERROR_SUCCESS);
    if (PFXVerifyPassword(blob, L"", 0)) {
        if (opened_with) {
            *opened_with = EmptyPasswordForm::EmptyString;
        }
        return PfxPasswordVerdict::Verified;
    }
    const PfxPasswordVerdict empty_verdict = verdictFromLastError();
    // One structural failure is enough: both probes read the same blob, so a
    // container that cannot be evaluated must not be reported as "needs a
    // password" and then as "wrong password" for every retry.
    if (null_verdict == PfxPasswordVerdict::Rejected
        || empty_verdict == PfxPasswordVerdict::Rejected) {
        return PfxPasswordVerdict::Rejected;
    }
    return PfxPasswordVerdict::BadPassword;
}

bool opensWithEmptyPassword(CRYPT_DATA_BLOB *blob, EmptyPasswordForm *opened_with)
{
    return probeEmptyPassword(blob, opened_with) == PfxPasswordVerdict::Verified;
}

PfxPasswordVerdict checkPfxPassword(CRYPT_DATA_BLOB *blob,
                                    const QString &password)
{
    if (!blob || password.isEmpty()) {
        return PfxPasswordVerdict::Rejected;
    }
    QVarLengthArray<wchar_t> private_copy(password.size() + 1);
    std::memcpy(private_copy.data(), password.utf16(),
                static_cast<size_t>(password.size()) * sizeof(wchar_t));
    private_copy[password.size()] = L'\0';
    SetLastError(ERROR_SUCCESS);
    const BOOL ok = PFXVerifyPassword(blob, private_copy.constData(), 0);
    const PfxPasswordVerdict verdict
        = ok ? PfxPasswordVerdict::Verified : verdictFromLastError();
    SecureZeroMemory(private_copy.data(),
                     static_cast<SIZE_T>(private_copy.size()) * sizeof(wchar_t));
    return verdict;
}


HCERTSTORE importPfx(CRYPT_DATA_BLOB *blob, const QString &password,
                     EmptyPasswordForm empty_form)
{
    const wchar_t *pass = nullptr;
    QVarLengthArray<wchar_t> private_copy;
    if (!password.isEmpty()) {
        private_copy.resize(password.size() + 1);
        std::memcpy(private_copy.data(), password.utf16(),
                    static_cast<size_t>(password.size()) * sizeof(wchar_t));
        private_copy[password.size()] = L'\0';
        pass = private_copy.constData();
    }
    else if (empty_form == EmptyPasswordForm::EmptyString) {
        pass = L"";
    }
    // PKCS12_IMPORT_SILENT: a container that names a third-party CSP/KSP must
    // not raise a provider UI from inside the preview process. Without it the
    // import can show a consent/PIN surface the plugin never intended to expose.
    HCERTSTORE store = PFXImportCertStore(
        blob, pass, PKCS12_NO_PERSIST_KEY | PKCS12_IMPORT_SILENT);
    if (!private_copy.isEmpty()) {
        SecureZeroMemory(private_copy.data(),
                         static_cast<SIZE_T>(private_copy.size())
                             * sizeof(wchar_t));
    }
    return store;
}

namespace {

// Frees whatever CryptAcquireCertificatePrivateKey handed back, following the
// key-spec + caller-free contract. Getting this wrong leaks a provider per
// certificate on every preview.
void releaseAcquiredKey(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE handle, DWORD key_spec,
                        BOOL caller_free)
{
    if (!caller_free || !handle) {
        return;
    }
    if (key_spec == CERT_NCRYPT_KEY_SPEC) {
        NCryptFreeObject(handle);
    }
    else {
        CryptReleaseContext(handle, 0);
    }
}

}  // namespace

KeyProbe probePrivateKey(PCCERT_CONTEXT ctx)
{
    if (!ctx) {
        return KeyProbe::Absent;
    }
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE handle = 0;
    DWORD key_spec                         = 0;
    BOOL caller_free                       = FALSE;
    // NO_HEALING is what keeps this a question about the file: without it
    // Windows may recreate the certificate-to-key association from the host
    // store, and a certificate-only container would report a key it never
    // supplied.
    const BOOL ok = CryptAcquireCertificatePrivateKey(
        ctx,
        CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG
            | CRYPT_ACQUIRE_NO_HEALING,
        nullptr, &handle, &key_spec, &caller_free);
    if (ok) {
        releaseAcquiredKey(handle, key_spec, caller_free);
        return KeyProbe::Available;
    }

    // A failure now has two possible meanings. A key that exists but cannot be
    // handed out (locked token, disabled provider, wrong user) still leaves a
    // key property on the certificate, and must report "present · not
    // verified". No property at all means this container supplied no key for
    // this certificate, and healing is exactly what would have invented one.
    DWORD size = 0;
    if (CertGetCertificateContextProperty(ctx, CERT_KEY_CONTEXT_PROP_ID,
                                          nullptr, &size)
        || CertGetCertificateContextProperty(ctx,
                                              CERT_NCRYPT_KEY_HANDLE_PROP_ID,
                                              nullptr, &size)
        || CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID,
                                             nullptr, &size)
        || CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_HANDLE_PROP_ID,
                                             nullptr, &size)) {
        return KeyProbe::Unavailable;
    }
    return KeyProbe::Absent;
}

void collectStoreKeys(CertBundle *bundle, HCERTSTORE store)
{
    if (!bundle || !store) {
        return;
    }
    // Index the node encodings once. Matching every store key against every node
    // compared ~1 KB buffers pairwise (~1M comparisons on a 1000-certificate
    // container) inside the import worker; a hash of the same DER makes the
    // lookup one pass plus one hash per key.
    QHash<QByteArray, int> by_der;
    by_der.reserve(bundle->nodes.size());
    for (int i = 0; i < bundle->nodes.size(); ++i) {
        by_der.insert(bundle->nodes.at(i).info.der, i);
    }
    // Certificates and keys are bound inside the store, so no byte comparison is
    // possible or needed; the presence/availability of the handle is the answer.
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        const KeyProbe probe = probePrivateKey(ctx);
        if (probe == KeyProbe::Absent) {
            continue;
        }
        if (bundle->keys.size() >= kMaxPrivateKeyBlocks) {
            ++bundle->omittedKeys;
            continue;
        }
        PrivateKeyInfo key;
        key.blockType = QStringLiteral("PKCS#12");
        key.encrypted = false;
        key.storeBound = true;
        key.match     = probe == KeyProbe::Available ? KeyMatch::Verified
                                                     : KeyMatch::Unverified;
        key.algorithm = QStringLiteral("CNG");
        // Match to the store certificate with the same encoding, so the tree can
        // badge the node that owns it.
        const QByteArray der(reinterpret_cast<const char *>(ctx->pbCertEncoded),
                             static_cast<int>(ctx->cbCertEncoded));
        const int node_index = by_der.value(der, -1);
        if (node_index >= 0) {
            key.matchedCertIndex = node_index;
            if (probe == KeyProbe::Available) {
                bundle->nodes[node_index].keyMatch = true;
            }
        }
        bundle->keys.append(key);
    }
}

}  // namespace cert
