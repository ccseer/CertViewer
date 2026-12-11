#include "keymatcher.h"

#include "derwalk.h"
#include "securebytes.h"

namespace cert {

namespace {

constexpr auto kOidRsaEncryption = "1.2.840.113549.1.1.1";
constexpr auto kOidEcPublicKey   = "1.2.840.10045.2.1";
constexpr auto kOidDsaPublicKey  = "1.2.840.10040.4.1";
constexpr auto kOidEd25519       = "1.3.101.112";
constexpr auto kOidEcP521        = "1.3.132.0.35";

using der::valueOffset;

QString algorithmOf(const der::Tlv &algorithm_id, const QByteArray &bytes,
                    QByteArray *params)
{
    int p    = valueOffset(algorithm_id, bytes);
    der::Tlv oid;
    int next = 0;
    if (!der::next(bytes, p, &oid, &next) || oid.tag != 0x06) {
        return {};
    }
    if (params) {
        // EC parameters are a namedCurve OBJECT IDENTIFIER (0x06), never a
        // SEQUENCE; restricting to 0x30 here would drop the curve OID for every
        // PKCS#8 EC key and make the curve check vacuous.
        params->clear();
        der::Tlv p_tlv;
        if (der::next(bytes, next, &p_tlv, nullptr)) {
            // Keep the full TLV: consumers decode the OID with der::read(),
            // which needs the 0x06 tag and length, not just the value bytes.
            *params = der::slice(bytes, p_tlv);
        }
    }
    return der::oidToString(oid.value, oid.length);
}

// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
bool readRsaPublic(const QByteArray &der, QByteArray *modulus, QByteArray *exponent)
{
    der::Tlv pub;
    if (!der::read(der, 0, &pub) || pub.tag != 0x30) {
        return false;
    }
    int p        = valueOffset(pub, der);
    const int end = p + pub.length;
    der::Tlv n;
    der::Tlv e;
    if (!der::next(der, p, &n, &p) || n.tag != 0x02
        || !der::next(der, p, &e, nullptr) || e.tag != 0x02
        || valueOffset(e, der) + e.length > end) {
        return false;
    }
    *modulus  = der::stripLeadingZeros(der::sliceValue(der, n));
    *exponent = der::stripLeadingZeros(der::sliceValue(der, e));
    return !modulus->isEmpty() && !exponent->isEmpty();
}

bool bitStringInner(const QByteArray &der, const der::Tlv &bits, QByteArray *out)
{
    if (bits.tag != 0x03 || bits.length < 1 || !bits.value) {
        return false;
    }
    // The value pointer must sit inside the buffer this TLV came from; a
    // crafted length field can otherwise describe a 2 GB slice of a 1 KB file.
    const int start = valueOffset(bits, der);
    if (start < 0 || bits.length > der.size() - start) {
        return false;
    }
    *out = QByteArray(reinterpret_cast<const char *>(bits.value + 1),
                      bits.length - 1);
    return true;
}

struct Spki {
    QString algorithm;
    QByteArray params;
    QByteArray key_bits;  // BIT STRING payload without the unused-bits byte
    bool ok = false;
};

bool parseSpki(const QByteArray &spki, Spki *out)
{
    der::Tlv seq;
    if (!der::read(spki, 0, &seq) || seq.tag != 0x30) {
        return false;
    }
    int p = valueOffset(seq, spki);
    der::Tlv alg;
    der::Tlv bits;
    if (!der::next(spki, p, &alg, &p) || alg.tag != 0x30
        || !der::next(spki, p, &bits, nullptr) || bits.tag != 0x03) {
        return false;
    }
    out->algorithm = algorithmOf(alg, spki, &out->params);
    if (!bitStringInner(spki, bits, &out->key_bits)) {
        return false;
    }
    out->ok = true;
    return true;
}

// PrivateKeyInfo ::= SEQUENCE { version, privateKeyAlgorithm,
//                                privateKey OCTET STRING, ... }
bool unwrapPkcs8(const QByteArray &der, QString *algorithm, QByteArray *params,
                 QByteArray *inner)
{
    der::Tlv seq;
    if (!der::read(der, 0, &seq) || seq.tag != 0x30) {
        return false;
    }
    int p = valueOffset(seq, der);
    der::Tlv version;
    der::Tlv alg;
    der::Tlv key;
    if (!der::next(der, p, &version, &p) || version.tag != 0x02
        || !der::next(der, p, &alg, &p) || alg.tag != 0x30
        || !der::next(der, p, &key, nullptr) || key.tag != 0x04) {
        return false;
    }
    *algorithm = algorithmOf(alg, der, params);
    *inner     = der::sliceValue(der, key);
    return true;
}

// PKCS#1 RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent,
// privateExponent, prime1, prime2, exponent1, exponent2, coefficient, ... }
// A truncated key with only the public values is not a private key and must
// never produce a "matches certificate" verdict.
bool readRsaPrivate(const QByteArray &der, QByteArray *modulus,
                    QByteArray *exponent, int *bits)
{
    der::Tlv seq;
    if (!der::read(der, 0, &seq) || seq.tag != 0x30) {
        return false;
    }
    int p = valueOffset(seq, der);
    const int end = p + seq.length;
    der::Tlv version;
    der::Tlv n;
    der::Tlv e;
    der::Tlv d;
    der::Tlv prime1;
    der::Tlv prime2;
    der::Tlv exp1;
    der::Tlv exp2;
    der::Tlv coefficient;
    if (!der::next(der, p, &version, &p) || version.tag != 0x02
        || !der::next(der, p, &n, &p) || n.tag != 0x02
        || !der::next(der, p, &e, &p) || e.tag != 0x02
        || !der::next(der, p, &d, &p) || d.tag != 0x02
        || !der::next(der, p, &prime1, &p) || prime1.tag != 0x02
        || !der::next(der, p, &prime2, &p) || prime2.tag != 0x02
        || !der::next(der, p, &exp1, &p) || exp1.tag != 0x02
        || !der::next(der, p, &exp2, &p) || exp2.tag != 0x02
        || !der::next(der, p, &coefficient, nullptr)
        || coefficient.tag != 0x02
        || valueOffset(coefficient, der) + coefficient.length > end) {
        return false;
    }
    // A truncated key keeps only its public values; an empty private exponent
    // is the structural test, and taking it as a length avoids copying the
    // scalar into a temporary that is freed without scrubbing.
    if (d.length <= 0) {
        return false;
    }
    *modulus  = der::stripLeadingZeros(der::sliceValue(der, n));
    *exponent = der::stripLeadingZeros(der::sliceValue(der, e));
    if (bits) {
        *bits = modulus->size() * 8;
    }
    return !modulus->isEmpty() && !exponent->isEmpty();
}

// A P-521 scalar occupies 66 octets; eight unused leading bits must not be
// presented as 528 key bits.
void normalizeEcBits(int *bits, const QByteArray &curve_oid)
{
    if (bits && *bits == 528 && curve_oid == QByteArray(kOidEcP521)) {
        *bits = 521;
    }
}

// An EC point is an uncompressed (0x04), compressed (0x02/0x03) or hybrid
// (0x06/0x07) octet string. A [1] BIT STRING holding only the unused-bits byte
// leaves an empty payload, which must never be compared as if it were a point.
bool validEcPoint(const QByteArray &point)
{
    if (point.size() < 2) {
        return false;
    }
    const quint8 lead = static_cast<quint8>(point.at(0));
    return lead == 0x02 || lead == 0x03 || lead == 0x04 || lead == 0x06
           || lead == 0x07;
}

// A point split into the coordinates its encoding actually carries. Compressed
// points (0x02/0x03) hold X only; uncompressed and hybrid points hold X and Y.
struct EcPoint {
    quint8 lead = 0;
    QByteArray x;
    QByteArray y;
    bool has_y  = false;
};

bool splitEcPoint(const QByteArray &point, EcPoint *out)
{
    if (!out || !validEcPoint(point)) {
        return false;
    }
    out->lead = static_cast<quint8>(point.at(0));
    // Every legal form is lead-byte || fixed-width coordinates; a length that
    // cannot be split that way describes a point we must not compare.
    const int payload = point.size() - 1;
    const bool full   = out->lead == 0x04 || out->lead == 0x06
                      || out->lead == 0x07;
    if (full && payload % 2 == 0) {
        const int half = payload / 2;
        out->x        = point.mid(1, half);
        out->y        = point.mid(1 + half, half);
        out->has_y    = true;
    }
    else if (!full && payload > 0) {
        out->x = point.mid(1);
    }
    else {
        return false;
    }
    return !out->x.isEmpty();
}

enum class PointVerdict { Match, Mismatch, Undecidable };

// Compares a private key's embedded public point against the certificate's SPKI
// point. Byte equality alone is wrong here: the same key exported with a
// compressed point carries X but no Y, so an uncompressed certificate point
// would report a false Mismatch. X plus the Y parity that the compressed lead
// byte encodes identifies the point exactly, so no decompression is needed.
PointVerdict compareEcPoints(const QByteArray &key_point,
                            const QByteArray &cert_point)
{
    EcPoint a;
    EcPoint b;
    if (!splitEcPoint(key_point, &a) || !splitEcPoint(cert_point, &b)) {
        return PointVerdict::Undecidable;
    }
    // Same curve means same field size, so the X coordinates are comparable as
    // raw byte strings (no leading-zero padding is involved).
    if (a.x.size() != b.x.size() || a.x != b.x) {
        return PointVerdict::Mismatch;
    }
    if (a.has_y && b.has_y) {
        return a.y == b.y ? PointVerdict::Match : PointVerdict::Mismatch;
    }
    if (!a.has_y && !b.has_y) {
        // Both omit Y, so only the sign prefix can tell the two points apart.
        return a.lead == b.lead ? PointVerdict::Match : PointVerdict::Mismatch;
    }
    // Exactly one side omits Y; the full side carries it, and its parity is
    // what the compressed prefix (0x02 even / 0x03 odd) states.
    const EcPoint &compressed = a.has_y ? b : a;
    const EcPoint &full       = a.has_y ? a : b;
    const quint8 last_y       = static_cast<quint8>(full.y.at(full.y.size() - 1));
    const bool y_odd          = (last_y & 1) != 0;
    const bool lead_odd       = compressed.lead == 0x03 || compressed.lead == 0x07;
    return y_odd == lead_odd ? PointVerdict::Match : PointVerdict::Mismatch;
}

// ECPrivateKey ::= SEQUENCE { version INTEGER, privateKey OCTET STRING,
//                             parameters [0] EXPLICIT, publicKey [1] EXPLICIT }
bool readEcPrivate(const QByteArray &der, QByteArray *public_point,
                   QByteArray *curve_oid, int *bits, bool *has_public)
{
    der::Tlv seq;
    if (!der::read(der, 0, &seq) || seq.tag != 0x30) {
        return false;
    }
    int p        = valueOffset(seq, der);
    const int end = p + seq.length;
    der::Tlv version;
    der::Tlv priv;
    if (!der::next(der, p, &version, &p) || version.tag != 0x02
        || !der::next(der, p, &priv, nullptr) || priv.tag != 0x04
        || priv.length <= 0) {
        return false;
    }
    if (bits) {
        *bits = priv.length * 8;
    }
    if (has_public) {
        *has_public = false;
    }
    int q = valueOffset(priv, der) + priv.length;
    while (q < end) {
        der::Tlv member;
        if (!der::next(der, q, &member, nullptr)
            || valueOffset(member, der) + member.length > end) {
            break;
        }
        if (member.tag == 0xA0 && curve_oid) {
            int m = valueOffset(member, der);
            der::Tlv curve;
            if (der::next(der, m, &curve, nullptr) && curve.tag == 0x06) {
                *curve_oid
                    = der::oidToString(curve.value, curve.length).toLatin1();
            }
        }
        else if (member.tag == 0xA1 && public_point) {
            // [1] EXPLICIT wraps a BIT STRING; drop its unused-bits byte.
            int m = valueOffset(member, der);
            der::Tlv wrapped;
            if (der::next(der, m, &wrapped, nullptr)) {
                QByteArray inner;
                if (wrapped.tag == 0x03 && bitStringInner(der, wrapped, &inner)
                    && validEcPoint(inner)) {
                    *public_point = inner;
                    if (has_public) {
                        *has_public = true;
                    }
                }
            }
        }
        q = valueOffset(member, der) + member.length;
    }
    normalizeEcBits(bits, curve_oid ? *curve_oid : QByteArray());
    return true;
}

struct ParsedKey {
    QByteArray modulus;
    QByteArray exponent;
    QByteArray ec_point;
    QByteArray ec_curve;
    bool has_rsa  = false;
    bool has_ec   = false;
    bool decidable = false;
    int key_bits = 0;
};

void parsePrivateBody(const QByteArray &der, ParsedKey *out)
{
    QString algorithm;
    QByteArray params;
    QByteArray inner;
    ScrubBytes scrub_params{params};
    ScrubBytes scrub_inner{inner};
    bool has_public = false;
    if (unwrapPkcs8(der, &algorithm, &params, &inner)) {
        if (algorithm == QLatin1String(kOidRsaEncryption)) {
            out->has_rsa = readRsaPrivate(inner, &out->modulus, &out->exponent,
                                          nullptr);
        }
        else if (algorithm == QLatin1String(kOidEcPublicKey)) {
            QByteArray outer_curve;
            der::Tlv oid;
            if (der::read(params, 0, &oid) && oid.tag == 0x06) {
                outer_curve = der::oidToString(oid.value, oid.length).toLatin1();
            }
            QByteArray inner_curve;
            // A missing publicKey field keeps the EC metadata but makes the
            // comparison undecidable; it must not erase the algorithm/bits.
            out->has_ec = readEcPrivate(inner, &out->ec_point, &inner_curve,
                                        &out->key_bits, &has_public);
            out->ec_curve = !outer_curve.isEmpty() ? outer_curve : inner_curve;
            normalizeEcBits(&out->key_bits, out->ec_curve);
        }
        // Without a curve OID even identical public points are not proof of a
        // match: explicit parameters can describe a different group.
        out->decidable = out->has_rsa
                         || (out->has_ec && has_public
                             && validEcPoint(out->ec_point)
                             && !out->ec_curve.isEmpty());
        return;
    }

    // Bare PKCS#1 RSA (RSA PRIVATE KEY) or SEC1 EC (EC PRIVATE KEY).
    der::Tlv seq;
    if (!der::read(der, 0, &seq) || seq.tag != 0x30) {
        return;
    }
    int p = valueOffset(seq, der);
    der::Tlv version;
    der::Tlv second;
    if (!der::next(der, p, &version, &p) || version.tag != 0x02
        || !der::next(der, p, &second, nullptr)) {
        return;
    }
    if (second.tag == 0x04) {
        int bits         = 0;
        const bool is_ec = readEcPrivate(der, &out->ec_point, &out->ec_curve,
                                         &bits, &has_public);
        out->has_ec      = is_ec;
        out->key_bits    = bits;
    }
    else if (second.tag == 0x02 && second.length >= 64) {
        // A DSA private key (SEQ { version, p, q, g, y, x }) also has a large
        // INTEGER second; only accept the RSA shape when a small public
        // exponent follows, otherwise a DSA key would be labelled RSA and
        // compared as one.
        der::Tlv third;
        int r2     = valueOffset(second, der) + second.length;
        int bits   = 0;
        if (der::next(der, r2, &third, nullptr) && third.tag == 0x02
            && third.length <= 16
            && readRsaPrivate(der, &out->modulus, &out->exponent, &bits)) {
            out->has_rsa  = true;
            out->key_bits = bits;
        }
    }
    out->decidable = out->has_rsa
                     || (out->has_ec && has_public
                         && validEcPoint(out->ec_point)
                         && !out->ec_curve.isEmpty());
}

}  // namespace

QByteArray certificateSpki(const QByteArray &certDer)
{
    der::Tlv cert;
    if (!der::read(certDer, 0, &cert) || cert.tag != 0x30) {
        return {};
    }
    int p = valueOffset(cert, certDer);
    der::Tlv tbs;
    if (!der::next(certDer, p, &tbs, &p) || tbs.tag != 0x30) {
        return {};
    }
    // TBSCertificate ::= SEQUENCE { version [0] EXPLICIT OPTIONAL, serialNumber,
    //                               signature, issuer, validity, subject,
    //                               subjectPublicKeyInfo, ... }
    int t = valueOffset(tbs, certDer);
    der::Tlv serial;
    if (!der::next(certDer, t, &serial, &t)) {
        return {};
    }
    if (serial.tag == 0xA0) {
        if (!der::next(certDer, t, &serial, &t)) {
            return {};
        }
    }
    der::Tlv signature;
    der::Tlv issuer;
    der::Tlv validity;
    der::Tlv subject;
    der::Tlv spki;
    if (!der::next(certDer, t, &signature, &t)
        || !der::next(certDer, t, &issuer, &t)
        || !der::next(certDer, t, &validity, &t)
        || !der::next(certDer, t, &subject, &t)
        || !der::next(certDer, t, &spki, nullptr)) {
        return {};
    }
    return der::slice(certDer, spki);
}

bool isPrivateKeyStructure(const QByteArray &der)
{
    ParsedKey key;
    parsePrivateBody(der, &key);
    return key.has_rsa || key.has_ec;
}

void describeKey(PrivateKeyInfo *key, const QByteArray &der)
{
    if (!key) {
        return;
    }
    ParsedKey parsed;
    parsePrivateBody(der, &parsed);
    if (parsed.has_rsa) {
        key->algorithm = QStringLiteral("RSA");
        key->keyBits   = qMax<int>(1, parsed.modulus.size() * 8);
    }
    else if (parsed.has_ec) {
        key->algorithm = QStringLiteral("EC");
        key->curveOid  = parsed.ec_curve;
        key->keyBits   = parsed.key_bits;
    }
}

void matchPrivateKey(PrivateKeyInfo *key, CertBundle *bundle)
{
    if (!key || !bundle || key->encrypted) {
        return;
    }
    ParsedKey parsed;
    parsePrivateBody(key->derBody, &parsed);
    bool unknown_cert_curve = false;
    bool unknown_point_form = false;
    if (!parsed.decidable || bundle->nodes.isEmpty()) {
        // Undecidable: missing publicKey field, unknown algorithm, or no
        // certificates to compare against. Never downgrade into Mismatch.
        key->match = KeyMatch::Unverified;
        return;
    }

    for (int i = 0; i < bundle->nodes.size(); ++i) {
        const QByteArray spki = certificateSpki(bundle->nodes.at(i).info.der);
        if (spki.isEmpty()) {
            continue;
        }
        Spki cert_key;
        if (!parseSpki(spki, &cert_key) || !cert_key.ok) {
            continue;
        }
        bool match = false;
        if (parsed.has_rsa && cert_key.algorithm == QLatin1String(kOidRsaEncryption)) {
            QByteArray cert_mod;
            QByteArray cert_exp;
            if (readRsaPublic(cert_key.key_bits, &cert_mod, &cert_exp)) {
                match = (cert_mod == parsed.modulus
                         && cert_exp == parsed.exponent);
            }
        }
        else if (parsed.has_ec
                 && cert_key.algorithm == QLatin1String(kOidEcPublicKey)) {
            QByteArray cert_curve;
            der::Tlv oid;
            if (der::read(cert_key.params, 0, &oid) && oid.tag == 0x06) {
                cert_curve = der::oidToString(oid.value, oid.length).toLatin1();
            }
            if (parsed.has_ec && cert_curve.isEmpty()) {
                unknown_cert_curve = true;
            }
            // Both curves must be known and equal: an empty OID leaves the
            // comparison undecidable even when the public points are equal.
            const bool curve_ok = !parsed.ec_curve.isEmpty()
                                  && !cert_curve.isEmpty()
                                  && parsed.ec_curve == cert_curve;
            if (curve_ok && !parsed.ec_point.isEmpty()) {
                switch (compareEcPoints(parsed.ec_point, cert_key.key_bits)) {
                case PointVerdict::Match:
                    match = true;
                    break;
                case PointVerdict::Mismatch:
                    break;
                case PointVerdict::Undecidable:
                    // A point encoding neither side can be split into
                    // coordinates proves nothing about the key.
                    unknown_point_form = true;
                    break;
                }
            }
        }
        if (match) {
            key->match                = KeyMatch::Verified;
            key->matchedCertIndex     = i;
            bundle->nodes[i].keyMatch = true;
            return;
        }
    }

    // A certificate using explicit ECParameters has no OID to compare, and a
    // point encoding that cannot be split into coordinates cannot be compared
    // either; both are undecidable, not evidence of a mismatch.
    key->match = (unknown_cert_curve || unknown_point_form) ? KeyMatch::Unverified
                                                           : KeyMatch::Mismatch;
}

}  // namespace cert
