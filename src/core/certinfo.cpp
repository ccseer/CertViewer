#include "certinfo.h"

#include <QDateTime>
#include <QHash>
#include <QStringList>
#include <QVarLengthArray>
#include <algorithm>
#include <qt_windows.h>

#include "derwalk.h"

namespace cert {

namespace {

// Extensions are queried by their DER-encoded OID.
constexpr auto kOidSubjectKeyIdentifier  = "2.5.29.14";
constexpr auto kOidAuthorityKeyIdentifier = "2.5.29.35";
constexpr auto kOidAuthorityInfoAccess   = "1.3.6.1.5.5.7.1.1";
constexpr auto kOidKeyUsage              = "2.5.29.15";
constexpr auto kOidExtKeyUsage           = "2.5.29.37";
constexpr auto kOidSubjectAltName        = "2.5.29.17";

constexpr auto kOidRsaEncryption = "1.2.840.113549.1.1.1";
constexpr auto kOidEcPublicKey   = "1.2.840.10045.2.1";
constexpr auto kOidDsaPublicKey  = "1.2.840.10040.4.1";
constexpr auto kOidEd25519       = "1.3.101.112";
constexpr auto kOidMd2Rsa        = "1.2.840.113549.1.1.2";
constexpr auto kOidMd5Rsa        = "1.2.840.113549.1.1.4";

QDateTime fileTimeToUtc(const FILETIME &ft)
{
    ULARGE_INTEGER v{};
    v.LowPart  = ft.dwLowDateTime;
    v.HighPart = ft.dwHighDateTime;
    if (v.QuadPart == 0) {
        return {};
    }
    // 100-ns ticks since 1601-01-01.
    const qint64 msecs = static_cast<qint64>(v.QuadPart / 10000ULL);
    return QDateTime(QDate(1601, 1, 1), QTime(0, 0), Qt::UTC).addMSecs(msecs);
}

using der::valueOffset;

QString serialToString(const CRYPT_INTEGER_BLOB &serial);

// CertFindExtension takes the dotted OID string (LPCSTR), not DER-encoded bytes.
PCERT_EXTENSION findExtension(PCCERT_CONTEXT ctx, const char *dotted)
{
    if (!ctx || !dotted) {
        return nullptr;
    }
    return CertFindExtension(dotted, ctx->pCertInfo->cExtension,
                             ctx->pCertInfo->rgExtension);
}

// CERT_INFO stores the serial little-endian, while certutil/openssl print the
// big-endian byte order (VF-C13).
QString serialToString(const CRYPT_INTEGER_BLOB &serial)
{
    if (!serial.pbData || serial.cbData == 0) {
        return {};
    }
    QByteArray bytes(reinterpret_cast<const char *>(serial.pbData),
                     static_cast<int>(serial.cbData));
    std::reverse(bytes.begin(), bytes.end());
    const QByteArray trimmed = der::stripLeadingZeros(bytes);
    return bytesToHex(reinterpret_cast<const BYTE *>(trimmed.constData()),
                      static_cast<DWORD>(trimmed.size()), false);
}

QByteArray extensionValue(const CERT_EXTENSION &ext)
{
    return QByteArray(reinterpret_cast<const char *>(ext.Value.pbData),
                      static_cast<int>(ext.Value.cbData));
}

// Returns the BIT STRING payload (without the unused-bits count). Extension
// values may be a bare BIT STRING or a SEQUENCE that wraps one.
QByteArray bitStringPayload(const QByteArray &value)
{
    der::Tlv outer;
    if (!der::read(value, 0, &outer)) {
        return {};
    }
    der::Tlv bits = outer;
    if (outer.tag == 0x30) {
        const int base = valueOffset(outer, value);
        if (!der::next(value, base, &bits, nullptr)) {
            return {};
        }
    }
    if (bits.tag != 0x03 || bits.length < 1) {
        return {};
    }
    return QByteArray(reinterpret_cast<const char *>(bits.value + 1),
                      bits.length - 1);
}

QStringList keyUsageText(const CERT_EXTENSION &ext, bool *decoded)
{
    const QByteArray bits = bitStringPayload(extensionValue(ext));
    // RFC 5280 requires at least one named bit, so an undecodable or empty
    // payload is a malformed extension, not "no usage restrictions".
    if (decoded) {
        *decoded = !bits.isEmpty();
    }
    static const char *const names[] = {"digitalSignature",
                                        "nonRepudiation",
                                        "keyEncipherment",
                                        "dataEncipherment",
                                        "keyAgreement",
                                        "keyCertSign",
                                        "cRLSign",
                                        "encipherOnly",
                                        "decipherOnly"};
    QStringList out;
    for (int i = 0; i < bits.size() * 8 && i < 9; ++i) {
        const quint8 byte = static_cast<quint8>(bits.at(i / 8));
        if (byte & (0x80 >> (i % 8))) {
            out << QString::fromLatin1(names[i]);
        }
    }
    return out;
}

QString ekuName(const QString &oid)
{
    static const QHash<QString, QString> map = {
        {"1.3.6.1.5.5.7.3.1", "serverAuth"},
        {"1.3.6.1.5.5.7.3.2", "clientAuth"},
        {"1.3.6.1.5.5.7.3.3", "codeSigning"},
        {"1.3.6.1.5.5.7.3.4", "emailProtection"},
        {"1.3.6.1.5.5.7.3.8", "timeStamping"},
        {"1.3.6.1.5.5.7.3.9", "OCSPSigning"},
        {"2.5.29.37.0", "anyExtendedKeyUsage"}};
    return map.value(oid, oid);
}

QStringList ekuText(const CERT_EXTENSION &ext, bool *decoded)
{
    QStringList out;
    if (decoded) {
        *decoded = false;
    }
    const QByteArray value = extensionValue(ext);
    der::Tlv seq;
    if (!der::read(value, 0, &seq) || seq.tag != 0x30) {
        return out;
    }
    int offset    = valueOffset(seq, value);
    const int end = offset + seq.length;
    bool ok       = true;
    int members   = 0;
    while (offset < end) {
        der::Tlv oid;
        int next_offset = 0;
        if (!der::next(value, offset, &oid, &next_offset) || next_offset > end
            || oid.tag != 0x06) {
            ok = false;
            break;
        }
        const QString name = ekuName(der::oidToString(oid.value, oid.length));
        if (name.isEmpty()) {
            // An OID that does not decode cannot name a purpose either.
            ok = false;
            break;
        }
        out << name;
        ++members;
        offset = next_offset;
    }
    // Only a non-empty sequence of OIDs that consumes the extension value
    // exactly counts as decoded: an empty SEQUENCE grants no purpose at all,
    // which is a malformed extension rather than a decoded one.
    if (decoded) {
        *decoded = ok && offset == end && members > 0;
    }
    return out;
}

QVector<QPair<QString, QString>> sanText(const CERT_EXTENSION &ext)
{
    QVector<QPair<QString, QString>> out;
    const QByteArray value = extensionValue(ext);
    der::Tlv seq;
    if (!der::read(value, 0, &seq) || seq.tag != 0x30) {
        return out;
    }
    int offset    = valueOffset(seq, value);
    const int end = offset + seq.length;
    while (offset < end) {
        der::Tlv item;
        int next_offset = 0;
        if (!der::next(value, offset, &item, &next_offset) || next_offset > end) {
            break;
        }
        switch (item.tag) {
        case 0x82:
            out.append({"DNS", QString::fromLatin1(
                                   reinterpret_cast<const char *>(item.value),
                                   item.length)});
            break;
        case 0x81:
            out.append({"Email", QString::fromLatin1(
                                     reinterpret_cast<const char *>(item.value),
                                     item.length)});
            break;
        case 0x86:
            out.append({"URI", QString::fromLatin1(
                                   reinterpret_cast<const char *>(item.value),
                                   item.length)});
            break;
        case 0x87:
            // IP is a raw 4- or 16-byte address, not text.
            if (item.length == 4) {
                out.append({"IP", QString("%1.%2.%3.%4")
                                      .arg(item.value[0])
                                      .arg(item.value[1])
                                      .arg(item.value[2])
                                      .arg(item.value[3])});
            }
            else if (item.length == 16) {
                QStringList groups;
                for (int i = 0; i < 16; i += 2) {
                    groups << QString("%1").arg(
                        (item.value[i] << 8) | item.value[i + 1], 4, 16,
                        QLatin1Char('0'));
                }
                out.append({"IP", groups.join(QLatin1Char(':'))});
            }
            break;
        case 0xA0:
            out.append({"Other", QStringLiteral("(unsupported)")});
            break;
        default:
            break;
        }
        offset = next_offset;
    }
    return out;
}

QStringList caFlagText(PCCERT_CONTEXT ctx, int *path_length)
{
    QStringList out;
    PCERT_EXTENSION ext = findExtension(ctx, "2.5.29.19");
    if (!ext) {
        return out;
    }
    const QByteArray value = extensionValue(*ext);
    der::Tlv seq;
    if (!der::read(value, 0, &seq) || seq.tag != 0x30) {
        return out;
    }
    int offset    = valueOffset(seq, value);
    const int end = offset + seq.length;
    bool saw_ca   = false;
    bool ca_value = false;
    while (offset < end) {
        der::Tlv item;
        int next_offset = 0;
        if (!der::next(value, offset, &item, &next_offset) || next_offset > end) {
            break;
        }
        if (item.tag == 0x01 && item.length == 1) {
            saw_ca   = true;
            ca_value = item.value[0] != 0;
        }
        else if (item.tag == 0x02) {
            quint64 n = 0;
            if (der::readUInt(item, &n) && path_length) {
                *path_length = static_cast<int>(n);
            }
        }
        offset = next_offset;
    }
    if (saw_ca) {
        out << (ca_value ? "CA:TRUE" : "CA:FALSE");
    }
    else {
        // DER omits cA when it is FALSE; the extension's presence still means
        // the certificate explicitly does not claim to be a CA.
        out << QStringLiteral("CA:FALSE");
    }
    return out;
}

QStringList aiaText(PCCERT_CONTEXT ctx)
{
    QStringList out;
    PCERT_EXTENSION ext = findExtension(ctx, kOidAuthorityInfoAccess);
    if (!ext) {
        return out;
    }
    const QByteArray value = extensionValue(*ext);
    der::Tlv seq;
    if (!der::read(value, 0, &seq) || seq.tag != 0x30) {
        return out;
    }
    int offset    = valueOffset(seq, value);
    const int end = offset + seq.length;
    while (offset < end) {
        der::Tlv ad;
        int next_ad = 0;
        if (!der::next(value, offset, &ad, &next_ad) || next_ad > end
            || ad.tag != 0x30) {
            break;
        }
        int p            = valueOffset(ad, value);
        const int ad_end = der::endOffset(ad, value);
        der::Tlv method;
        der::Tlv location;
        int after_method = 0;
        if (der::next(value, p, &method, &after_method)
            && after_method <= ad_end && method.tag == 0x06) {
            // Only the two methods this row claims are OCSP and caIssuers; any
            // other AccessDescription would be mislabelled by the pane.
            const QString method_oid
                = der::oidToString(method.value, method.length);
            const bool wanted
                = method_oid == QLatin1String("1.3.6.1.5.5.7.48.1")
                  || method_oid == QLatin1String("1.3.6.1.5.5.7.48.2");
            if (wanted
                && der::next(value, after_method, &location, nullptr)
                && location.tag == 0x86
                && der::endOffset(location, value) <= ad_end) {
                out << QString::fromLatin1(
                    reinterpret_cast<const char *>(location.value),
                    location.length);
            }
        }
        offset = next_ad;
    }
    return out;
}

QByteArray readKeyIdentifier(const CERT_EXTENSION &ext)
{
    const QByteArray value = extensionValue(ext);
    der::Tlv octet;
    if (!der::read(value, 0, &octet) || octet.tag != 0x04) {
        return {};
    }
    return QByteArray(reinterpret_cast<const char *>(octet.value), octet.length);
}

QByteArray readAuthorityKeyId(const CERT_EXTENSION &ext)
{
    const QByteArray value = extensionValue(ext);
    der::Tlv seq;
    if (!der::read(value, 0, &seq) || seq.tag != 0x30) {
        return {};
    }
    int offset = valueOffset(seq, value);
    der::Tlv kid;
    if (der::next(value, offset, &kid, nullptr) && kid.tag == 0x80) {
        return QByteArray(reinterpret_cast<const char *>(kid.value), kid.length);
    }
    return {};
}

QString curveFromSpkiParams(const CRYPT_OBJID_BLOB &params)
{
    if (params.cbData == 0) {
        return {};
    }
    const QByteArray blob(reinterpret_cast<const char *>(params.pbData),
                          static_cast<int>(params.cbData));
    der::Tlv oid;
    if (der::read(blob, 0, &oid) && oid.tag == 0x06) {
        return curveText(der::oidToString(oid.value, oid.length));
    }
    return {};
}

}  // namespace

QString dnToString(const CERT_NAME_BLOB &blob)
{
    CERT_NAME_BLOB mutable_blob = blob;
    const DWORD chars = CertNameToStrW(X509_ASN_ENCODING, &mutable_blob,
                                       CERT_X500_NAME_STR, nullptr, 0);
    if (chars <= 1) {
        return {};
    }
    QVarLengthArray<wchar_t> buf(static_cast<int>(chars));
    if (CertNameToStrW(X509_ASN_ENCODING, &mutable_blob, CERT_X500_NAME_STR,
                       buf.data(), chars)
        == 0) {
        return {};
    }
    return QString::fromWCharArray(buf.data(), static_cast<int>(chars) - 1);
}

QString bytesToHex(const BYTE *data, DWORD length, bool colon_separated)
{
    if (!data || length == 0) {
        return {};
    }
    QString out;
    out.reserve(static_cast<int>(length) * 3);
    for (DWORD i = 0; i < length; ++i) {
        if (colon_separated && i > 0) {
            out.append(QLatin1Char(':'));
        }
        out.append(QString("%1").arg(data[i], 2, 16, QLatin1Char('0')).toUpper());
    }
    return out;
}

QString oidToString(const QByteArray &encoded_oid)
{
    return der::oidToString(
        reinterpret_cast<const quint8 *>(encoded_oid.constData()),
        encoded_oid.size());
}

QString signatureAlgorithmText(const QString &oid)
{
    static const QHash<QString, QString> map = {
        {kOidMd2Rsa, "MD2"},
        {kOidMd5Rsa, "MD5"},
        {"1.2.840.113549.1.1.5", "SHA-1"},
        {"1.2.840.113549.1.1.11", "SHA-256"},
        {"1.2.840.113549.1.1.12", "SHA-384"},
        {"1.2.840.113549.1.1.13", "SHA-512"},
        {"1.2.840.10045.4.1", "SHA-1"},
        {"1.2.840.10045.4.3.2", "SHA-256"},
        {"1.2.840.10045.4.3.3", "SHA-384"},
        {"1.2.840.10045.4.3.4", "SHA-512"},
        {"1.3.101.112", "Ed25519"}};
    return map.value(oid, oid);
}

QString publicKeyAlgorithmText(const QString &oid)
{
    static const QHash<QString, QString> map = {{kOidRsaEncryption, "RSA"},
                                                {kOidEcPublicKey, "EC"},
                                                {kOidDsaPublicKey, "DSA"},
                                                {kOidEd25519, "Ed25519"}};
    return map.value(oid, oid);
}

QString curveText(const QString &oid)
{
    static const QHash<QString, QString> map = {
        {"1.2.840.10045.3.1.7", "P-256"},
        {"1.3.132.0.34", "P-384"},
        {"1.3.132.0.35", "P-521"},
        {"1.3.132.0.10", "secp256k1"},
        {"1.2.840.10045.3.1.1", "P-192"}};
    return map.value(oid, oid);
}

bool fillCertInfo(PCCERT_CONTEXT ctx, CertInfo *out)
{
    if (!ctx || !out) {
        return false;
    }
    PCERT_INFO info = ctx->pCertInfo;
    out->subject     = dnToString(info->Subject);
    out->issuer      = dnToString(info->Issuer);
    out->subjectShort = shortName(out->subject);
    out->issuerShort  = shortName(out->issuer);
    out->serial = serialToString(info->SerialNumber);
    out->notBefore = fileTimeToUtc(info->NotBefore);
    out->notAfter  = fileTimeToUtc(info->NotAfter);
    out->signatureAlgorithm = signatureAlgorithmText(
        QString::fromLatin1(info->SignatureAlgorithm.pszObjId));
    out->publicKeyAlgorithm = publicKeyAlgorithmText(
        QString::fromLatin1(info->SubjectPublicKeyInfo.Algorithm.pszObjId));
    out->curve = curveFromSpkiParams(info->SubjectPublicKeyInfo.Algorithm.Parameters);

    out->der = QByteArray(reinterpret_cast<const char *>(ctx->pbCertEncoded),
                          static_cast<int>(ctx->cbCertEncoded));

    BYTE digest[64] = {};
    DWORD digest_len = sizeof(digest);
    if (CryptHashCertificate(0, CALG_SHA1, 0, ctx->pbCertEncoded,
                             ctx->cbCertEncoded, digest, &digest_len)) {
        out->sha1 = bytesToHex(digest, digest_len, true);
    }
    digest_len = sizeof(digest);
    if (CryptHashCertificate(0, CALG_SHA_256, 0, ctx->pbCertEncoded,
                             ctx->cbCertEncoded, digest, &digest_len)) {
        out->sha256 = bytesToHex(digest, digest_len, true);
    }

    out->publicKeyBits = static_cast<int>(CertGetPublicKeyLength(
        X509_ASN_ENCODING, &info->SubjectPublicKeyInfo));

    if (PCERT_EXTENSION ext = findExtension(ctx, kOidSubjectKeyIdentifier)) {
        const QByteArray kid = readKeyIdentifier(*ext);
        out->subjectKeyId     = bytesToHex(
            reinterpret_cast<const BYTE *>(kid.constData()),
            static_cast<DWORD>(kid.size()), false);
    }
    if (PCERT_EXTENSION ext = findExtension(ctx, kOidAuthorityKeyIdentifier)) {
        const QByteArray kid = readAuthorityKeyId(*ext);
        out->authorityKeyId   = bytesToHex(
            reinterpret_cast<const BYTE *>(kid.constData()),
            static_cast<DWORD>(kid.size()), false);
    }
    if (PCERT_EXTENSION ext = findExtension(ctx, kOidKeyUsage)) {
        out->keyUsagePresent = true;
        out->keyUsage        = keyUsageText(*ext, &out->keyUsageDecoded);
    }
    if (PCERT_EXTENSION ext = findExtension(ctx, kOidExtKeyUsage)) {
        out->ekuPresent = true;
        out->eku        = ekuText(*ext, &out->ekuDecoded);
    }
    if (PCERT_EXTENSION ext = findExtension(ctx, kOidSubjectAltName)) {
        out->sans = sanText(*ext);
    }
    int path_length = -1;
    out->caFlags    = caFlagText(ctx, &path_length);
    out->isCa       = out->caFlags.contains(QStringLiteral("CA:TRUE"));
    if (path_length >= 0) {
        out->caFlags << QString("pathlen:%1").arg(path_length);
    }
    out->aiaUrls = aiaText(ctx);
    // Every extension is listed with its criticality: the details pane shows
    // the full OID set, not only the ones with a dedicated row.
    out->extensions.clear();
    for (DWORD i = 0; i < info->cExtension; ++i) {
        const CERT_EXTENSION &ext = info->rgExtension[i];
        if (!ext.pszObjId) {
            continue;
        }
        out->extensions.append(
            {QString::fromLatin1(ext.pszObjId), ext.fCritical != FALSE});
    }
    return !out->der.isEmpty();
}

QString toPem(const CertInfo &info)
{
    if (info.der.isEmpty()) {
        return {};
    }
    DWORD chars = 0;
    if (!CryptBinaryToStringA(
            reinterpret_cast<const BYTE *>(info.der.constData()),
            static_cast<DWORD>(info.der.size()),
            CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, nullptr, &chars)) {
        return {};
    }
    QByteArray buf(static_cast<int>(chars), '\0');
    if (!CryptBinaryToStringA(
            reinterpret_cast<const BYTE *>(info.der.constData()),
            static_cast<DWORD>(info.der.size()),
            CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, buf.data(), &chars)) {
        return {};
    }
    return QString::fromLatin1(buf.constData());
}

QString algorithmChipText(const CertInfo &info)
{
    const QString hash = info.signatureAlgorithm.isEmpty()
                             ? QStringLiteral("Unknown")
                             : info.signatureAlgorithm;
    const QString pk = info.publicKeyAlgorithm.isEmpty()
                           ? QStringLiteral("Unknown")
                           : info.publicKeyAlgorithm;
    if (info.publicKeyBits <= 0) {
        return hash + QStringLiteral(" · ") + pk;
    }
    return QString("%1 · %2 %3").arg(hash, pk).arg(info.publicKeyBits);
}

int validityTone(const CertInfo &info)
{
    if (!info.notBefore.isValid() || !info.notAfter.isValid()) {
        return 0;
    }
    const QDateTime now = QDateTime::currentDateTimeUtc();
    if (info.notBefore > now) {
        return 1;
    }
    if (info.notAfter <= now) {
        return 2;
    }
    return 0;
}

QString validitySuffix(const CertInfo &info)
{
    switch (validityTone(info)) {
    case 1:
        return QStringLiteral("   \u00B7   not yet valid");
    case 2:
        return QStringLiteral("   \u00B7   expired");
    default:
        break;
    }
    return {};
}

bool isWeakAlgorithm(const CertInfo &info)
{
    if (info.signatureAlgorithm == QLatin1String("MD2")
        || info.signatureAlgorithm == QLatin1String("MD5")
        || info.signatureAlgorithm == QLatin1String("SHA-1")) {
        return true;
    }
    if (info.publicKeyAlgorithm == QLatin1String("RSA") && info.publicKeyBits > 0
        && info.publicKeyBits < 2048) {
        return true;
    }
    if (info.publicKeyAlgorithm == QLatin1String("EC") && info.publicKeyBits > 0
        && info.publicKeyBits < 256) {
        return true;
    }
    return false;
}

QString decodePunycode(const QString &ascii)
{
    if (!ascii.contains(QLatin1String("xn--"), Qt::CaseInsensitive)) {
        return ascii;
    }
    const QByteArray utf8 = ascii.toUtf8();
    // One UTF-16 unit per UTF-8 byte is the worst case, so sizing from the byte
    // count keeps a non-ASCII name from silently failing the conversion.
    const int wide_len = utf8.size() + 1;
    QVarLengthArray<wchar_t> wide(wide_len);
    const int converted_in
        = MultiByteToWideChar(CP_UTF8, 0, utf8.constData(), utf8.size(),
                              wide.data(), wide_len);
    if (converted_in <= 0) {
        return ascii;
    }
    const int out_len = 1024;
    QVarLengthArray<wchar_t> out(out_len);
    const int n = IdnToUnicode(0, wide.data(), converted_in, out.data(), out_len);
    if (n <= 0) {
        return ascii;
    }
    const QString decoded = QString::fromWCharArray(out.data(), n);
    if (decoded.isEmpty() || decoded == ascii) {
        return ascii;
    }
    return QString("%1 (%2)").arg(decoded, ascii);
}

}  // namespace cert
