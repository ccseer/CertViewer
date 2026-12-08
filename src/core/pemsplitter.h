#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <qt_windows.h>

namespace cert {

constexpr int kMaxPemBlocks        = 4096;
constexpr int kMaxBlockBytes       = 1024 * 1024;
constexpr int kMaxCertificates     = 1000;
constexpr int kMaxPrivateKeyBlocks = 16;

namespace pem {
constexpr auto kCertificate        = "CERTIFICATE";
constexpr auto kX509Certificate    = "X509 CERTIFICATE";
constexpr auto kTrustedCertificate = "TRUSTED CERTIFICATE";
constexpr auto kPkcs7              = "PKCS7";
constexpr auto kPrivateKey         = "PRIVATE KEY";
constexpr auto kEncryptedPrivateKey = "ENCRYPTED PRIVATE KEY";
constexpr auto kRsaPrivateKey      = "RSA PRIVATE KEY";
constexpr auto kEcPrivateKey       = "EC PRIVATE KEY";
constexpr auto kDsaPrivateKey      = "DSA PRIVATE KEY";
constexpr auto kPublicKey          = "PUBLIC KEY";
constexpr auto kCertificateRequest = "CERTIFICATE REQUEST";
constexpr auto kNewRequest         = "NEW CERTIFICATE REQUEST";
constexpr auto kCrl                = "X509 CRL";
}  // namespace pem

struct PemBlock {
    QString type;
    QByteArray body;  // decoded DER (or raw for unsupported armor)
    bool encrypted = false;  // RFC 1421 Proc-Type: 4,ENCRYPTED
};

struct PemParseResult {
    QVector<PemBlock> blocks;
    QStringList sensitiveArmorTypes;  // seen at BEGIN, even if unpaired/bad
    int truncatedBlocks = 0;  // decoded size exceeded kMaxBlockBytes
    bool tooManyBlocks  = false;
    bool malformed      = false;  // armor present but no block could be decoded
};

// True for armor that can hold a private key. Deciding it at BEGIN keeps a
// damaged key out of the text-viewer fallback.
bool isSensitiveArmorType(const QString &type);

// Splits armor-delimited blocks, tolerates CRLF / BOM / commentary text, and
// decodes each body with CryptStringToBinaryA(CRYPT_STRING_BASE64).
PemParseResult splitPem(const QByteArray &bytes);

}  // namespace cert
