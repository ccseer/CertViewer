#pragma once

#include <QByteArray>
#include <QString>
#include <qt_windows.h>

#include "certmodel.h"

namespace cert {

constexpr qint64 kMaxFileBytes = 16 * 1024 * 1024;
constexpr int kSniffBytes       = 8 * 1024;

struct ReadResult {
    QByteArray bytes;
    QString error;
    bool tooLarge = false;
    bool ok() const
    {
        return error.isEmpty();
    }
};

// Bounded read: stats first, then reads at most max_bytes + 1 and rejects an
// over-limit payload. Never reads the whole file blindly.
ReadResult readBounded(const QString &path, qint64 max_bytes = kMaxFileBytes);

struct ProbeResult {
    CertBundle::Kind kind = CertBundle::Kind::Binary;
    bool pfx              = false;
    bool pkcs7            = false;
    bool der_certificate  = false;
    bool has_pem_armor    = false;
    bool textual          = false;
};

// Container sniffing only (header-based). Never parses the full bundle.
ProbeResult probe(const QByteArray &bytes);

// True when the header is a PKCS#7 SignedData / ContentInfo-envelope message.
// Header-only check; the full store is loaded by loadPkcs7Store().
bool seenAsPkcs7(const QByteArray &head);

// True when the whole payload decodes as a single DER certificate.
bool isDerCertificate(const QByteArray &bytes);

// The sole CryptQueryObject call site in this plugin. Returns nullptr when the
// content is not a PKCS#7 signed/unsigned message. Ownership of the returned
// store transfers to the caller (CertBundle::store).
HCERTSTORE loadPkcs7Store(const QByteArray &bytes);

}  // namespace cert
