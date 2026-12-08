#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <qt_windows.h>

#include "certmodel.h"

namespace cert {

// Fills every textual field of `out` from a certificate context. `der` is a
// private copy so the info survives CertFreeCertificateContext.
bool fillCertInfo(PCCERT_CONTEXT ctx, CertInfo *out);

// Base64 PEM block for "Copy as PEM". Uses CRYPT_STRING_NOCR so the payload
// carries LF only.
QString toPem(const CertInfo &info);

QString dnToString(const CERT_NAME_BLOB &blob);
QString bytesToHex(const BYTE *data, DWORD length, bool colonSeparated);

// Decodes a single ASN.1 OBJECT IDENTIFIER into dotted form. Empty on failure.
QString oidToString(const QByteArray &encodedOid);
QString signatureAlgorithmText(const QString &oid);
QString publicKeyAlgorithmText(const QString &oid);
QString curveText(const QString &oid);

// "SHA-256 · RSA 2048"; empty when unknown.
QString algorithmChipText(const CertInfo &info);
bool isWeakAlgorithm(const CertInfo &info);
// 0 valid/unknown, 1 not yet valid, 2 expired.
int validityTone(const CertInfo &info);
QString validitySuffix(const CertInfo &info);

// Converts "xn--..." labels; returns input unchanged when it contains none.
QString decodePunycode(const QString &ascii);

}  // namespace cert
