#include "containerprobe.h"

#include <QFile>
#include <QFileInfo>

namespace cert {

ReadResult readBounded(const QString &path, qint64 max_bytes)
{
    ReadResult result;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        result.error = QString("Cannot open file: %1").arg(file.errorString());
        return result;
    }
    // size() may be unreliable on network/cloud paths; the read below is the
    // authoritative bound because it never asks for more than max_bytes + 1.
    const qint64 declared = file.size();
    if (declared > max_bytes) {
        result.tooLarge = true;
        result.error    = QStringLiteral("File is larger than the 16 MB limit");
        return result;
    }
    const QByteArray bytes = file.read(max_bytes + 1);
    if (file.error() != QFileDevice::NoError) {
        result.error = QString("Cannot read file: %1").arg(file.errorString());
        return result;
    }
    if (bytes.size() > max_bytes) {
        result.tooLarge = true;
        result.error    = QStringLiteral("File is larger than the 16 MB limit");
        return result;
    }
    // Re-stat so a same-size swap between open and read is still detectable by
    // the caller through the size mismatch.
    if (declared >= 0 && bytes.size() != declared) {
        result.error = QStringLiteral("File changed while it was being read");
        return result;
    }
    result.bytes = bytes;
    return result;
}

ProbeResult probe(const QByteArray &bytes)
{
    ProbeResult out;
    out.textual = isTextualContent(bytes);
    const int probe_len = qMin<int>(bytes.size(), kSniffBytes);
    const QByteArray head = bytes.left(probe_len);

    // Text preamble can be longer than kSniffBytes; the bounded read already
    // holds the whole file, so armor after a long comment is still detectable.
    out.has_pem_armor = out.textual ? bytes.contains("-----BEGIN ")
                                    : head.contains("-----BEGIN ");
    if (out.has_pem_armor) {
        out.kind = CertBundle::Kind::Pem;
        return out;
    }

    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(bytes.size());
    blob.pbData = reinterpret_cast<BYTE *>(
        const_cast<char *>(bytes.constData()));
    if (PFXIsPFXBlob(&blob)) {
        out.pfx  = true;
        out.kind = CertBundle::Kind::Pkcs12;
        return out;
    }

    if (seenAsPkcs7(bytes)) {
        out.pkcs7 = true;
        out.kind  = CertBundle::Kind::Pkcs7;
        return out;
    }

    if (isDerCertificate(bytes)) {
        out.der_certificate = true;
        out.kind            = CertBundle::Kind::Der;
        return out;
    }

    out.kind = out.textual ? CertBundle::Kind::Text : CertBundle::Kind::Binary;
    return out;
}

namespace {

// One CryptQueryObject call for both the probe and the loader; crypt32 does
// not promise its store out-parameter stays untouched on failure.
bool queryPkcs7(const QByteArray &bytes, DWORD *content_type, HCERTSTORE *store)
{
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(bytes.size());
    blob.pbData = reinterpret_cast<BYTE *>(
        const_cast<char *>(bytes.constData()));
    DWORD format_type = 0;
    HCERTSTORE opened = nullptr;
    const BOOL ok = CryptQueryObject(
        CERT_QUERY_OBJECT_BLOB, &blob,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED
            | CERT_QUERY_CONTENT_FLAG_PKCS7_UNSIGNED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, content_type, &format_type,
        &opened, nullptr, nullptr);
    if (!ok) {
        if (opened) {
            CertCloseStore(opened, 0);
        }
        return false;
    }
    if (store) {
        *store = opened;
    }
    else if (opened) {
        CertCloseStore(opened, 0);
    }
    return true;
}

}  // namespace

bool seenAsPkcs7(const QByteArray &bytes)
{
    // Only reached for non-PEM payloads: probe() already routed anything with
    // armor to the PEM path, where a PKCS7 block is decoded and loaded through
    // loadPkcs7Store() (VF-C22).
    DWORD content_type = 0;
    if (!queryPkcs7(bytes, &content_type, nullptr)) {
        return false;
    }
    return content_type == CERT_QUERY_CONTENT_PKCS7_SIGNED
           || content_type == CERT_QUERY_CONTENT_PKCS7_UNSIGNED;
}

bool isDerCertificate(const QByteArray &bytes)
{
    if (bytes.isEmpty()) {
        return false;
    }
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        reinterpret_cast<const BYTE *>(bytes.constData()),
        static_cast<DWORD>(bytes.size()));
    if (!ctx) {
        return false;
    }
    CertFreeCertificateContext(ctx);
    return true;
}

HCERTSTORE loadPkcs7Store(const QByteArray &bytes)
{
    if (bytes.isEmpty()) {
        return nullptr;
    }
    DWORD content_type = 0;
    HCERTSTORE store   = nullptr;
    if (!queryPkcs7(bytes, &content_type, &store)) {
        return nullptr;
    }
    return store;
}

}  // namespace cert
