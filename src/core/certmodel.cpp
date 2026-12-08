#include "certmodel.h"

#include <QDateTime>
#include <qt_windows.h>

namespace cert {

namespace {

// DN values may contain escaped or quoted separators; a plain split(',')
// would truncate "CN=Doe\, John" into two broken attributes.
QStringList splitDn(const QString &dn)
{
    QStringList parts;
    QString current;
    QChar quote;
    bool escaped = false;
    for (const QChar c : dn) {
        if (escaped) {
            current += c;
            escaped = false;
            continue;
        }
        if (c == QLatin1Char('\\')) {
            escaped = true;
            continue;
        }
        if (!quote.isNull()) {
            current += c;
            if (c == quote) {
                quote = QChar();
            }
            continue;
        }
        if (c == QLatin1Char('"') || c == QLatin1Char('\'')) {
            quote  = c;
            current += c;
            continue;
        }
        if (c == QLatin1Char(',')) {
            parts << current;
            current.clear();
            continue;
        }
        current += c;
    }
    parts << current;
    return parts;
}

}  // namespace

QString PrivateKeyInfo::algorithmText() const
{
    if (algorithm == QLatin1String("RSA")) {
        return keyBits > 0 ? QString("RSA %1").arg(keyBits) : QString("RSA");
    }
    if (algorithm == QLatin1String("EC")) {
        return keyBits > 0 ? QString("EC %1").arg(keyBits) : QString("EC");
    }
    if (!algorithm.isEmpty()) {
        return algorithm;
    }
    return QStringLiteral("Private key");
}

QString PrivateKeyInfo::matchText() const
{
    if (unsupported) {
        return QStringLiteral("Private key format not supported");
    }
    if (encrypted) {
        return QStringLiteral("Private key is encrypted");
    }
    switch (match) {
    case KeyMatch::Verified:
        return QStringLiteral("Key matches certificate");
    case KeyMatch::Mismatch:
        return QStringLiteral("Key does NOT match certificate");
    case KeyMatch::Unverified:
        return QStringLiteral("Private key present · not verified");
    case KeyMatch::Encrypted:
        return QStringLiteral("Private key is encrypted");
    case KeyMatch::None:
        break;
    }
    return QStringLiteral("Private key");
}

CertBundle::~CertBundle()
{
    for (auto &key : keys) {
        key.derBody.fill('\0');
        key.derBody.clear();
    }
    if (store) {
        CertCloseStore(store, 0);
        store = nullptr;
    }
    if (trustStore) {
        CertCloseStore(trustStore, 0);
        trustStore = nullptr;
    }
}

bool isTextualContent(const QByteArray &bytes)
{
    if (bytes.isEmpty()) {
        return true;
    }
    const int probe = qMin<int>(bytes.size(), 8192);
    int control      = 0;
    for (int i = 0; i < probe; ++i) {
        const quint8 c = static_cast<quint8>(bytes.at(i));
        if (c == 0) {
            return false;
        }
        if (c < 0x09) {
            ++control;
        }
    }
    return control * 100 <= probe;
}

QString shortName(const QString &dn)
{
    if (dn.isEmpty()) {
        return {};
    }
    const QStringList parts = splitDn(dn);
    QStringList keep;
    for (auto &part : parts) {
        const QString trimmed = part.trimmed();
        if (trimmed.startsWith(QLatin1String("CN="))
            || trimmed.startsWith(QLatin1String("O="))) {
            keep << trimmed.mid(trimmed.indexOf(QLatin1Char('=')) + 1);
        }
    }
    return keep.isEmpty() ? dn.trimmed() : keep.join(QStringLiteral(" | "));
}

QStringList bundleNotices(const CertBundle &bundle)
{
    QStringList out;
    if (bundle.truncatedCerts > 0) {
        out << QString("%1 certificates not shown").arg(bundle.truncatedCerts);
    }
    if (bundle.truncatedBlocks > 0) {
        out << QString("%1 oversized blocks skipped").arg(bundle.truncatedBlocks);
    }
    if (bundle.omittedKeys > 0) {
        out << QString("%1 keys not shown").arg(bundle.omittedKeys);
    }
    return out;
}

}  // namespace cert
