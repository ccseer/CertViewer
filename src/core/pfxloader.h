#pragma once

#include <QByteArray>
#include <QString>
#include <qt_windows.h>

#include "certmodel.h"

namespace cert {

constexpr quint64 kMaxKdfIterations = 2000000;

struct PfxScan {
    bool ok = false;                  // outer structure is well formed
    quint64 iterationTotal = 0;       // sum of every plaintext-visible KDF count
    bool iterationsOverLimit = false;
    QString error;
};

// Copies the bounded bytes into a writable buffer. The blob aliases `holder`
// and stays valid only while `holder` is alive.
struct PfxBlob {
    QByteArray holder;
    CRYPT_DATA_BLOB blob{};
};

PfxBlob makePfxBlob(const QByteArray &bytes);

// Validates the PFX outer shape and sums every plaintext-visible KDF iteration
// count. Runs before PFXVerifyPassword so a hostile file cannot reach an
// uncancellable import.
PfxScan scanPfx(const QByteArray &bytes);

// Verdict on whether a certificate in a store carries an accessible private
// key. Only CryptAcquireCertificatePrivateKey is authoritative; property
// inspection (CERT_KEY_PROV_INFO_PROP_ID) misses modern CNG keys imported with
// PKCS12_NO_PERSIST_KEY.
enum class KeyProbe { Absent, Available, Unavailable };

KeyProbe probePrivateKey(PCCERT_CONTEXT ctx);

// Fills `out` with one PrivateKeyInfo per certificate that holds a key.
void collectStoreKeys(CertBundle *bundle, HCERTSTORE store);

enum class EmptyPasswordForm { NullPointer, EmptyString };

// Tries NULL and L"" as the empty password. True when either opens the file;
// `opened_with` records the exact form that succeeded for the import retry.
bool opensWithEmptyPassword(CRYPT_DATA_BLOB *blob,
                            EmptyPasswordForm *opened_with = nullptr);

// Checks a non-empty password against the container MAC without importing it,
// so a verified password that still fails to import is reported as a broken
// container rather than a wrong password.
bool verifyPfxPassword(CRYPT_DATA_BLOB *blob, const QString &password);

// Pure-memory import. Always sets PKCS12_NO_PERSIST_KEY so the key container is
// never written into the user profile. Ownership of the returned store passes
// to the caller. An empty `password` uses the form that opened the container.
HCERTSTORE importPfx(CRYPT_DATA_BLOB *blob, const QString &password,
                     EmptyPasswordForm empty_form
                     = EmptyPasswordForm::EmptyString);

}  // namespace cert
