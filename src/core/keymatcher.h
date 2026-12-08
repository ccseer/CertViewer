#pragma once

#include <QByteArray>
#include <QString>

#include "certmodel.h"

namespace cert {

// Extracts SubjectPublicKeyInfo from a DER certificate. Empty on failure.
QByteArray certificateSpki(const QByteArray &certDer);

// Fills algorithm / bits / curve without comparing anything.
void describeKey(PrivateKeyInfo *key, const QByteArray &der);

// Compares a private key body to every certificate in `bundle`. Sets
// `matchedCertIndex` and `match` on the key. Never downgrades an unavailable
// comparison into "Mismatch".
void matchPrivateKey(PrivateKeyInfo *key, CertBundle *bundle);

// True when the DER body looks like a private key we can at least describe.
bool isPrivateKeyStructure(const QByteArray &der);

}  // namespace cert
