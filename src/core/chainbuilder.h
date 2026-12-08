#pragma once

#include <QString>

#include "certmodel.h"
#include "containerprobe.h"

namespace cert {

// Offline chain construction and structural relationship graph. Never touches
// the network: every CertGetCertificateChain call uses CACHE_ONLY and disables
// AIA / root auto-update.

// Matches private keys against certificates, builds the relationship graph and
// resolves trust for leaf candidates. Call once after the bundle is populated.
void finalizeBundle(CertBundle *bundle);

// Structural graph only (parent/child, depth, self-signed flags).
void buildRelations(CertBundle *bundle);

// Classifies an already-linked graph: cycle edges, structural state, display
// roots and leaf candidates. Kept separate so a synthetic graph can be checked
// without constructing certificate contexts.
void classifyRelations(CertBundle *bundle);

// Index of the node the viewer presents first, or -1. Shared so the trust pass
// and the certificate list cannot pick different leaves.
int preferredLeafId(const CertBundle &bundle);

// Populates CertBundle from a container probe result. `store` (PKCS#12/7) is
// adopted by the bundle. Returns false and fills `error` when the payload could
// not be turned into any certificate or key.
bool parseDerCertificate(CertBundle *bundle, const QByteArray &der,
                         QString *error);

bool parsePkcs7(CertBundle *bundle, HCERTSTORE store, QString *error);

bool parsePem(CertBundle *bundle, const QByteArray &bytes, QString *error);

bool populateFromStore(CertBundle *bundle, HCERTSTORE store, QString *error);

// Builds the chain for one node and records its trust state. Offline only.
void updateNodeTrust(CertBundle *bundle, int node_id);

}  // namespace cert
