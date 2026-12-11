#include "chainbuilder.h"

#include <QCryptographicHash>
#include <QHash>
#include <QSet>
#include <algorithm>
#include <functional>

#include "certinfo.h"
#include "certmodel.h"
#include "containerprobe.h"
#include "derwalk.h"
#include "keymatcher.h"
#include "pemsplitter.h"
#include "pfxloader.h"
#include "securebytes.h"

namespace cert {

namespace {

QString addCertNode(CertBundle *bundle, PCCERT_CONTEXT ctx)
{
    CertNode node;
    node.id = bundle->nodes.size();
    if (!fillCertInfo(ctx, &node.info)) {
        return {};
    }
    bundle->nodes.append(node);
    return node.info.der.toBase64();
}

// Returns a stable thumbprint on success, empty when the bytes are not a
// certificate.
QString addCertBytes(CertBundle *bundle, const QByteArray &der, QSet<QString> *seen)
{
    if (der.isEmpty()) {
        return {};
    }
    // Duplicates must be filtered before the node is created: a PEM bundle that
    // repeats the same certificate would otherwise show it multiple times.
    if (seen) {
        const QString thumb
            = QString::fromLatin1(QCryptographicHash::hash(
                                      der, QCryptographicHash::Sha256)
                                      .toHex());
        if (seen->contains(thumb)) {
            return QString();
        }
        seen->insert(thumb);
    }
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING,
        reinterpret_cast<const BYTE *>(der.constData()),
        static_cast<DWORD>(der.size()));
    if (!ctx) {
        return {};
    }
    const QString thumb = addCertNode(bundle, ctx);
    CertFreeCertificateContext(ctx);
    return thumb;
}

void addPrivateKey(CertBundle *bundle, const QString &block_type,
                   const QByteArray &der, bool encrypted)
{
    if (bundle->keys.size() >= kMaxPrivateKeyBlocks) {
        ++bundle->omittedKeys;
        return;
    }
    PrivateKeyInfo key;
    key.blockType = block_type;
    key.encrypted = encrypted;
    if (!encrypted) {
        key.derBody = der;
        describeKey(&key, der);
    }
    bundle->keys.append(key);
}

void matchKeys(CertBundle *bundle)
{
    for (auto &key : bundle->keys) {
        if (key.encrypted) {
            key.match = KeyMatch::Encrypted;
            continue;
        }
        if (key.storeBound) {
            // Presence/availability already decided by probePrivateKey.
            continue;
        }
        matchPrivateKey(&key, bundle);
        // The raw scalar is no longer needed once the match is decided.
        key.derBody.fill('\0');
        key.derBody.clear();
    }
}

// Verifies a signature offline. Certificate contexts are reused by the caller
// when many candidates share the same subject: recreating them per pair is the
// dominant cost on adversarial bundles.
bool verifyWithContexts(PCCERT_CONTEXT subject_ctx, PCCERT_CONTEXT issuer_ctx)
{
    if (!subject_ctx || !issuer_ctx) {
        return false;
    }
    return CryptVerifyCertificateSignatureEx(
               0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
               const_cast<PCERT_CONTEXT>(subject_ctx),
               CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
               const_cast<PCERT_CONTEXT>(issuer_ctx), 0, nullptr) != FALSE;
}

// One scratch store per bundle, rebuilt only when the node table changes.
// Reusing it keeps a 1000-certificate bundle from recreating ~1M contexts.
HCERTSTORE ensureTrustStore(CertBundle *bundle)
{
    if (!bundle) {
        return nullptr;
    }
    if (bundle->trustStore && bundle->trustStoreSize == bundle->nodes.size()) {
        return bundle->trustStore;
    }
    if (bundle->trustStore) {
        CertCloseStore(bundle->trustStore, 0);
        bundle->trustStore = nullptr;
    }
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0,
                                     CERT_STORE_CREATE_NEW_FLAG, nullptr);
    if (!store) {
        return nullptr;
    }
    for (const auto &node : bundle->nodes) {
        if (node.info.der.isEmpty()) {
            continue;
        }
        PCCERT_CONTEXT ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING,
            reinterpret_cast<const BYTE *>(node.info.der.constData()),
            static_cast<DWORD>(node.info.der.size()));
        if (!ctx) {
            continue;
        }
        CertAddCertificateContextToStore(store, ctx, CERT_STORE_ADD_ALWAYS,
                                         nullptr);
        CertFreeCertificateContext(ctx);
    }
    bundle->trustStore     = store;
    bundle->trustStoreSize = bundle->nodes.size();
    return store;
}

}  // namespace

// One context per node, created at most once and freed with the graph.
struct CertContexts {
    explicit CertContexts(CertBundle *bundle)
        : bundle(bundle), contexts(bundle ? bundle->nodes.size() : 0, nullptr) {}
    ~CertContexts()
    {
        for (PCCERT_CONTEXT ctx : contexts) {
            if (ctx) {
                CertFreeCertificateContext(ctx);
            }
        }
    }
    PCCERT_CONTEXT get(int id)
    {
        if (id < 0 || id >= contexts.size()) {
            return nullptr;
        }
        if (!contexts[id] && bundle && !bundle->nodes.at(id).info.der.isEmpty()) {
            const QByteArray &der = bundle->nodes.at(id).info.der;
            contexts[id] = CertCreateCertificateContext(
                X509_ASN_ENCODING,
                reinterpret_cast<const BYTE *>(der.constData()),
                static_cast<DWORD>(der.size()));
        }
        return contexts[id];
    }
    CertBundle *bundle;
    QVector<PCCERT_CONTEXT> contexts;
};

bool populateFromStore(CertBundle *bundle, HCERTSTORE store, QString *error)
{
    if (!bundle || !store) {
        if (error) {
            *error = QStringLiteral("Empty certificate store");
        }
        return false;
    }
    QSet<QString> seen;
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        const QByteArray der(reinterpret_cast<const char *>(ctx->pbCertEncoded),
                             static_cast<int>(ctx->cbCertEncoded));
        const QString thumb
            = QString::fromLatin1(QCryptographicHash::hash(der, QCryptographicHash::Sha256)
                                      .toHex());
        if (seen.contains(thumb)) {
            continue;
        }
        if (bundle->nodes.size() >= kMaxCertificates) {
            bundle->truncatedCerts += 1;
            continue;
        }
        seen.insert(thumb);
        addCertNode(bundle, ctx);
    }
    bundle->certCount = bundle->nodes.size();
    // Store-bound keys are read while the store is still open.
    collectStoreKeys(bundle, store);
    // A container holding only a shrouded key (no certificate) is a key-only
    // store, not a corrupt one.
    bundle->keyOnly = bundle->nodes.isEmpty() && !bundle->keys.isEmpty();
    return !bundle->nodes.isEmpty() || bundle->keyOnly;
}

bool parseDerCertificate(CertBundle *bundle, const QByteArray &der, QString *error)
{
    if (!addCertBytes(bundle, der, nullptr).isEmpty()) {
        bundle->certCount = bundle->nodes.size();
        return true;
    }
    if (error) {
        *error = QStringLiteral("Not a DER certificate");
    }
    return false;
}

bool parsePkcs7(CertBundle *bundle, HCERTSTORE store, QString *error)
{
    if (!store) {
        if (error) {
            *error = QStringLiteral("Corrupted PKCS#7");
        }
        return false;
    }
    bundle->store = store;
    const bool ok = populateFromStore(bundle, store, error);
    if (!ok && error) {
        *error = QStringLiteral("PKCS#7 contains no certificates");
    }
    return ok;
}

bool parsePem(CertBundle *bundle, const QByteArray &bytes, QString *error)
{
    PemParseResult parsed = splitPem(bytes);
    // Scrub decoded sensitive blocks on every exit, including the block-cap
    // return below. Splitter temporaries are scrubbed inside splitPem(). The
    // armor label is only one of two ways a block can hold key material, so the
    // decoded body is classified as well.
    auto scrub_blocks = makeScopeGuard([&parsed]() {
        for (auto &block : parsed.blocks) {
            if (isSensitiveArmorType(block.type)
                || isPrivateKeyStructure(block.body)) {
                block.body.fill('\0');
                block.body.clear();
            }
        }
    });
    for (const QString &type : parsed.sensitiveArmorTypes) {
        bool decoded = false;
        for (const auto &block : parsed.blocks) {
            if (block.type == type) {
                decoded = true;
                break;
            }
        }
        if (decoded) {
            continue;
        }
        if (bundle->keys.size() >= kMaxPrivateKeyBlocks) {
            ++bundle->omittedKeys;
            continue;
        }
        // BEGIN was seen but no block survived pairing/decoding: keep the
        // file in an inline key state instead of revealing it as text.
        PrivateKeyInfo key;
        key.blockType   = type;
        key.unsupported = true;
        key.match       = KeyMatch::Unverified;
        bundle->keys.append(key);
    }
    if (!parsed.sensitiveArmorTypes.isEmpty()) {
        bundle->sensitiveUnsupported = true;
    }
    if (parsed.tooManyBlocks) {
        const QString message
            = QStringLiteral("Too many PEM blocks (limit %1)")
                  .arg(kMaxPemBlocks);
        bundle->note = message;
        if (error) {
            *error = message;
        }
        return false;
    }

    QSet<QString> seen_certs;
    QStringList block_types;
    bool saw_cert        = false;
    const int truncated_before = bundle->truncatedCerts;
    auto certCapReached = [bundle]() {
        if (bundle->nodes.size() < kMaxCertificates) {
            return false;
        }
        ++bundle->truncatedCerts;
        return true;
    };
    for (const PemBlock &block : parsed.blocks) {
        const QString &type = block.type;
        if (!block_types.contains(type)) {
            block_types << type;
        }
        if (type == QLatin1String(pem::kCertificate)
            || type == QLatin1String(pem::kX509Certificate)) {
            if (certCapReached()) {
                continue;
            }
            if (!addCertBytes(bundle, block.body, &seen_certs).isEmpty()) {
                saw_cert = true;
            }
            else {
                ++bundle->otherBlockCount;
            }
        }
        else if (type == QLatin1String(pem::kTrustedCertificate)) {
            if (certCapReached()) {
                continue;
            }
            // OpenSSL appends X509_AUX after the certificate SEQUENCE; trim by
            // the first top-level SEQUENCE length before decoding.
            int total = der::firstSequenceLength(block.body);
            if (total <= 0 || total > block.body.size()) {
                ++bundle->otherBlockCount;
                continue;
            }
            if (!addCertBytes(bundle, block.body.left(total), &seen_certs)
                     .isEmpty()) {
                saw_cert = true;
            }
            else {
                ++bundle->otherBlockCount;
            }
        }
        else if (type == QLatin1String(pem::kPkcs7)) {
            HCERTSTORE store = loadPkcs7Store(block.body);
            bool added       = false;
            if (store) {
                added = populateFromStore(bundle, store, nullptr);
                if (added) {
                    // A PEM may carry more than one PKCS7 block; adopting a
                    // second store without releasing the first leaks it.
                    if (bundle->store) {
                        CertCloseStore(bundle->store, 0);
                    }
                    bundle->store = store;
                }
                else {
                    CertCloseStore(store, 0);
                }
            }
            if (added) {
                saw_cert = true;
            }
            else {
                ++bundle->otherBlockCount;
            }
        }
        else if (type == QLatin1String(pem::kPrivateKey)
                 || type == QLatin1String(pem::kRsaPrivateKey)
                 || type == QLatin1String(pem::kEcPrivateKey)
                 || type == QLatin1String(pem::kDsaPrivateKey)) {
            addPrivateKey(bundle, type, block.body, block.encrypted);
        }
        else if (type == QLatin1String(pem::kEncryptedPrivateKey)) {
            addPrivateKey(bundle, type, {}, true);
        }
        else if (type == QLatin1String(pem::kCertificateRequest)
                 || type == QLatin1String(pem::kNewRequest)) {
            ++bundle->csrCount;
        }
        else if (type == QLatin1String(pem::kPublicKey)) {
            // Counted as a known, non-chain block; not shown in the key list.
        }
        else if (isSensitiveArmorType(type)) {
            bundle->sensitiveUnsupported = true;
            if (bundle->keys.size() < kMaxPrivateKeyBlocks) {
                PrivateKeyInfo key;
                key.blockType  = type;
                key.unsupported = true;
                key.match      = KeyMatch::Unverified;
                bundle->keys.append(key);
            }
            else {
                ++bundle->omittedKeys;
            }
        }
        else if (isPrivateKeyStructure(block.body)) {
            // The armor label is attacker-controlled: a PKCS#1/SEC1/PKCS#8 body
            // published under a label that does not spell out "PRIVATE KEY"
            // (-----BEGIN KEY-----, -----BEGIN RSA KEY-----) used to be counted
            // as an unknown block, which let a key-only file fall through to the
            // text viewer. The decoded structure decides, not the label.
            bundle->sensitiveUnsupported = true;
            if (bundle->keys.size() < kMaxPrivateKeyBlocks) {
                PrivateKeyInfo key;
                key.blockType   = type;
                key.unsupported = true;
                key.match       = KeyMatch::Unverified;
                bundle->keys.append(key);
            }
            else {
                ++bundle->omittedKeys;
            }
        }
        else {
            ++bundle->otherBlockCount;
        }
    }

    bundle->pemBlockTypes = block_types.join(QStringLiteral(", "));
    bundle->certCount     = bundle->nodes.size();
    bundle->keyOnly       = bundle->nodes.isEmpty() && !bundle->keys.isEmpty();
    // Oversized armor is counted on its own so an omitted private key cannot
    // be reported as a missing certificate.
    bundle->truncatedBlocks += parsed.truncatedBlocks;
    if (bundle->truncatedCerts > truncated_before
        || bundle->truncatedBlocks > 0) {
        // Certificate content existed even though nothing could be shown; the
        // file must not fall back to the text viewer.
        saw_cert = true;
    }

    if (!saw_cert && bundle->keys.isEmpty()) {
        if (error) {
            *error = parsed.malformed
                         ? QStringLiteral("No certificate found in the PEM file")
                         : QStringLiteral("No PEM block recognised");
        }
        return false;
    }
    return true;
}

namespace {

// Issuer names are normally a byte copy of the parent's subject, so the raw
// display string is the fast, exact key. A CA that re-encodes its own DN for a
// re-issue only signs a child whose issuer name is *semantically* equal, and
// the string then differs (case, spacing) while the signature still verifies.
// Collapsing case and whitespace recovers that class; the signature check below
// remains the only thing that decides a candidate, so a false hit costs one
// verification, never a wrong chain edge.
QString normalizedName(const QString &name)
{
    QString out;
    out.reserve(name.size());
    bool pending_space = false;
    for (const QChar ch : name) {
        if (ch.isSpace()) {
            pending_space = true;
            continue;
        }
        if (pending_space && !out.isEmpty()) {
            out.append(QLatin1Char(' '));
        }
        pending_space = false;
        out.append(ch.toCaseFolded());
    }
    return out;
}

}  // namespace

void buildRelations(CertBundle *bundle)
{
    if (!bundle) {
        return;
    }
    QHash<QByteArray, QVector<int>> by_ski;
    QHash<QString, QVector<int>> by_subject;
    QHash<QString, QVector<int>> by_relaxed_subject;

    for (const auto &node : bundle->nodes) {
        if (!node.info.subjectKeyId.isEmpty()) {
            by_ski[node.info.subjectKeyId.toLatin1()].append(node.id);
        }
        by_subject[node.info.subject].append(node.id);
        // Indexed unconditionally: the *other* side is what may be normalized in
        // a different direction, so a parent whose own name is already lowercase
        // must still be reachable through the relaxed key.
        const QString relaxed = normalizedName(node.info.subject);
        if (!relaxed.isEmpty()) {
            by_relaxed_subject[relaxed].append(node.id);
        }
    }

    for (auto &node : bundle->nodes) {
        node.issuers.clear();
        node.children.clear();
        node.cycle       = false;
        node.missingIssuer = false;
        node.issuerSearchTruncated = false;
    }
    bundle->relationTruncations = 0;

    CertContexts contexts(bundle);

    // Resolve verified self-signed nodes first. Besides classifying them, this
    // removes them from the candidate search: a bundle of 1000 same-DN
    // self-signed certificates would otherwise test ~1M signature pairs.
    for (auto &node : bundle->nodes) {
        node.selfSigned = false;
        node.selfIssued = false;
        if (node.info.subject == node.info.issuer && !node.info.der.isEmpty()) {
            node.selfSigned = verifyWithContexts(contexts.get(node.id),
                                                 contexts.get(node.id));
            node.selfIssued = !node.selfSigned;
        }
    }

    // One budget covers candidate construction as well as signature checks:
    // neither phase may inflate work on a hostile same-DN bundle.
    constexpr int kMaxChecksPerNode     = 64;
    constexpr int kMaxCandidatesPerNode = 64;
    constexpr int kMaxWorkPerBundle     = 20000;
    int work = 0;

    for (auto &node : bundle->nodes) {
        if (node.selfSigned) {
            continue;
        }
        QVector<int> candidates;
        QSet<int> seen;
        bool truncated = false;
        auto addCandidate = [&](int id) {
            if (id == node.id || seen.contains(id)) {
                return;
            }
            if (seen.size() >= kMaxCandidatesPerNode
                || work >= kMaxWorkPerBundle) {
                // The remaining issuers stay unexamined; record it so this node
                // never receives a verdict the evidence cannot support.
                truncated = true;
                return;
            }
            seen.insert(id);
            candidates.append(id);
            ++work;
        };
        auto take = [&](const QVector<int> &raw) {
            for (int id : raw) {
                if (work >= kMaxWorkPerBundle) {
                    truncated = true;
                    return;
                }
                addCandidate(id);
            }
        };
        if (!node.info.authorityKeyId.isEmpty()) {
            take(by_ski.value(node.info.authorityKeyId.toLatin1()));
            // An AKI does not rule out an issuer that omits SKI. Such a name
            // candidate is safe to verify: a certificate carrying a different
            // SKI would contradict the AKI and is never substituted.
            for (int id : by_subject.value(node.info.issuer)) {
                if (bundle->nodes.at(id).info.subjectKeyId.isEmpty()) {
                    addCandidate(id);
                }
            }
        }
        else {
            // Only the issuer name is usable here: an issuer+serial hash is
            // keyed on the node's own issuer DN and serial, so a hit identifies
            // a sibling re-issue (or the node itself), never a parent.
            take(by_subject.value(node.info.issuer));
        }

        PCCERT_CONTEXT subject_ctx = contexts.get(node.id);
        int node_checks            = 0;
        // Verifies every candidate added since `start` and appends the ones that
        // sign this node. Returns true as soon as one issuer is confirmed.
        auto verifyCandidates = [&](int start) {
            for (int index = start; index < candidates.size(); ++index) {
                if (node_checks >= kMaxChecksPerNode
                    || work >= kMaxWorkPerBundle) {
                    // Candidates past this point are never examined.
                    truncated = true;
                    break;
                }
                const int candidate = candidates.at(index);
                const auto &parent  = bundle->nodes.at(candidate);
                // Without DER there is nothing to verify (synthetic graph
                // inputs); real bundles always carry it.
                if (node.info.der.isEmpty() || parent.info.der.isEmpty()) {
                    node.issuers.append(candidate);
                    bundle->nodes[candidate].children.append(node.id);
                    continue;
                }
                ++node_checks;
                ++work;
                if (!verifyWithContexts(subject_ctx, contexts.get(candidate))) {
                    continue;
                }
                node.issuers.append(candidate);
                bundle->nodes[candidate].children.append(node.id);
            }
            return !node.issuers.isEmpty();
        };
        if (!verifyCandidates(0)) {
            // No textual match: retry the name lookup with case and whitespace
            // folded, which is what a CA that re-encoded its own DN produces.
            const QString relaxed = normalizedName(node.info.issuer);
            if (!relaxed.isEmpty()) {
                const int first = candidates.size();
                take(by_relaxed_subject.value(relaxed));
                verifyCandidates(first);
            }
        }
        node.issuerSearchTruncated = truncated;
        if (truncated) {
            ++bundle->relationTruncations;
        }
    }

    classifyRelations(bundle);
}

namespace {

quint64 edgeKey(int parent, int child)
{
    return (quint64(static_cast<quint32>(parent)) << 32)
           | static_cast<quint32>(child);
}

bool validId(const CertBundle &bundle, int id)
{
    return id >= 0 && id < bundle.nodes.size();
}

// A back edge is the only edge that removes an acyclic route to its target.
// Starting from roots keeps the tree edge into a cross-signed CA intact even
// when that CA appears earlier in the file than its root.
void findCycleEdges(const CertBundle &bundle, const QVector<int> &seeds,
                    QSet<quint64> *edges)
{
    QVector<int> color(bundle.nodes.size(), 0);
    std::function<void(int)> dfs = [&](int id) {
        color[id] = 1;
        for (int child : bundle.nodes.at(id).children) {
            if (!validId(bundle, child)) {
                continue;
            }
            if (color[child] == 1) {
                edges->insert(edgeKey(id, child));
            }
            else if (color[child] == 0) {
                dfs(child);
            }
        }
        color[id] = 2;
    };
    for (int id : seeds) {
        if (validId(bundle, id) && color[id] == 0) {
            dfs(id);
        }
    }
    for (int i = 0; i < bundle.nodes.size(); ++i) {
        if (color[i] == 0) {
            dfs(i);
        }
    }
}

// Tarjan components restricted to cyclic nodes. A component with no issuer
// outside itself is a pure-cycle source and needs one display representative.
void findCycleComponents(const CertBundle &bundle, QVector<QVector<int>> *components,
                         QHash<int, int> *component_of)
{
    const int n = bundle.nodes.size();
    QVector<int> index(n, -1);
    QVector<int> low(n, 0);
    QVector<int> stack;
    QVector<bool> on_stack(n, false);
    int next_index = 0;
    std::function<void(int)> visit = [&](int id) {
        index[id] = low[id] = next_index++;
        stack.append(id);
        on_stack[id] = true;
        for (int child : bundle.nodes.at(id).children) {
            if (!validId(bundle, child)) {
                continue;
            }
            if (index[child] < 0) {
                visit(child);
                low[id] = qMin(low[id], low[child]);
            }
            else if (on_stack[child]) {
                low[id] = qMin(low[id], index[child]);
            }
        }
        if (low[id] != index[id]) {
            return;
        }
        QVector<int> comp;
        int member = 0;
        do {
            member = stack.takeLast();
            on_stack[member] = false;
            comp.append(member);
        } while (member != id);
        const bool cyclic = comp.size() > 1
                            || bundle.nodes.at(id).children.contains(id);
        if (!cyclic) {
            return;
        }
        const int at = components->size();
        for (int m : comp) {
            component_of->insert(m, at);
        }
        components->append(comp);
    };
    for (int i = 0; i < n; ++i) {
        if (index[i] < 0) {
            visit(i);
        }
    }
}

}  // namespace

void classifyRelations(CertBundle *bundle)
{
    if (!bundle) {
        return;
    }
    QVector<int> dfs_seeds;
    QSet<int> seeded;
    for (const auto &node : bundle->nodes) {
        if (node.selfSigned && !seeded.contains(node.id)) {
            seeded.insert(node.id);
            dfs_seeds.append(node.id);
        }
    }
    for (const auto &node : bundle->nodes) {
        if (node.issuers.isEmpty() && !seeded.contains(node.id)) {
            seeded.insert(node.id);
            dfs_seeds.append(node.id);
        }
    }
    QSet<quint64> cycle_edges;
    findCycleEdges(*bundle, dfs_seeds, &cycle_edges);
    QVector<QVector<int>> components;
    QHash<int, int> component_of;
    findCycleComponents(*bundle, &components, &component_of);

    for (auto &node : bundle->nodes) {
        node.cycle         = component_of.contains(node.id);
        node.missingIssuer = false;
        node.inChain       = false;
    }

    bundle->displayRoots.clear();
    for (auto &node : bundle->nodes) {
        if (node.issuers.isEmpty()) {
            bundle->displayRoots.append(node.id);
        }
    }
    for (int i = 0; i < components.size(); ++i) {
        bool has_external_issuer = false;
        for (int id : components.at(i)) {
            for (int issuer : bundle->nodes.at(id).issuers) {
                if (!component_of.contains(issuer)
                    || component_of.value(issuer) != i) {
                    has_external_issuer = true;
                }
            }
        }
        if (!has_external_issuer) {
            // The tree entry of a cycle must not depend on block order: prefer
            // an end entity over a CA, then the lexicographic SKI, and only
            // then the id. Equivalent bundles therefore open at the same node.
            int representative = -1;
            for (int id : components.at(i)) {
                if (representative < 0) {
                    representative = id;
                    continue;
                }
                const CertInfo &candidate = bundle->nodes.at(id).info;
                const CertInfo &current =
                    bundle->nodes.at(representative).info;
                bool better = false;
                if (candidate.isCa != current.isCa) {
                    better = !candidate.isCa;
                }
                else if (candidate.subjectKeyId.isEmpty()
                         != current.subjectKeyId.isEmpty()) {
                    better = !candidate.subjectKeyId.isEmpty();
                }
                else if (candidate.subjectKeyId != current.subjectKeyId) {
                    better = candidate.subjectKeyId < current.subjectKeyId;
                }
                else {
                    better = id < representative;
                }
                if (better) {
                    representative = id;
                }
            }
            bundle->displayRoots.append(representative);
        }
    }
    std::sort(bundle->displayRoots.begin(), bundle->displayRoots.end());
    bundle->displayRoots.erase(
        std::unique(bundle->displayRoots.begin(), bundle->displayRoots.end()),
        bundle->displayRoots.end());

    bundle->leafCandidates.clear();
    bundle->rootCandidates.clear();
    bundle->orphans.clear();
    for (auto &node : bundle->nodes) {
        bool has_usable_child = false;
        for (int child : node.children) {
            if (validId(*bundle, child)
                && !cycle_edges.contains(edgeKey(node.id, child))) {
                has_usable_child = true;
                break;
            }
        }
        if (!has_usable_child) {
            bundle->leafCandidates.append(node.id);
        }

        if (node.selfSigned) {
            node.structure = ChainStructure::SelfSigned;
            bundle->rootCandidates.append(node.id);
            continue;
        }
        bool any_live_issuer = false;
        for (int issuer : node.issuers) {
            if (validId(*bundle, issuer)
                && !cycle_edges.contains(edgeKey(issuer, node.id))) {
                any_live_issuer = true;
            }
        }
        if (!any_live_issuer) {
            if (node.issuerSearchTruncated) {
                // Issuers were left unexamined, so neither "missing
                // intermediate" nor "orphan" is a verdict the evidence
                // supports.
                node.structure = ChainStructure::Indeterminate;
                continue;
            }
            // Only an end entity whose issuer DN/AKI names a CA outside the
            // bundle gets "missing intermediate". A standalone CA (or any node
            // that issues others) remains an orphan.
            const bool names_issuer = !node.info.authorityKeyId.isEmpty()
                                      || node.info.subject != node.info.issuer;
            const bool end_entity = !node.info.isCa && node.children.isEmpty();
            if (node.selfIssued || !end_entity || !names_issuer) {
                node.structure = ChainStructure::Orphan;
                bundle->orphans.append(node.id);
            }
            else {
                node.structure     = ChainStructure::MissingIntermediate;
                node.missingIssuer = true;
            }
            continue;
        }
        node.structure = ChainStructure::Complete;
    }

    // A leaf candidate whose chain never reaches a verified root must say
    // "missing intermediate" instead of "complete". The visited set already
    // terminates cycles, so every edge can contribute to reachability.
    QSet<int> reachable;
    for (int root : bundle->rootCandidates) {
        QVector<int> stack{root};
        while (!stack.isEmpty()) {
            const int id = stack.takeLast();
            if (reachable.contains(id)) {
                continue;
            }
            reachable.insert(id);
            for (int child : bundle->nodes[id].children) {
                if (validId(*bundle, child)) {
                    stack.append(child);
                }
            }
        }
    }
    for (auto &node : bundle->nodes) {
        node.inChain = reachable.contains(node.id);
        if (node.structure == ChainStructure::Complete && !node.inChain) {
            if (node.issuerSearchTruncated) {
                node.structure = ChainStructure::Indeterminate;
            }
            else {
                node.structure     = ChainStructure::MissingIntermediate;
                node.missingIssuer = true;
            }
        }
        node.depth = 0;
    }

    // BFS depth from every display root; every unvisited component starts its
    // own tree.
    QVector<bool> visited(bundle->nodes.size(), false);
    auto bfs = [&](int start) {
        QVector<int> queue{start};
        visited[start]                = true;
        bundle->nodes[start].depth = 0;
        int head              = 0;
        while (head < queue.size()) {
            const int id = queue.at(head++);
            for (int child : bundle->nodes[id].children) {
                if (!validId(*bundle, child) || visited[child]) {
                    continue;
                }
                visited[child]             = true;
                bundle->nodes[child].depth = bundle->nodes[id].depth + 1;
                queue.append(child);
            }
        }
    };
    for (int root : bundle->displayRoots) {
        if (!visited[root]) {
            bfs(root);
        }
    }
    for (int i = 0; i < bundle->nodes.size(); ++i) {
        if (!visited[i]) {
            bfs(i);
        }
    }

    bundle->otherCertificates.clear();
    for (auto &node : bundle->nodes) {
        // Cycle members with no display root of their own are rendered with
        // their component; every other certificate is a hierarchy entry point.
        if (node.cycle && !bundle->displayRoots.contains(node.id)
            && !bundle->leafCandidates.contains(node.id)) {
            bundle->otherCertificates.append(node.id);
        }
    }
}

// The node whose summary the viewer shows first. Kept in core so the trust
// pass and the certificate list always agree on one leaf.
int preferredLeafId(const CertBundle &bundle)
{
    int best       = -1;
    int best_score = -1;
    for (int id : bundle.leafCandidates) {
        if (id < 0 || id >= bundle.nodes.size()) {
            continue;
        }
        const CertNode &node = bundle.nodes.at(id);
        int score = 0;
        if (!node.info.isCa) {
            score += 8;
        }
        if (!node.info.caFlags.isEmpty()) {
            score += 2;
        }
        if (!node.info.eku.isEmpty() || !node.info.keyUsage.isEmpty()) {
            score += 2;
        }
        if (!node.cycle) {
            score += 1;
        }
        // No trust term here: trust is resolved *after* the leaf is chosen, so a
        // score that depended on it could never see a verdict. Preferring a
        // trusted leaf would mean resolving trust for every candidate first,
        // which is the one chain build per certificate that finalizeBundle
        // deliberately avoids.
        if (score > best_score) {
            best_score = score;
            best       = id;
        }
    }
    return best;
}

void finalizeBundle(CertBundle *bundle)
{
    if (!bundle) {
        return;
    }
    matchKeys(bundle);
    buildRelations(bundle);
    // Chain building is the expensive step: a bundle of independent roots would
    // otherwise pay for one CertGetCertificateChain per certificate. Only the
    // summary leaf is resolved here; every other node resolves on selection.
    const int leaf = preferredLeafId(*bundle);
    if (leaf >= 0) {
        updateNodeTrust(bundle, leaf);
    }
}

void updateNodeTrust(CertBundle *bundle, int node_id)
{
    if (!bundle || node_id < 0 || node_id >= bundle->nodes.size()) {
        return;
    }
    auto &node        = bundle->nodes[node_id];
    node.trustResolved = true;
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING,
        reinterpret_cast<const BYTE *>(node.info.der.constData()),
        static_cast<DWORD>(node.info.der.size()));
    if (!ctx) {
        node.trust = ChainTrust::Unverified;
        return;
    }
    // The chain engine is offline, so every bundle certificate must be visible
    // in hAdditionalStore; otherwise an intermediate that is not installed in
    // Windows reads as CERT_TRUST_IS_PARTIAL_CHAIN.
    HCERTSTORE extra = ensureTrustStore(bundle);
    if (!extra) {
        CertFreeCertificateContext(ctx);
        node.trust = ChainTrust::Unverified;
        return;
    }

    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof(para);
    const DWORD flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
                        | CERT_CHAIN_DISABLE_AIA
                        | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    const BOOL ok = CertGetCertificateChain(nullptr, ctx, nullptr, extra, &para,
                                            flags, nullptr, &chain);
    if (!ok || !chain) {
        node.trust = ChainTrust::Unverified;
        CertFreeCertificateContext(ctx);
        return;
    }

    bool untrusted = false;
    bool trusted   = false;
    if (chain->cChain > 0) {
        PCERT_SIMPLE_CHAIN simple = chain->rgpChain[0];
        const DWORD err           = simple->TrustStatus.dwErrorStatus;
        // A partial chain only means the issuer is missing from the bundle, not
        // that a root is distrusted; the structural state already reports the
        // gap, so the trust chip must stay Unverified instead of claiming
        // "Untrusted root" for a root that is not even present. Windows can set
        // both bits on one chain, so the partial-chain bit is decided first.
        const bool partial = (err & CERT_TRUST_IS_PARTIAL_CHAIN) != 0;
        if (!partial && (err & CERT_TRUST_IS_UNTRUSTED_ROOT)) {
            untrusted = true;
        }
        if (simple->cElement > 0 && chain->TrustStatus.dwErrorStatus == 0
            && simple->TrustStatus.dwErrorStatus == 0) {
            trusted = true;
        }
    }
    if (untrusted) {
        node.trust = ChainTrust::UntrustedRoot;
    }
    else if (trusted) {
        node.trust = ChainTrust::TrustedRoot;
    }
    else {
        node.trust = ChainTrust::Unverified;
    }
    CertFreeCertificateChain(chain);
    CertFreeCertificateContext(ctx);
}

}  // namespace cert
