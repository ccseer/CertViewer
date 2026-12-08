#pragma once

#include <QDateTime>
#include <QPair>
#include <QString>
#include <QStringList>
#include <QVector>
#include <qt_windows.h>

namespace cert {

enum class KeyMatch { None, Verified, Mismatch, Unverified, Encrypted };

enum class ChainStructure {
    Complete,
    MissingIntermediate,
    SelfSigned,
    Orphan,
    Indeterminate
};

enum class ChainTrust { TrustedRoot, UntrustedRoot, Unverified };

struct PrivateKeyInfo {
    QString blockType;      // "PRIVATE KEY" / "RSA PRIVATE KEY" / ...
    QString algorithm;      // "RSA" / "EC" / "DSA" / "Ed25519"
    QByteArray curveOid;    // dotted curve OID, EC only
    QByteArray derBody;     // decoded DER body, cleared once matching is done
    int keyBits = 0;
    bool encrypted = false;
    bool unsupported = false;  // sensitive armor we refuse to decode or reveal
    bool storeBound = false;  // PKCS#12/7 key; match decided by handle probe
    int matchedCertIndex = -1;  // index into CertBundle::nodes
    KeyMatch match = KeyMatch::None;

    QString algorithmText() const;
    QString matchText() const;
};

// Fixed-width textual metadata read once at parse time. Kept free of
// PCCERT_CONTEXT so a node never outlives its store.
struct CertInfo {
    QString subject;
    QString subjectShort;  // "CN, O"
    QString issuer;
    QString issuerShort;
    QString serial;
    QString subjectKeyId;    // hex
    QString authorityKeyId;  // hex
    QString signatureAlgorithm;
    QString publicKeyAlgorithm;
    QString curve;
    int publicKeyBits = 0;
    QDateTime notBefore;
    QDateTime notAfter;
    QVector<QPair<QString, QString>> sans;  // {"DNS", "example.com"}
    QStringList keyUsage;
    QStringList eku;
    // An extension that is present but undecodable must not read as "absent":
    // the purpose verdict depends on the difference.
    bool keyUsagePresent = false;
    bool keyUsageDecoded = false;
    bool ekuPresent      = false;
    bool ekuDecoded      = false;
    QStringList caFlags;
    bool isCa = false;
    QByteArray der;  // owned copy, used for PEM re-encode
    QString sha1;
    QString sha256;
    QStringList aiaUrls;
    QVector<QPair<QString, bool>> extensions;  // dotted OID, critical flag
};

struct CertNode {
    CertInfo info;
    int id = -1;
    int depth = 0;
    bool selfSigned = false;  // Subject == Issuer AND self-verification passed
    bool selfIssued = false;  // Subject == Issuer but verification failed
    bool cycle = false;
    bool inChain = false;
    bool missingIssuer = false;
    bool keyMatch = false;
    // The issuer search stopped at a budget cap, so an absent issuer is not
    // evidence that the issuer is really absent.
    bool issuerSearchTruncated = false;
    // Trust is resolved on demand; only the bundle's summary leaf is resolved
    // during finalization.
    bool trustResolved = false;
    ChainStructure structure = ChainStructure::Orphan;
    ChainTrust trust  = ChainTrust::Unverified;
    QVector<int> children;
    QVector<int> issuers;
};

struct CertBundle {
    enum class Kind { Pem, Der, Pkcs7, Pkcs12, Text, Binary, KeyOnly };

    Kind kind = Kind::Binary;
    QVector<CertNode> nodes;  // flat table; index == node id
    QVector<PrivateKeyInfo> keys;
    QVector<int> leafCandidates;
    QVector<int> rootCandidates;
    QVector<int> displayRoots;  // hierarchy entry points, including cycle representatives
    QVector<int> orphans;
    QVector<int> otherCertificates;
    HCERTSTORE store = nullptr;  // PKCS#12 / PKCS#7 owned
    HCERTSTORE trustStore = nullptr;  // scratch store for offline chain building
    int trustStoreSize = -1;  // node count captured in trustStore
    QString pemBlockTypes;          // types seen, joined with ", "
    int certCount       = 0;
    int csrCount        = 0;
    int otherBlockCount = 0;
    int truncatedCerts  = 0;  // beyond the 1000-certificate display cap
    int truncatedBlocks = 0;  // armor whose decoded body exceeded the size cap
    int omittedKeys     = 0;  // key blocks beyond the key-list cap
    int relationTruncations = 0;  // nodes whose issuer search hit a budget cap
    bool keyOnly        = false;  // only private-key blocks, no certificates
    bool sensitiveUnsupported = false;  // private armor kept out of the text path
    bool noPassword     = false;  // PKCS#12 opened with an empty password
    bool corrupted      = false;  // PKCS#12 / PKCS#7 outer structure rejected
    QString note;                 // inline empty-state reason

    ~CertBundle();

    bool isEmpty() const
    {
        return nodes.isEmpty() && keys.isEmpty();
    }
};

// True when a byte buffer looks like human-readable text.
bool isTextualContent(const QByteArray &bytes);

// "CN | O" short label derived from a DN string.
QString shortName(const QString &dn);

// One line per result-level truncation that hides content from the user.
// Shared by the summary card and the status pages so a capped bundle is
// reported on every surface that can display it.
QStringList bundleNotices(const CertBundle &bundle);

}  // namespace cert
