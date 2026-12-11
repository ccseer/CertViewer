#include <QtTest>

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>

#include "core/certinfo.h"
#include "core/certmodel.h"
#include "core/chainbuilder.h"
#include "core/containerprobe.h"
#include "core/derwalk.h"
#include "core/keymatcher.h"
#include "core/pemsplitter.h"
#include "core/pfxloader.h"

namespace {

// Serial number read straight from the DER (big-endian INTEGER), independent of
// CryptoAPI's little-endian blob convention.
QString serialFromDer(const QByteArray &der)
{
    cert::der::Tlv cert;
    if (!cert::der::read(der, 0, &cert) || cert.tag != 0x30) {
        return {};
    }
    int offset = cert::der::valueOffset(cert, der);
    cert::der::Tlv tbs;
    if (!cert::der::next(der, offset, &tbs, &offset) || tbs.tag != 0x30) {
        return {};
    }
    int t          = cert::der::valueOffset(tbs, der);
    cert::der::Tlv item;
    if (!cert::der::next(der, t, &item, &t)) {
        return {};
    }
    if (item.tag == 0xA0 && !cert::der::next(der, t, &item, &t)) {
        return {};
    }
    // item is the serialNumber INTEGER; drop a leading 0x00 pad.
    const QByteArray bytes(reinterpret_cast<const char *>(item.value),
                           item.length);
    return QString::fromLatin1(cert::der::stripLeadingZeros(bytes).toHex())
        .toUpper();
}

QByteArray readFixture(const QString &name)
{
    QFile file(QStringLiteral("fixtures/") + name);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    return file.readAll();
}

std::shared_ptr<cert::CertBundle> parsePemFile(const QString &name)
{
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    if (!cert::parsePem(bundle.get(), readFixture(name), &error)) {
        return {};
    }
    cert::finalizeBundle(bundle.get());
    return bundle;
}

// Re-armors one DER body so a test can vary the label without touching the
// structure it is testing.
QByteArray armorBlock(const QByteArray &label, const QByteArray &der)
{
    QByteArray out = "-----BEGIN " + label + "-----\n";
    const QByteArray b64 = der.toBase64();
    for (int i = 0; i < b64.size(); i += 64) {
        out += b64.mid(i, 64) + "\n";
    }
    out += "-----END " + label + "-----\n";
    return out;
}

}  // namespace

class CertViewerTests : public QObject {
    Q_OBJECT

private slots:
    void derRoundTrip();
    void pemSplitToleratesCrlfAndComments();
    void pemTrustedCertificateTrimsAux();
    void chainThreeNodes();
    void missingIntermediateDetected();
    void missingIntermediateTrustStaysUnverified();
    void selfSignedFlagged();
    void sameSubjectDifferentSkiDoesNotLink();
    void cycleDoesNotRecurseForever();
    void privateKeyMatchesCertificate();
    void privateKeyMismatchDetected();
    void ecPublicKeyMatchAndMissingField();
    void ecNoPublicKeyKeepsMetadata();
    void ecCurveMismatchRejected();
    void keyOnlyBundleRecognised();
    void openSshKeyIsNotForwardedAsText();
    void unsupportedBlockCounted();
    void truncationIsRejected();
    void largeBundleBudget();
    void kdfScanRejectsHeavyIterations();
    void kdfScanCountsPbes2Pbkdf2Iterations();
    void kdfScanRejectsInnerKdfWithoutMac();
    void pkcs12OpensWithEmptyPassword();
    void pkcs12KeyPresenceMatchesExport();
    void extensionsAndFingerprintsParsed();
    void ipSanRenderedAsAddress();
    void readUIntRejectsInvalidIntegers();
    void shortNameKeepsEscapedComma();
    void pemMalformedBlocksCountTowardCap();
    void akiFallbackLinksIssuerWithoutSki();
    void independentSelfIssuedIsOrphan();
    void rsaPublicOnlyIsNotVerified();
    void ecMissingCurveOidIsNotVerified();
    void malformedSensitiveArmorIsNotForwarded();
    void unpairedSensitiveArmorIsNotForwarded();
    void pbes2WithoutParametersRejected();
    void standaloneCaStaysOrphan();
    void sameIssuerCandidatesAreLinear();
    void malformedInnerSafeIsRejected();
    void crossSignedDescendantStaysComplete();
    void unclosedBeginDoesNotHidePrivateKey();
    void encryptedPemHeadersAreClassified();
    void longPreambleStillDetectsPemArmor();
    void ecKeyWithoutCurveIsUnverified();
    void explicitCertificateCurveIsUnverified();
    void md5SignatureIsWeak();
    void p521ScalarReports521Bits();
    void macDataMustEndWithInteger();
    void berIndefiniteLengthPfxIsScanned();
    void deepBerNestingIsRejected();
    void cycleDetectionStartsAtRoot();
    void nestedPrivateKeyArmorIsNotForwarded();
    void emptyEcPublicPointIsUnverified();
    void macDataWithoutIterationsDefaultsToOne();
    void truncatedIssuerSearchIsIndeterminate();
    void oversizedBlockIsCountedSeparately();
    void omittedKeysAreCounted();
    void onlySummaryLeafResolvesTrust();
    void bundleNoticesCoverEveryTruncation();
    void incompletePrivateKeyHeaderIsNotForwarded();
    void manyDistinctArmorLabelsStayLinear();
    void pfxVersionMustBeThree();
    void pfxAuthSafeMustBeData();
    void pfxMacDataShapeIsValidated();
    void explicitWrapperMustBeFullyConsumed();
    void emptyOrInvalidEkuIsNotDecoded();
    void aiaOnlyListsOcspAndIssuers();
    void usageExtensionsReportDecodeFailure();
    void validityStateClassifiesExpiredAndFuture();
    void keyUnderForeignArmorIsNotForwarded();
    void ecCompressedPublicPointMatchesCertificate();
    void compressedPointSignMismatchIsRejected();
    void issuerNameCaseDifferenceStillLinks();
    void unsupportedMacIsNotAPasswordVerdict();
    void unsupportedPrfWithoutKeyLengthIsRejected();
};

void CertViewerTests::derRoundTrip()
{
    const QByteArray der = readFixture("rsa2048.der");
    QVERIFY(!der.isEmpty());
    auto bundle = std::make_shared<cert::CertBundle>();
    QString error;
    QVERIFY(cert::parseDerCertificate(bundle.get(), der, &error));
    QCOMPARE(bundle->nodes.size(), 1);
    QVERIFY(!bundle->nodes.first().info.subject.isEmpty());
    QVERIFY(!bundle->nodes.first().info.sha256.isEmpty());
}

void CertViewerTests::pemSplitToleratesCrlfAndComments()
{
    QByteArray pem = "This is a note from the vendor\r\n";
    pem += readFixture("rsa2048-selfsigned.pem").replace('\n', "\r\n");
    const auto parsed = cert::splitPem(pem);
    QCOMPARE(parsed.blocks.size(), 1);
    QCOMPARE(parsed.blocks.first().type, QStringLiteral("CERTIFICATE"));
}

void CertViewerTests::pemTrustedCertificateTrimsAux()
{
    QByteArray pem = readFixture("rsa2048-selfsigned.pem");
    pem.replace("BEGIN CERTIFICATE", "BEGIN TRUSTED CERTIFICATE");
    pem.replace("END CERTIFICATE", "END TRUSTED CERTIFICATE");
    const auto parsed = cert::splitPem(pem);
    QCOMPARE(parsed.blocks.size(), 1);
    const QByteArray der = parsed.blocks.first().body;
    QVERIFY(cert::der::firstSequenceLength(der) > 0);
    QCOMPARE(cert::der::firstSequenceLength(der), der.size());
}

void CertViewerTests::chainThreeNodes()
{
    auto bundle = parsePemFile("chain3.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 3);
    QCOMPARE(bundle->rootCandidates.size(), 1);
    QVERIFY(!bundle->leafCandidates.isEmpty());
}

void CertViewerTests::missingIntermediateDetected()
{
    auto bundle = parsePemFile("chain-missing-intermediate.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    const auto &leaf = bundle->nodes.first();
    QCOMPARE(leaf.structure, cert::ChainStructure::MissingIntermediate);
    QVERIFY(leaf.missingIssuer);
}

void CertViewerTests::missingIntermediateTrustStaysUnverified()
{
    // VF-C08. The chain stops because the issuer is absent, so CryptoAPI reports
    // CERT_TRUST_IS_PARTIAL_CHAIN and no untrusted root. The trust chip must say
    // Unverified; claiming "Untrusted root" describes a root that is not there.
    auto bundle = parsePemFile("chain-missing-intermediate.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    QVERIFY(bundle->nodes.first().trust == cert::ChainTrust::Unverified);
}

void CertViewerTests::selfSignedFlagged()
{
    auto bundle = parsePemFile("rsa2048-selfsigned.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    QVERIFY(bundle->nodes.first().selfSigned);
    QVERIFY(bundle->rootCandidates.contains(0));
    QVERIFY(bundle->nodes.first().children.isEmpty());
}

void CertViewerTests::sameSubjectDifferentSkiDoesNotLink()
{
    auto bundle = parsePemFile("same-subject-diff-ski.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 2);
    for (const auto &node : bundle->nodes) {
        QVERIFY(node.issuers.isEmpty());
        QVERIFY(node.children.isEmpty());
    }
}

void CertViewerTests::cycleDoesNotRecurseForever()
{
    // A <-> B cross-signing is driven at the graph level: openssl cannot emit a
    // pure cycle in one shot.
    cert::CertBundle bundle;
    bundle.nodes.resize(2);
    bundle.nodes[0].id           = 0;
    bundle.nodes[0].info.subject = QStringLiteral("CN=A");
    bundle.nodes[0].info.issuer  = QStringLiteral("CN=B");
    bundle.nodes[1].id           = 1;
    bundle.nodes[1].info.subject = QStringLiteral("CN=B");
    bundle.nodes[1].info.issuer  = QStringLiteral("CN=A");
    cert::buildRelations(&bundle);
    QVERIFY(bundle.nodes[0].issuers.contains(1));
    QVERIFY(bundle.nodes[1].issuers.contains(0));
    QVERIFY(bundle.nodes[0].cycle);
    QVERIFY(bundle.nodes[1].cycle);
    QVERIFY(!bundle.leafCandidates.isEmpty());
}

void CertViewerTests::privateKeyMatchesCertificate()
{
    auto bundle = parsePemFile("rsa-with-key.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().match == cert::KeyMatch::Verified);
    QVERIFY(bundle->nodes.first().keyMatch);
}

void CertViewerTests::privateKeyMismatchDetected()
{
    auto bundle = parsePemFile("rsa-wrong-key.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().match == cert::KeyMatch::Mismatch);
}

void CertViewerTests::ecPublicKeyMatchAndMissingField()
{
    auto with_key = parsePemFile("ec-with-key.pem");
    QVERIFY(with_key);
    QCOMPARE(with_key->keys.size(), 1);
    QVERIFY(with_key->keys.first().match == cert::KeyMatch::Verified);
}

void CertViewerTests::ecNoPublicKeyKeepsMetadata()
{
    for (const char *name : {"ec-no-pubkey.pem", "ec-pkcs8-no-pubkey.pem"}) {
        auto bundle = parsePemFile(QString::fromLatin1(name));
        QVERIFY2(bundle, name);
        QCOMPARE(bundle->keys.size(), 1);
        const auto &key = bundle->keys.first();
        QVERIFY2(key.algorithm == QLatin1String("EC"), name);
        QVERIFY2(key.keyBits > 0, name);
        QVERIFY2(!key.curveOid.isEmpty(), name);
        QVERIFY2(key.match == cert::KeyMatch::Unverified, name);
    }
}

void CertViewerTests::ecCurveMismatchRejected()
{
    // Patch the named-curve OID in a key that still carries the matching P-256
    // public point. Previously the curve check was bypassed, so this pair read
    // Verified; with the OID decoded it must be a Mismatch.
    cert::PemParseResult parsed = cert::splitPem(readFixture("ec-with-key.pem"));
    QCOMPARE(parsed.blocks.size(), 2);
    const QByteArray p256_oid("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 10);
    bool patched = false;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("EC PRIVATE KEY")
            && block.type != QLatin1String("PRIVATE KEY")) {
            continue;
        }
        const int pos = block.body.indexOf(p256_oid);
        if (pos >= 0) {
            block.body[pos + p256_oid.size() - 1] = 0x08;
            patched = true;
        }
    }
    QVERIFY(patched);

    QByteArray rebuilt;
    for (const auto &block : parsed.blocks) {
        rebuilt += QByteArray("-----BEGIN ") + block.type.toLatin1()
                   + "-----\n";
        const QByteArray b64 = block.body.toBase64();
        for (int i = 0; i < b64.size(); i += 64) {
            rebuilt += b64.mid(i, 64) + "\n";
        }
        rebuilt += QByteArray("-----END ") + block.type.toLatin1()
                   + "-----\n";
    }

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), rebuilt, &error));
    cert::finalizeBundle(bundle.get());
    QCOMPARE(bundle->keys.size(), 1);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Mismatch);
}

void CertViewerTests::keyOnlyBundleRecognised()
{
    auto bundle = parsePemFile("key-only.pem");
    QVERIFY(bundle);
    QVERIFY(bundle->nodes.isEmpty());
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keyOnly);
    QVERIFY(bundle->keys.first().match == cert::KeyMatch::Unverified);
}

void CertViewerTests::truncationIsRejected()
{
    const QByteArray truncated = readFixture("truncated.pfx");
    if (truncated.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    // PFXIsPFXBlob is shallow and may still pass; the outer-structure scan is
    // what must reject a truncated container.
    const cert::PfxScan scan = cert::scanPfx(truncated);
    QVERIFY(!scan.ok);
}

void CertViewerTests::kdfScanRejectsHeavyIterations()
{
    const QByteArray heavy = readFixture("kdf-heavy.pfx");
    if (heavy.isEmpty()) {
        QSKIP("kdf-heavy.pfx fixture not generated");
    }
    const cert::PfxScan scan = cert::scanPfx(heavy);
    QVERIFY(scan.ok);
    QVERIFY(scan.iterationTotal > 0);
    QVERIFY(scan.iterationsOverLimit);
}

void CertViewerTests::kdfScanRejectsInnerKdfWithoutMac()
{
    // -nomac removes MacData entirely, so a scan that only reads the outer
    // iteration count scores zero even though the inner PBKDF2 count is high.
    const QByteArray bytes = readFixture("kdf-no-mac.pfx");
    if (bytes.isEmpty()) {
        QSKIP("kdf-no-mac.pfx fixture not generated");
    }
    const cert::PfxScan scan = cert::scanPfx(bytes);
    QVERIFY2(scan.ok, "a PFX without MacData is structurally valid");
    QVERIFY2(scan.iterationTotal > cert::kMaxKdfIterations,
             "the inner PBKDF2 count must be unwrapped and counted");
    QVERIFY(scan.iterationsOverLimit);
}

void CertViewerTests::pkcs12OpensWithEmptyPassword()
{
    const QByteArray bytes = readFixture("empty-pass-empty.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    cert::PfxBlob blob = cert::makePfxBlob(bytes);
    cert::EmptyPasswordForm form = cert::EmptyPasswordForm::EmptyString;
    QVERIFY(cert::opensWithEmptyPassword(&blob.blob, &form));
    HCERTSTORE store = cert::importPfx(&blob.blob, QString(), form);
    QVERIFY(store != nullptr);
    if (!store) {
        return;
    }
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pkcs12;
    QString error;
    QVERIFY(cert::populateFromStore(bundle.get(), store, &error));
    QVERIFY(!bundle->nodes.isEmpty());
    CertCloseStore(store, 0);
}

void CertViewerTests::pkcs12KeyPresenceMatchesExport()
{
    struct Case {
        const char *file;
        const char *password;
        bool expect_key;
    };
    const Case cases[] = {
        {"pass123.pfx", "pass123", true},     // key + cert
        {"cert-only.pfx", "", false},         // cert only, no key
        {"openssl-ec.pfx", "pass123", true},  // EC key
    };
    for (const auto &c : cases) {
        const QByteArray bytes = readFixture(QString::fromLatin1(c.file));
        if (bytes.isEmpty()) {
            QSKIP("pfx fixtures not generated");
        }
        cert::PfxBlob blob = cert::makePfxBlob(bytes);
        HCERTSTORE store = cert::importPfx(&blob.blob, QString::fromLatin1(c.password));
        QVERIFY2(store != nullptr, c.file);
        auto bundle  = std::make_shared<cert::CertBundle>();
        bundle->kind = cert::CertBundle::Kind::Pkcs12;
        QString error;
        QVERIFY2(cert::populateFromStore(bundle.get(), store, &error), c.file);
        cert::finalizeBundle(bundle.get());
        QVERIFY2(!bundle->nodes.isEmpty(), c.file);
        if (c.expect_key) {
            QVERIFY2(!bundle->keys.isEmpty(), c.file);
            bool any_verified = false;
            bool any_mismatch = false;
            for (const auto &key : bundle->keys) {
                any_verified = any_verified || key.match == cert::KeyMatch::Verified;
                any_mismatch = any_mismatch
                               || key.match == cert::KeyMatch::Mismatch;
            }
            // VF-C02: a transient CNG key can be present yet unacquirable; that
            // must read "not verified", never "NOT match".
            QVERIFY2(!any_mismatch, c.file);
            QVERIFY2(any_verified || bundle->keys.first().match
                                         == cert::KeyMatch::Unverified,
                     c.file);
        }
        else {
            QVERIFY2(bundle->keys.isEmpty(), c.file);
        }
        CertCloseStore(store, 0);
    }
}

void CertViewerTests::extensionsAndFingerprintsParsed()
{
    auto bundle = parsePemFile("chain3.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 3);

    // leaf fixture carries SAN, CA:FALSE, keyUsage and serverAuth EKU.
    const cert::CertNode *leaf = nullptr;
    for (const auto &node : bundle->nodes) {
        if (node.info.subject.startsWith(QLatin1String("CN=example.com"))) {
            leaf = &node;
        }
    }
    QVERIFY(leaf);
    QVERIFY(!leaf->info.sans.isEmpty());
    QVERIFY(leaf->info.eku.contains(QStringLiteral("serverAuth")));
    QVERIFY(leaf->info.keyUsage.contains(QStringLiteral("digitalSignature")));
    QVERIFY(leaf->info.caFlags.contains(QStringLiteral("CA:FALSE")));
    QVERIFY(!leaf->info.subjectKeyId.isEmpty());
    QVERIFY(!leaf->info.sha1.isEmpty());
    QCOMPARE(leaf->info.sha256.split(':').size(), 32);
    QVERIFY(leaf->info.publicKeyAlgorithm == QLatin1String("RSA"));
    QCOMPARE(leaf->info.publicKeyBits, 2048);
    QVERIFY(leaf->info.signatureAlgorithm == QLatin1String("SHA-256"));

    // VF-C13 / VF-C14. Two independent routes: the DER carries the serial in
    // big-endian, while CryptoAPI hands it over little-endian; and Qt's own
    // hash replaces hardcoded snapshot digests that fixtures regeneration
    // would invalidate.
    QCOMPARE(leaf->info.serial, serialFromDer(leaf->info.der));
    const QByteArray der = leaf->info.der;
    auto toColonHex = [](const QByteArray &hash) {
        QStringList parts;
        for (int i = 0; i < hash.size(); ++i) {
            parts << QString("%1").arg(static_cast<quint8>(hash.at(i)), 2, 16,
                                      QLatin1Char('0')).toUpper();
        }
        return parts.join(QLatin1Char(':'));
    };
    QCOMPARE(leaf->info.sha256,
             toColonHex(QCryptographicHash::hash(der, QCryptographicHash::Sha256)));
    QCOMPARE(leaf->info.sha1,
             toColonHex(QCryptographicHash::hash(der, QCryptographicHash::Sha1)));

    // PEM re-encode must round-trip and use LF only.
    const QString pem = cert::toPem(leaf->info);
    QVERIFY(pem.startsWith(QStringLiteral("-----BEGIN CERTIFICATE-----")));
    QVERIFY(!pem.contains(QLatin1Char('\r')));
}

void CertViewerTests::ipSanRenderedAsAddress()
{
    auto bundle = parsePemFile("chain3.pem");
    QVERIFY(bundle);
    bool saw_ip = false;
    for (const auto &node : bundle->nodes) {
        for (const auto &san : node.info.sans) {
            if (san.first != QLatin1String("IP")) {
                continue;
            }
            // 192.0.2.10 is the fixture's IP SAN; raw bytes must not leak.
            QCOMPARE(san.second, QStringLiteral("192.0.2.10"));
            saw_ip = true;
        }
    }
    QVERIFY(saw_ip);
}

void CertViewerTests::largeBundleBudget()
{
    const QByteArray bytes = readFixture("bundle-1000.pem");
    if (bytes.isEmpty()) {
        QSKIP("bundle-1000.pem not generated (run with -Large)");
    }

    // VF-C10: parse <= 250 ms, relations <= 150 ms, first screen <= 400 ms.
    QElapsedTimer timer;
    timer.start();
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), bytes, &error));
    const qint64 parse_ms = timer.elapsed();
    QVERIFY(bundle->nodes.size() <= 1000);

    timer.restart();
    cert::finalizeBundle(bundle.get());
    const qint64 relations_ms = timer.elapsed();

    qInfo("parse=%lld ms nodes=%d relations=%lld ms leaf=%d",
          static_cast<long long>(parse_ms), int(bundle->nodes.size()),
          static_cast<long long>(relations_ms),
          bundle->leafCandidates.isEmpty() ? -1 : bundle->leafCandidates.first());
    QVERIFY(parse_ms < 250);
    QVERIFY(parse_ms + relations_ms < 800);

    // One more distinct certificate must be counted as truncated, not added.
    QByteArray over_cap = bytes;
    over_cap += "\n";
    over_cap += readFixture("rsa2048-selfsigned.pem");
    auto capped   = std::make_shared<cert::CertBundle>();
    capped->kind  = cert::CertBundle::Kind::Pem;
    QString cap_error;
    QVERIFY(cert::parsePem(capped.get(), over_cap, &cap_error));
    QCOMPARE(capped->nodes.size(), 1000);
    QVERIFY(capped->truncatedCerts >= 1);
}

void CertViewerTests::openSshKeyIsNotForwardedAsText()
{
    const QByteArray bytes = readFixture("open-ssh-key.pem");
    if (bytes.isEmpty()) {
        QSKIP("open-ssh-key.pem fixture not generated");
    }
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    // Sensitive armor is reported inline with an explicit reveal action; the
    // viewer must never auto-switch to Text and expose the whole key.
    QVERIFY(cert::parsePem(bundle.get(), bytes, &error));
    QVERIFY(bundle->nodes.isEmpty());
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().unsupported);
    QVERIFY(bundle->sensitiveUnsupported);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::unsupportedBlockCounted()
{
    // A certificate plus an OPENSSH key: the key stays an explicitly gated
    // unsupported key row and must not be revealed as text.
    QByteArray pem = readFixture("rsa2048-selfsigned.pem");
    pem += "\n";
    pem += readFixture("open-ssh-key.pem");
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QCOMPARE(bundle->nodes.size(), 1);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().unsupported);
    QCOMPARE(bundle->otherBlockCount, 0);
    QVERIFY(!bundle->keyOnly);
}

void CertViewerTests::kdfScanCountsPbes2Pbkdf2Iterations()
{
    // Modern PKCS#12 (openssl >= 1.1.1, no -legacy) encrypts with PBES2 whose
    // KDF params live one SEQUENCE deeper than a legacy PBEParameter. If the
    // scan misses that level, every PBKDF2-heavy container scores 0 and the
    // import guard never fires.
    const QByteArray bytes = readFixture("pbes2-iter.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pbes2-iter.pfx fixture not generated");
    }
    const cert::PfxScan scan = cert::scanPfx(bytes);
    QVERIFY2(scan.ok, "outer structure must parse");
    QVERIFY2(scan.iterationTotal > 0,
             "PBKDF2 iteration count must be found (PBES2 params descent)");
    QVERIFY(scan.iterationsOverLimit);
}

namespace {

QByteArray wrapTlv(unsigned char tag, const QByteArray &content)
{
    QByteArray out;
    out.append(static_cast<char>(tag));
    if (content.size() < 128) {
        out.append(static_cast<char>(content.size()));
    }
    else {
        int bytes = 0;
        for (int value = content.size(); value > 0; value >>= 8) {
            ++bytes;
        }
        out.append(static_cast<char>(0x80 | bytes));
        for (int i = bytes - 1; i >= 0; --i) {
            out.append(static_cast<char>((content.size() >> (8 * i)) & 0xFF));
        }
    }
    return out + content;
}

QByteArray rebuildPem(const cert::PemParseResult &parsed)
{
    QByteArray out;
    for (const auto &block : parsed.blocks) {
        out += QByteArray("-----BEGIN ") + block.type.toLatin1()
               + "-----\n";
        const QByteArray b64 = block.body.toBase64();
        for (int i = 0; i < b64.size(); i += 64) {
            out += b64.mid(i, 64) + "\n";
        }
        out += QByteArray("-----END ") + block.type.toLatin1()
               + "-----\n";
    }
    return out;
}

std::shared_ptr<cert::CertBundle> parseBytes(const QByteArray &pem)
{
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    if (!cert::parsePem(bundle.get(), pem, &error)) {
        return {};
    }
    cert::finalizeBundle(bundle.get());
    return bundle;
}

}  // namespace

void CertViewerTests::readUIntRejectsInvalidIntegers()
{
    cert::der::Tlv tlv;
    quint64 value = 42;
    const quint8 empty[] = {0x00};
    tlv.value = empty;
    tlv.length = 0;
    QVERIFY(!cert::der::readUInt(tlv, &value));
    const quint8 negative[] = {0x80, 0x01};
    tlv.value = negative;
    tlv.length = 2;
    QVERIFY(!cert::der::readUInt(tlv, &value));
    const quint8 padded[] = {0x00, 0x01};
    tlv.value = padded;
    tlv.length = 2;
    QVERIFY(!cert::der::readUInt(tlv, &value));
    const quint8 valid[] = {0x01};
    tlv.value = valid;
    tlv.length = 1;
    QVERIFY(cert::der::readUInt(tlv, &value));
    QCOMPARE(value, quint64(1));
}

void CertViewerTests::shortNameKeepsEscapedComma()
{
    QCOMPARE(cert::shortName(QStringLiteral("CN=Doe\\, John,O=Acme")),
             QStringLiteral("Doe, John | Acme"));
}

void CertViewerTests::pemMalformedBlocksCountTowardCap()
{
    QByteArray pem;
    for (int i = 0; i < cert::kMaxPemBlocks + 1; ++i) {
        pem += "-----BEGIN BOGUS-----\nnot valid base64!!!\n"
               "-----END BOGUS-----\n";
    }
    QElapsedTimer timer;
    timer.start();
    const auto parsed = cert::splitPem(pem);
    QVERIFY(parsed.tooManyBlocks);
    QVERIFY(parsed.blocks.size() <= cert::kMaxPemBlocks);
    QVERIFY(timer.elapsed() < 2000);
}

void CertViewerTests::akiFallbackLinksIssuerWithoutSki()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(2);
    bundle.nodes[0].id = 0;
    bundle.nodes[0].info.subject = QStringLiteral("CN=leaf");
    bundle.nodes[0].info.issuer = QStringLiteral("CN=root");
    bundle.nodes[0].info.authorityKeyId = QStringLiteral("AABB");
    bundle.nodes[1].id = 1;
    bundle.nodes[1].info.subject = QStringLiteral("CN=root");
    bundle.nodes[1].info.issuer = QStringLiteral("CN=root");
    cert::buildRelations(&bundle);
    QVERIFY(bundle.nodes[0].issuers.contains(1));
    QVERIFY(bundle.nodes[1].children.contains(0));
}

void CertViewerTests::independentSelfIssuedIsOrphan()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(1);
    bundle.nodes[0].id = 0;
    bundle.nodes[0].info.subject = QStringLiteral("CN=alone");
    bundle.nodes[0].info.issuer = QStringLiteral("CN=alone");
    cert::buildRelations(&bundle);
    QCOMPARE(bundle.nodes[0].structure, cert::ChainStructure::Orphan);
    QVERIFY(bundle.orphans.contains(0));
}

void CertViewerTests::rsaPublicOnlyIsNotVerified()
{
    cert::PemParseResult parsed
        = cert::splitPem(readFixture("rsa-with-key.pem"));
    bool patched = false;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("PRIVATE KEY")) {
            continue;
        }
        cert::der::Tlv pkcs8;
        QVERIFY(cert::der::read(block.body, 0, &pkcs8) && pkcs8.tag == 0x30);
        int p = cert::der::valueOffset(pkcs8, block.body);
        cert::der::Tlv version;
        cert::der::Tlv algorithm;
        cert::der::Tlv key;
        QVERIFY(cert::der::next(block.body, p, &version, &p));
        QVERIFY(cert::der::next(block.body, p, &algorithm, &p));
        QVERIFY(cert::der::next(block.body, p, &key, nullptr)
                && key.tag == 0x04);
        const QByteArray pkcs1 = cert::der::sliceValue(block.body, key);
        cert::der::Tlv seq;
        QVERIFY(cert::der::read(pkcs1, 0, &seq) && seq.tag == 0x30);
        int q = cert::der::valueOffset(seq, pkcs1);
        cert::der::Tlv v;
        cert::der::Tlv n;
        cert::der::Tlv e;
        QVERIFY(cert::der::next(pkcs1, q, &v, &q) && v.tag == 0x02);
        QVERIFY(cert::der::next(pkcs1, q, &n, &q) && n.tag == 0x02);
        QVERIFY(cert::der::next(pkcs1, q, &e, nullptr) && e.tag == 0x02);
        const int start = cert::der::valueOffset(seq, pkcs1);
        const int end   = cert::der::endOffset(e, pkcs1);
        const QByteArray public_only
            = wrapTlv(0x30, pkcs1.mid(start, end - start));
        const QByteArray oid("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01",
                             11);
        const QByteArray inner = wrapTlv(0x02, QByteArray("\x00", 1))
                                 + wrapTlv(0x30, oid + QByteArray("\x05\x00", 2))
                                 + wrapTlv(0x04, public_only);
        block.body = wrapTlv(0x30, inner);
        patched    = true;
    }
    QVERIFY(patched);
    auto bundle = parseBytes(rebuildPem(parsed));
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().match != cert::KeyMatch::Verified);
}

void CertViewerTests::ecMissingCurveOidIsNotVerified()
{
    cert::PemParseResult parsed = cert::splitPem(readFixture("ec-with-key.pem"));
    const QByteArray p256_oid("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 10);
    bool patched = false;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("EC PRIVATE KEY")
            && block.type != QLatin1String("PRIVATE KEY")) {
            continue;
        }
        const int pos = block.body.indexOf(p256_oid);
        if (pos >= 0) {
            block.body[pos + p256_oid.size() - 1] = 0x80;
            patched = true;
        }
    }
    QVERIFY(patched);
    auto bundle = parseBytes(rebuildPem(parsed));
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Unverified);
}

void CertViewerTests::malformedInnerSafeIsRejected()
{
    QByteArray bytes = readFixture("cert-only.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    cert::der::Tlv pfx;
    QVERIFY(cert::der::read(bytes, 0, &pfx) && pfx.tag == 0x30);
    int p = cert::der::valueOffset(pfx, bytes);
    cert::der::Tlv version;
    cert::der::Tlv auth_safe;
    QVERIFY(cert::der::next(bytes, p, &version, &p));
    QVERIFY(cert::der::next(bytes, p, &auth_safe, nullptr));
    int a = cert::der::valueOffset(auth_safe, bytes);
    cert::der::Tlv oid;
    cert::der::Tlv content;
    QVERIFY(cert::der::next(bytes, a, &oid, &a));
    QVERIFY(cert::der::next(bytes, a, &content, nullptr));
    int c = cert::der::valueOffset(content, bytes);
    cert::der::Tlv octet;
    QVERIFY(cert::der::next(bytes, c, &octet, nullptr));
    if (octet.tag != 0x04) {
        QSKIP("unexpected AuthenticatedSafe wrapping");
    }
    bytes[cert::der::valueOffset(octet, bytes)] = 0x31;
    const cert::PfxScan scan = cert::scanPfx(bytes);
    QVERIFY(!scan.ok);
}

void CertViewerTests::malformedSensitiveArmorIsNotForwarded()
{
    QByteArray pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    pem += "!!!not base64!!!\n";
    pem += "-----END OPENSSH PRIVATE KEY-----\n";
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QVERIFY(bundle->sensitiveUnsupported);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().unsupported);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::unpairedSensitiveArmorIsNotForwarded()
{
    // No END line: the splitter produces no block at all, so recording armor
    // must happen at BEGIN rather than after a successful decode.
    const QByteArray pem = "-----BEGIN PRIVATE KEY-----\nABC\n";
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QVERIFY(bundle->sensitiveUnsupported);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().unsupported);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::pbes2WithoutParametersRejected()
{
    const QByteArray oid_data("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01",
                              11);
    const QByteArray oid_shrouded(
        "\x06\x0A\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x02", 13);
    const QByteArray oid_pbes2(
        "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0D", 11);

    // EncryptedPrivateKeyInfo names PBES2 but omits its mandatory parameters.
    const QByteArray epki
        = wrapTlv(0x30, oid_pbes2 + wrapTlv(0x04, QByteArray("x", 1)));
    const QByteArray bag
        = wrapTlv(0x30, oid_shrouded + wrapTlv(0xA0, epki));
    const QByteArray safe_contents = wrapTlv(0x30, bag);
    const QByteArray inner_ci
        = wrapTlv(0x30, oid_data + wrapTlv(0xA0, safe_contents));
    const QByteArray auth_safe = wrapTlv(0x30, inner_ci);
    const QByteArray auth_ci
        = wrapTlv(0x30, oid_data + wrapTlv(0xA0, wrapTlv(0x04, auth_safe)));
    const QByteArray pfx
        = wrapTlv(0x30, wrapTlv(0x02, QByteArray("\x03", 1)) + auth_ci);

    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(pfx.size());
    blob.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(pfx.constData()));
    QCOMPARE(PFXIsPFXBlob(&blob), TRUE);
    const cert::PfxScan scan = cert::scanPfx(pfx);
    QVERIFY(!scan.ok);
}

void CertViewerTests::standaloneCaStaysOrphan()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(1);
    bundle.nodes[0].id = 0;
    bundle.nodes[0].info.subject = QStringLiteral("CN=standalone-ca");
    bundle.nodes[0].info.issuer = QStringLiteral("CN=absent-root");
    bundle.nodes[0].info.isCa = true;
    cert::buildRelations(&bundle);
    QCOMPARE(bundle.nodes[0].structure, cert::ChainStructure::Orphan);
    QVERIFY(bundle.orphans.contains(0));
}

void CertViewerTests::sameIssuerCandidatesAreLinear()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(1000);
    for (int i = 0; i < bundle.nodes.size(); ++i) {
        bundle.nodes[i].id = i;
        bundle.nodes[i].info.subject = QStringLiteral("CN=shared");
        bundle.nodes[i].info.issuer = QStringLiteral("CN=shared");
    }
    QElapsedTimer timer;
    timer.start();
    cert::buildRelations(&bundle);
    const qint64 elapsed = timer.elapsed();
    qInfo("candidate construction=%lld ms", static_cast<long long>(elapsed));
    QVERIFY(elapsed < 2000);
    QVERIFY(bundle.nodes.first().issuers.size() <= 64);
}

void CertViewerTests::crossSignedDescendantStaysComplete()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(5);
    for (int i = 0; i < bundle.nodes.size(); ++i) {
        bundle.nodes[i].id = i;
    }
    bundle.nodes[0].selfSigned = true;
    bundle.nodes[0].children = {1};
    bundle.nodes[1].issuers  = {0};
    bundle.nodes[1].children = {2, 3};
    // A and B cross-sign each other but both have an acyclic route to root.
    bundle.nodes[2].issuers = {1, 3};
    bundle.nodes[2].children = {3, 4};
    bundle.nodes[3].issuers = {1, 2};
    bundle.nodes[3].children = {2};
    bundle.nodes[4].issuers = {2};
    bundle.nodes[4].info.subject = QStringLiteral("CN=leaf");
    bundle.nodes[4].info.issuer = QStringLiteral("CN=cross-a");
    bundle.nodes[4].info.authorityKeyId = QStringLiteral("AABB");
    cert::classifyRelations(&bundle);

    QVERIFY(bundle.nodes[2].cycle);
    QVERIFY(bundle.nodes[3].cycle);
    QVERIFY(!bundle.nodes[4].cycle);
    QCOMPARE(bundle.displayRoots.size(), 1);
    QCOMPARE(bundle.displayRoots.first(), 0);
    QCOMPARE(bundle.nodes[4].structure, cert::ChainStructure::Complete);
    QVERIFY(bundle.nodes[4].inChain);
    QVERIFY(!bundle.leafCandidates.contains(0));
    QVERIFY(bundle.leafCandidates.contains(4));

    cert::CertBundle pure;
    pure.nodes.resize(2);
    for (int i = 0; i < pure.nodes.size(); ++i) {
        pure.nodes[i].id = i;
    }
    pure.nodes[0].issuers = {1};
    pure.nodes[0].children = {1};
    pure.nodes[1].issuers = {0};
    pure.nodes[1].children = {0};
    cert::classifyRelations(&pure);
    QCOMPARE(pure.displayRoots.size(), 1);
}

void CertViewerTests::unclosedBeginDoesNotHidePrivateKey()
{
    const cert::PemParseResult key_file
        = cert::splitPem(readFixture("key-only.pem"));
    QCOMPARE(key_file.blocks.size(), 1);
    const QByteArray b64 = key_file.blocks.first().body.toBase64();
    QByteArray pem = "-----BEGIN CERTIFICATE-----\nNO END LINE\n";
    pem += "-----BEGIN PRIVATE KEY-----\n";
    for (int i = 0; i < b64.size(); i += 64) {
        pem += b64.mid(i, 64) + "\n";
    }
    pem += "-----END PRIVATE KEY-----\n";

    const auto parsed = cert::splitPem(pem);
    QVERIFY(parsed.malformed);
    QVERIFY(parsed.sensitiveArmorTypes.contains(QStringLiteral("PRIVATE KEY")));
    bool saw_key = false;
    for (const auto &block : parsed.blocks) {
        saw_key = saw_key || block.type == QLatin1String("PRIVATE KEY");
    }
    QVERIFY(saw_key);

    auto bundle = parseBytes(pem);
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::encryptedPemHeadersAreClassified()
{
    const cert::PemParseResult plain
        = cert::splitPem(readFixture("rsa-with-key.pem"));
    QByteArray body;
    for (const auto &block : plain.blocks) {
        if (block.type == QLatin1String("PRIVATE KEY")) {
            body = block.body.toBase64();
        }
    }
    QVERIFY(!body.isEmpty());
    QByteArray pem = "-----BEGIN PRIVATE KEY-----\n";
    pem += "Proc-Type: 4,ENCRYPTED\n";
    pem += "DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n";
    for (int i = 0; i < body.size(); i += 64) {
        pem += body.mid(i, 64) + "\n";
    }
    pem += "-----END PRIVATE KEY-----\n";

    const auto parsed = cert::splitPem(pem);
    QCOMPARE(parsed.blocks.size(), 1);
    QVERIFY(parsed.blocks.first().encrypted);
    auto bundle = parseBytes(pem);
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().encrypted);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Encrypted);
}

void CertViewerTests::longPreambleStillDetectsPemArmor()
{
    QByteArray pem(9000, '#');
    pem += "\n";
    pem += readFixture("rsa2048-selfsigned.pem");
    const cert::ProbeResult result = cert::probe(pem);
    QVERIFY(result.has_pem_armor);
    QCOMPARE(result.kind, cert::CertBundle::Kind::Pem);
}

void CertViewerTests::ecKeyWithoutCurveIsUnverified()
{
    cert::PemParseResult parsed = cert::splitPem(readFixture("ec-with-key.pem"));
    const QByteArray p256_oid("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 10);
    bool patched = false;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("EC PRIVATE KEY")
            && block.type != QLatin1String("PRIVATE KEY")) {
            continue;
        }
        const int pos = block.body.indexOf(p256_oid);
        if (pos >= 0) {
            block.body[pos] = 0x30;  // explicit parameters, no named curve
            patched = true;
        }
    }
    QVERIFY(patched);
    auto bundle = parseBytes(rebuildPem(parsed));
    QVERIFY(bundle);
    QCOMPARE(bundle->keys.size(), 1);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Unverified);
}

void CertViewerTests::explicitCertificateCurveIsUnverified()
{
    cert::PemParseResult parsed = cert::splitPem(readFixture("ec-with-key.pem"));
    const QByteArray p256_oid("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 10);
    bool patched = false;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("CERTIFICATE")) {
            continue;
        }
        const int pos = block.body.indexOf(p256_oid);
        if (pos >= 0) {
            block.body[pos] = 0x30;  // explicit ECParameters in the SPKI
            patched = true;
        }
    }
    QVERIFY(patched);
    auto bundle = parseBytes(rebuildPem(parsed));
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    QCOMPARE(bundle->keys.size(), 1);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Unverified);
}

void CertViewerTests::md5SignatureIsWeak()
{
    QCOMPARE(cert::signatureAlgorithmText(
                 QStringLiteral("1.2.840.113549.1.1.4")),
             QStringLiteral("MD5"));
    QCOMPARE(cert::signatureAlgorithmText(
                 QStringLiteral("1.2.840.113549.1.1.2")),
             QStringLiteral("MD2"));
    cert::CertInfo info;
    info.signatureAlgorithm = QStringLiteral("MD5");
    info.publicKeyAlgorithm = QStringLiteral("RSA");
    info.publicKeyBits = 2048;
    QVERIFY(cert::isWeakAlgorithm(info));
}

void CertViewerTests::p521ScalarReports521Bits()
{
    const QByteArray oid_p521("\x06\x05\x2B\x81\x04\x00\x23", 7);
    const QByteArray scalar(66, '\x03');
    const QByteArray der = wrapTlv(
        0x30, wrapTlv(0x02, QByteArray("\x01", 1)) + wrapTlv(0x04, scalar)
                  + wrapTlv(0xA0, oid_p521));
    cert::PrivateKeyInfo key;
    cert::describeKey(&key, der);
    QCOMPARE(key.algorithm, QStringLiteral("EC"));
    QCOMPARE(key.keyBits, 521);
}

void CertViewerTests::macDataMustEndWithInteger()
{
    const QByteArray oid_data(
        "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 11);
    const QByteArray auth_safe = wrapTlv(0x30, wrapTlv(
        0x30, oid_data + wrapTlv(0xA0, wrapTlv(0x04, wrapTlv(0x30, {})))));
    const QByteArray auth_ci = wrapTlv(
        0x30, oid_data + wrapTlv(0xA0, wrapTlv(0x04, auth_safe)));
    const QByteArray mac = wrapTlv(
        0x30, wrapTlv(0x30, {}) + wrapTlv(0x04, QByteArray("s", 1))
                  + wrapTlv(0x01, QByteArray("\x01", 1)));
    const QByteArray pfx
        = wrapTlv(0x30, wrapTlv(0x02, QByteArray("\x03", 1)) + auth_ci + mac);
    QVERIFY(!cert::scanPfx(pfx).ok);
}

void CertViewerTests::berIndefiniteLengthPfxIsScanned()
{
    const QByteArray original = readFixture("cert-only.pfx");
    if (original.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    cert::der::Tlv pfx;
    QVERIFY(cert::der::read(original, 0, &pfx) && pfx.tag == 0x30);
    const int begin = cert::der::valueOffset(pfx, original);
    const int end   = cert::der::endOffset(pfx, original);
    const QByteArray contents = original.mid(begin, end - begin);
    QVERIFY(cert::scanPfx(original).ok);
    const QByteArray ber
        = QByteArray("\x30\x80", 2) + contents + QByteArray("\x00\x00", 2);
    QVERIFY(cert::scanPfx(ber).ok);
}

void CertViewerTests::deepBerNestingIsRejected()
{
    constexpr int depth = 200;
    QByteArray nested;
    for (int i = 0; i < depth; ++i) {
        nested.append(QByteArray("\x30\x80", 2));
    }
    for (int i = 0; i <= depth; ++i) {
        nested.append(QByteArray("\x00\x00", 2));
    }
    QVERIFY(!cert::scanPfx(nested).ok);
}

void CertViewerTests::cycleDetectionStartsAtRoot()
{
    cert::CertBundle bundle;
    bundle.nodes.resize(4);
    for (int i = 0; i < bundle.nodes.size(); ++i) {
        bundle.nodes[i].id = i;
    }
    // CA2 has a lower index than its root, so a node-order DFS would mark the
    // root-to-CA2 tree edge as a back edge and drop the whole branch.
    bundle.nodes[0].issuers  = {1};
    bundle.nodes[0].children = {1, 3};
    bundle.nodes[0].info.isCa = true;
    bundle.nodes[1].issuers  = {2, 0};
    bundle.nodes[1].children = {0};
    bundle.nodes[1].info.isCa = true;
    bundle.nodes[2].selfSigned = true;
    bundle.nodes[2].children   = {1};
    bundle.nodes[3].issuers  = {0};
    bundle.nodes[3].info.subject = QStringLiteral("CN=leaf2");
    bundle.nodes[3].info.issuer = QStringLiteral("CN=CA2");
    bundle.nodes[3].info.authorityKeyId = QStringLiteral("AABB");
    cert::classifyRelations(&bundle);

    QVERIFY(bundle.nodes[0].cycle);
    QVERIFY(bundle.nodes[1].cycle);
    QVERIFY(bundle.nodes[0].inChain);
    QCOMPARE(bundle.nodes[0].structure, cert::ChainStructure::Complete);
    QCOMPARE(bundle.nodes[3].structure, cert::ChainStructure::Complete);
    QVERIFY(bundle.nodes[3].inChain);
    QVERIFY(!bundle.leafCandidates.contains(2));
    QVector<int> roots;
    roots << 2;
    QCOMPARE(bundle.displayRoots, roots);
}

void CertViewerTests::nestedPrivateKeyArmorIsNotForwarded()
{
    // A damaged CERTIFICATE header must not swallow the key block that follows
    // it: the scanner resumes at the nested BEGIN instead of skipping the pair,
    // and the key still keeps the file out of the text viewer.
    const cert::PemParseResult key_file = cert::splitPem(readFixture("key-only.pem"));
    QCOMPARE(key_file.blocks.size(), 1);

    QByteArray pem = "-----BEGIN CERTIFICATE-----\n";
    pem += "!!!!not base64!!!!\n";
    pem += "-----BEGIN PRIVATE KEY-----\n";
    const QByteArray key_b64 = key_file.blocks.first().body.toBase64();
    for (int i = 0; i < key_b64.size(); i += 64) {
        pem += key_b64.mid(i, 64) + "\n";
    }
    pem += "-----END PRIVATE KEY-----\n";
    pem += "-----END CERTIFICATE-----\n";

    const cert::PemParseResult parsed = cert::splitPem(pem);
    QVERIFY(parsed.malformed);
    QVERIFY(parsed.sensitiveArmorTypes.contains(QStringLiteral("PRIVATE KEY")));

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QVERIFY(bundle->sensitiveUnsupported);
    QVERIFY(bundle->nodes.isEmpty());
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::emptyEcPublicPointIsUnverified()
{
    // A [1] BIT STRING holding only the unused-bits byte yields no point at
    // all. The comparison is undecidable, never a mismatch.
    const QByteArray oid_p256("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 10);
    const QByteArray der
        = wrapTlv(0x30,
                  wrapTlv(0x02, QByteArray("\x01", 1))
                      + wrapTlv(0x04, QByteArray(32, '\x01'))
                      + wrapTlv(0xA0, oid_p256)
                      + wrapTlv(0xA1, wrapTlv(0x03, QByteArray("\x00", 1))));

    cert::CertBundle bundle;
    bundle.nodes.resize(1);  // a certificate exists, so "no nodes" is not the
    bundle.nodes[0].id = 0;  // reason the comparison stays undecided.

    cert::PrivateKeyInfo key;
    key.blockType = QStringLiteral("EC PRIVATE KEY");
    key.derBody   = der;
    cert::matchPrivateKey(&key, &bundle);
    QCOMPARE(key.match, cert::KeyMatch::Unverified);
}

void CertViewerTests::macDataWithoutIterationsDefaultsToOne()
{
    const QByteArray oid_data("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 11);
    const QByteArray oid_encrypted_data(
        "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x06", 11);
    const QByteArray oid_pbkdf2("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0C", 11);
    const QByteArray oid_pbes2("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0D", 11);

    // 2,000,000 exactly: the KDF total alone is at the limit, so only the
    // MacData DEFAULT iteration can push it over.
    const QByteArray count = wrapTlv(0x02, QByteArray("\x1E\x84\x80", 3));
    const QByteArray pbkdf2_params
        = wrapTlv(0x30, wrapTlv(0x04, QByteArray("salt", 4)) + count);
    const QByteArray kdf      = wrapTlv(0x30, oid_pbkdf2 + pbkdf2_params);
    const QByteArray pbes2    = wrapTlv(
        0x30, oid_pbes2 + wrapTlv(0x30, kdf + wrapTlv(0x30, oid_data)));
    const QByteArray encrypted_content
        = wrapTlv(0x30, oid_data + pbes2 + wrapTlv(0x80, QByteArray("x", 1)));
    const QByteArray encrypted_data
        = wrapTlv(0x30, wrapTlv(0x02, QByteArray("\x00", 1)) + encrypted_content);
    const QByteArray content_info
        = wrapTlv(0x30, oid_encrypted_data + wrapTlv(0xA0, encrypted_data));
    const QByteArray auth_ci = wrapTlv(
        0x30, oid_data + wrapTlv(0xA0, wrapTlv(0x04, wrapTlv(0x30, content_info))));
    // A well-formed DigestInfo for the mac, then macSalt. Two members only: the
    // DEFAULT iterations field is omitted.
    const QByteArray oid_sha1("\x06\x05\x2B\x0E\x03\x02\x1A", 7);
    const QByteArray digest_info
        = wrapTlv(0x30, wrapTlv(0x30, oid_sha1)
                             + wrapTlv(0x04, QByteArray(20, '\0')));
    const QByteArray mac
        = wrapTlv(0x30, digest_info + wrapTlv(0x04, QByteArray("s", 1)));
    const QByteArray pfx
        = wrapTlv(0x30, wrapTlv(0x02, QByteArray("\x03", 1)) + auth_ci + mac);

    const cert::PfxScan scan = cert::scanPfx(pfx);
    QVERIFY2(scan.ok, "two-member MacData is valid");
    QCOMPARE(scan.iterationTotal, cert::kMaxKdfIterations + 1);
    QVERIFY(scan.iterationsOverLimit);
}

void CertViewerTests::truncatedIssuerSearchIsIndeterminate()
{
    // Every node shares one DN, so the per-node candidate budget runs out long
    // before the last nodes are examined. Those nodes must not be labelled
    // "orphan" when their issuers were never checked.
    cert::CertBundle bundle;
    bundle.nodes.resize(1000);
    for (int i = 0; i < bundle.nodes.size(); ++i) {
        bundle.nodes[i].id           = i;
        bundle.nodes[i].info.subject = QStringLiteral("CN=shared");
        bundle.nodes[i].info.issuer  = QStringLiteral("CN=shared");
    }
    cert::buildRelations(&bundle);

    QVERIFY(bundle.relationTruncations > 0);
    const auto &last = bundle.nodes.last();
    QVERIFY(last.issuerSearchTruncated);
    QVERIFY(last.issuers.isEmpty());
    QCOMPARE(last.structure, cert::ChainStructure::Indeterminate);
    QVERIFY(!bundle.orphans.contains(last.id));
}

void CertViewerTests::oversizedBlockIsCountedSeparately()
{
    QByteArray body(cert::kMaxBlockBytes + 4, '\x41');
    QByteArray pem = "-----BEGIN CERTIFICATE-----\n";
    const QByteArray b64 = body.toBase64();
    for (int i = 0; i < b64.size(); i += 64) {
        pem += b64.mid(i, 64) + "\n";
    }
    pem += "-----END CERTIFICATE-----\n";

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    // Oversized armor still counts as certificate content: the file must show
    // an inline empty state, not fall back to the text viewer.
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QCOMPARE(bundle->truncatedBlocks, 1);
    QCOMPARE(bundle->truncatedCerts, 0);
    QVERIFY(bundle->nodes.isEmpty());
}

void CertViewerTests::omittedKeysAreCounted()
{
    QByteArray pem;
    for (int i = 0; i < cert::kMaxPrivateKeyBlocks + 1; ++i) {
        pem += readFixture("key-only.pem");
    }
    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY(cert::parsePem(bundle.get(), pem, &error));
    QCOMPARE(bundle->keys.size(), cert::kMaxPrivateKeyBlocks);
    QCOMPARE(bundle->omittedKeys, 1);
}

void CertViewerTests::onlySummaryLeafResolvesTrust()
{
    // Two independent self-signed roots are both leaf candidates. Only the one
    // the summary shows may build a chain during finalization.
    QByteArray bytes = readFixture("independent-1.pem");
    bytes += readFixture("independent-2.pem");
    auto bundle = parseBytes(bytes);
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 2);
    QCOMPARE(bundle->leafCandidates.size(), 2);

    int resolved = 0;
    for (const auto &node : bundle->nodes) {
        resolved += node.trustResolved ? 1 : 0;
    }
    QCOMPARE(resolved, 1);
    const int leaf = cert::preferredLeafId(*bundle);
    QVERIFY(leaf >= 0);
    QVERIFY(bundle->nodes.at(leaf).trustResolved);
}

void CertViewerTests::bundleNoticesCoverEveryTruncation()
{
    // The notices feed the summary card and the key-only / empty status pages,
    // so every counter that hides content has to produce a line.
    cert::CertBundle bundle;
    QVERIFY(cert::bundleNotices(bundle).isEmpty());

    bundle.truncatedCerts  = 2;
    bundle.truncatedBlocks = 1;
    bundle.omittedKeys     = 3;
    const QStringList notices = cert::bundleNotices(bundle);
    QCOMPARE(notices.size(), 3);
    QVERIFY(notices.contains(QStringLiteral("2 certificates not shown")));
    QVERIFY(notices.contains(QStringLiteral("1 oversized blocks skipped")));
    QVERIFY(notices.contains(QStringLiteral("3 keys not shown")));
}

void CertViewerTests::incompletePrivateKeyHeaderIsNotForwarded()
{
    // The closing dash run is missing, so this header pairs with nothing. The
    // label still has to be recorded, or "no block found" turns into a text
    // fallback that prints the key body.
    const QByteArray pem = "-----BEGIN PRIVATE KEY\r\n"
                           "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\r\n";
    const cert::PemParseResult parsed = cert::splitPem(pem);
    QVERIFY(parsed.blocks.isEmpty());
    QVERIFY(parsed.malformed);
    QVERIFY(parsed.sensitiveArmorTypes.contains(QStringLiteral("PRIVATE KEY")));

    auto bundle = parseBytes(pem);
    QVERIFY(bundle);
    QVERIFY(bundle->sensitiveUnsupported);
    QVERIFY(bundle->nodes.isEmpty());
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keyOnly);
}

void CertViewerTests::manyDistinctArmorLabelsStayLinear()
{
    // Every header is a distinct label and none is paired. A scanner that
    // re-reads the tail for each BEGIN, or that keeps its label list as a
    // linear list, goes quadratic on this input.
    QByteArray pem;
    for (int i = 0; i < 4000; ++i) {
        pem += "-----BEGIN PRIVATE KEY " + QByteArray::number(i) + "-----\n";
        pem += "QUJDREVGR0g=\n";
    }
    QElapsedTimer timer;
    timer.start();
    const cert::PemParseResult parsed = cert::splitPem(pem);
    const qint64 elapsed              = timer.elapsed();

    QVERIFY(parsed.blocks.isEmpty());
    QVERIFY(parsed.malformed);
    QVERIFY(!parsed.tooManyBlocks);
    QVERIFY(parsed.sensitiveArmorTypes.size() <= 32);
    QVERIFY2(elapsed < 2000, qPrintable(QString("elapsed %1 ms").arg(elapsed)));
}

void CertViewerTests::pfxVersionMustBeThree()
{
    QByteArray bytes = readFixture("cert-only.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    QVERIFY(cert::scanPfx(bytes).ok);

    cert::der::Tlv pfx;
    QVERIFY(cert::der::read(bytes, 0, &pfx) && pfx.tag == 0x30);
    int p = cert::der::valueOffset(pfx, bytes);
    cert::der::Tlv version;
    QVERIFY(cert::der::next(bytes, p, &version, &p));
    QVERIFY(version.tag == 0x02 && version.length == 1);
    bytes[cert::der::valueOffset(version, bytes)] = 0x02;
    QVERIFY(!cert::scanPfx(bytes).ok);
}

void CertViewerTests::pfxAuthSafeMustBeData()
{
    QByteArray bytes = readFixture("cert-only.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pfx fixtures not generated");
    }
    QVERIFY(cert::scanPfx(bytes).ok);

    cert::der::Tlv pfx;
    QVERIFY(cert::der::read(bytes, 0, &pfx) && pfx.tag == 0x30);
    int p = cert::der::valueOffset(pfx, bytes);
    cert::der::Tlv version;
    cert::der::Tlv auth_safe;
    QVERIFY(cert::der::next(bytes, p, &version, &p));
    QVERIFY(cert::der::next(bytes, p, &auth_safe, &p));
    int a = cert::der::valueOffset(auth_safe, bytes);
    cert::der::Tlv oid;
    QVERIFY(cert::der::next(bytes, a, &oid, &a));
    QVERIFY(oid.tag == 0x06 && oid.length == 9);
    // 1.2.840.113549.1.7.1 (id-data) -> ...1.7.6 (encryptedData).
    bytes[cert::der::valueOffset(oid, bytes) + 8] = 0x06;
    QVERIFY(!cert::scanPfx(bytes).ok);
}

void CertViewerTests::pfxMacDataShapeIsValidated()
{
    const QByteArray oid_data("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01",
                              11);
    const QByteArray oid_sha1("\x06\x05\x2B\x0E\x03\x02\x1A", 7);
    const QByteArray digest_info
        = wrapTlv(0x30, wrapTlv(0x30, oid_sha1)
                             + wrapTlv(0x04, QByteArray(20, '\0')));
    const QByteArray auth_ci = wrapTlv(
        0x30, oid_data + wrapTlv(0xA0, wrapTlv(0x04, wrapTlv(0x30, {}))));
    auto build = [&auth_ci](const QByteArray &mac) {
        return wrapTlv(0x30,
                       wrapTlv(0x02, QByteArray("\x03", 1)) + auth_ci + mac);
    };
    const QByteArray salt     = wrapTlv(0x04, QByteArray("salt", 4));
    const QByteArray count    = wrapTlv(0x02, QByteArray("\x08\x00", 2));

    QVERIFY2(cert::scanPfx(build(wrapTlv(0x30, digest_info + salt + count))).ok,
             "DigestInfo + OCTET STRING salt + INTEGER is the valid shape");
    // macSalt is an OCTET STRING, not an INTEGER.
    QVERIFY(!cert::scanPfx(
                 build(wrapTlv(0x30, digest_info
                                       + wrapTlv(0x02, QByteArray("\x01", 1))
                                       + count)))
                 .ok);
    // The mac is a DigestInfo, not an empty SEQUENCE.
    QVERIFY(!cert::scanPfx(
                 build(wrapTlv(0x30, wrapTlv(0x30, {}) + salt + count)))
                 .ok);
    // MacData has no fourth member.
    QVERIFY(!cert::scanPfx(build(wrapTlv(0x30, digest_info + salt + count
                                        + wrapTlv(0x05, {}))))
                 .ok);
}

void CertViewerTests::explicitWrapperMustBeFullyConsumed()
{
    const QByteArray oid_data("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01",
                              11);
    const QByteArray oid_sha1("\x06\x05\x2B\x0E\x03\x02\x1A", 7);
    const QByteArray digest_info
        = wrapTlv(0x30, wrapTlv(0x30, oid_sha1)
                             + wrapTlv(0x04, QByteArray(20, '\0')));
    const QByteArray mac
        = wrapTlv(0x30, digest_info + wrapTlv(0x04, QByteArray("salt", 4)));
    // The AuthSafe ContentInfo wraps an OCTET STRING that holds an (empty)
    // AuthenticatedSafe SEQUENCE.
    auto build = [&](const QByteArray &wrapper) {
        const QByteArray auth_ci = wrapTlv(0x30, oid_data + wrapper);
        return wrapTlv(0x30, wrapTlv(0x02, QByteArray("\x03", 1)) + auth_ci
                                + mac);
    };
    const QByteArray safe   = wrapTlv(0x30, {});
    const QByteArray closed = wrapTlv(0x04, safe);
    QVERIFY2(cert::scanPfx(build(wrapTlv(0xA0, closed))).ok,
             "one OCTET STRING inside [0] is the valid shape");

    // A legal wrapping followed by a junk TLV is not a wrapper this viewer can
    // read: it must be reported as corrupted instead of prompting for a
    // password.
    const QByteArray junk = wrapTlv(0x05, {});
    QVERIFY(!cert::scanPfx(build(wrapTlv(0xA0, closed + junk))).ok);
    QVERIFY(!cert::scanPfx(build(wrapTlv(0xA0, safe + junk))).ok);
    QVERIFY(!cert::scanPfx(build(wrapTlv(0xA0, wrapTlv(0x04, safe + junk)))).ok);
}

void CertViewerTests::emptyOrInvalidEkuIsNotDecoded()
{
    const QByteArray oid_sha256_rsa(
        "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B", 11);
    const QByteArray oid_rsa("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01",
                             11);
    const QByteArray oid_cn("\x06\x03\x55\x04\x03", 5);
    const QByteArray oid_eku("\x06\x03\x55\x1D\x25", 5);
    const QByteArray oid_server_auth(
        "\x06\x08\x2B\x06\x01\x05\x05\x07\x03\x01", 10);

    const QByteArray sig_alg = wrapTlv(0x30, oid_sha256_rsa + wrapTlv(0x05, {}));
    const QByteArray name = wrapTlv(
        0x30, wrapTlv(0x31, wrapTlv(0x30, oid_cn + wrapTlv(0x0C, QByteArray("t")))));
    const QByteArray validity
        = wrapTlv(0x30, wrapTlv(0x17, QByteArray("250101000000Z", 13))
                            + wrapTlv(0x17, QByteArray("350101000000Z", 13)));
    const QByteArray spki = wrapTlv(
        0x30, wrapTlv(0x30, oid_rsa + wrapTlv(0x05, {}))
                  + wrapTlv(0x03, QByteArray("\x00\x01\x00\x01", 4)));

    // A structurally valid certificate whose EKU extension carries `value`.
    auto certWithEku = [&](const QByteArray &value) {
        const QByteArray tbs = wrapTlv(
            0x30, wrapTlv(0xA0, wrapTlv(0x02, QByteArray("\x02", 1)))
                      + wrapTlv(0x02, QByteArray("\x01", 1)) + sig_alg + name
                      + validity + name + spki
                      + wrapTlv(0xA3, wrapTlv(0x30, wrapTlv(0x30, oid_eku
                                                                    + wrapTlv(0x04, value)))));
        return wrapTlv(0x30, tbs + sig_alg + wrapTlv(0x03, QByteArray("\x00\x01", 2)));
    };
    auto fill = [](const QByteArray &der, cert::CertInfo *out) {
        PCCERT_CONTEXT ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING, reinterpret_cast<const BYTE *>(der.constData()),
            static_cast<DWORD>(der.size()));
        if (!ctx) {
            return false;
        }
        const bool ok = cert::fillCertInfo(ctx, out);
        CertFreeCertificateContext(ctx);
        return ok;
    };

    cert::CertInfo decoded;
    QVERIFY(fill(certWithEku(wrapTlv(0x30, oid_server_auth)), &decoded));
    QVERIFY(decoded.ekuPresent);
    QVERIFY(decoded.ekuDecoded);
    QVERIFY(decoded.eku.contains(QStringLiteral("serverAuth")));

    // An empty SEQUENCE grants no purpose at all and is malformed, not decoded.
    cert::CertInfo empty;
    QVERIFY(fill(certWithEku(wrapTlv(0x30, {})), &empty));
    QVERIFY(empty.ekuPresent);
    QVERIFY(!empty.ekuDecoded);
    QVERIFY(empty.eku.isEmpty());

    // A member that is not an OID cannot name a purpose either, and neither can
    // an OID whose content is empty.
    cert::CertInfo wrong_tag;
    QVERIFY(fill(certWithEku(wrapTlv(0x30, wrapTlv(0x04, QByteArray("x")))),
                 &wrong_tag));
    QVERIFY(wrong_tag.ekuPresent);
    QVERIFY(!wrong_tag.ekuDecoded);

    cert::CertInfo empty_oid;
    QVERIFY(fill(certWithEku(wrapTlv(0x30, wrapTlv(0x06, {}))), &empty_oid));
    QVERIFY(empty_oid.ekuPresent);
    QVERIFY(!empty_oid.ekuDecoded);
}

void CertViewerTests::aiaOnlyListsOcspAndIssuers()
{
    const QByteArray pem = readFixture("aia-mixed.pem");
    if (pem.isEmpty()) {
        QSKIP("aia-mixed.pem fixture not generated");
    }
    auto bundle = parsePemFile("aia-mixed.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    const QStringList urls = bundle->nodes.first().info.aiaUrls;
    QCOMPARE(urls.size(), 2);
    QVERIFY(urls.contains(QStringLiteral("http://ocsp.example.com/")));
    QVERIFY(urls.contains(QStringLiteral("http://ca.example.com/ca.crt")));
    for (const QString &url : urls) {
        // The third AccessDescription uses 1.3.6.1.5.5.7.48.5 (caRepository)
        // and must not appear under the AIA row.
        QVERIFY(!url.contains(QStringLiteral("other.example.com")));
    }
}

void CertViewerTests::usageExtensionsReportDecodeFailure()
{
    auto bundle = parsePemFile("leaf.pem");
    QVERIFY(bundle);
    const cert::CertInfo &leaf = bundle->nodes.first().info;
    QVERIFY(leaf.keyUsagePresent);
    QVERIFY(leaf.keyUsageDecoded);
    QVERIFY(leaf.ekuPresent);
    QVERIFY(leaf.ekuDecoded);

    // A certificate without EKU must not report it as decoded either.
    auto root = parsePemFile("chain3-root.pem");
    QVERIFY(root);
    const cert::CertInfo &ca = root->nodes.first().info;
    QVERIFY(!ca.ekuPresent);
    QVERIFY(!ca.ekuDecoded);

    // Rewrite the keyUsage extnValue so its BIT STRING becomes an OCTET STRING:
    // the extension is still present, but it no longer decodes.
    QByteArray der = leaf.der;
    cert::der::Tlv cert_tlv;
    QVERIFY(cert::der::read(der, 0, &cert_tlv) && cert_tlv.tag == 0x30);
    int t = cert::der::valueOffset(cert_tlv, der);
    cert::der::Tlv tbs;
    QVERIFY(cert::der::next(der, t, &tbs, &t));
    const int tbs_end = cert::der::endOffset(tbs, der);
    bool patched      = false;
    for (int u = cert::der::valueOffset(tbs, der); u < tbs_end;) {
        cert::der::Tlv field;
        int next_field = 0;
        QVERIFY(cert::der::next(der, u, &field, &next_field));
        if (field.tag == 0xA3) {
            cert::der::Tlv list;
            int e = cert::der::valueOffset(field, der);
            QVERIFY(cert::der::next(der, e, &list, nullptr));
            const int list_end = cert::der::endOffset(list, der);
            for (int x = cert::der::valueOffset(list, der); x < list_end;) {
                cert::der::Tlv ext;
                int next_ext = 0;
                QVERIFY(cert::der::next(der, x, &ext, &next_ext));
                QVERIFY(ext.tag == 0x30);
                int f = cert::der::valueOffset(ext, der);
                cert::der::Tlv oid;
                cert::der::Tlv value;
                QVERIFY(cert::der::next(der, f, &oid, &f) && oid.tag == 0x06);
                // critical BOOLEAN is optional before extnValue.
                QVERIFY(cert::der::next(der, f, &value, &f));
                if (value.tag == 0x01) {
                    QVERIFY(cert::der::next(der, f, &value, nullptr));
                }
                QVERIFY(value.tag == 0x04);
                const QString oid_text = cert::oidToString(
                    QByteArray(reinterpret_cast<const char *>(oid.value),
                               oid.length));
                if (oid_text == QLatin1String("2.5.29.15")) {
                    der[cert::der::valueOffset(value, der)] = 0x04;
                    patched = true;
                }
                x = next_ext;
            }
        }
        u = next_field;
    }
    QVERIFY(patched);

    PCCERT_CONTEXT ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING, reinterpret_cast<const BYTE *>(der.constData()),
        static_cast<DWORD>(der.size()));
    QVERIFY(ctx);
    cert::CertInfo broken;
    QVERIFY(cert::fillCertInfo(ctx, &broken));
    CertFreeCertificateContext(ctx);
    QVERIFY(broken.keyUsagePresent);
    QVERIFY(!broken.keyUsageDecoded);
    QVERIFY(broken.keyUsage.isEmpty());
}

void CertViewerTests::validityStateClassifiesExpiredAndFuture()
{
    const QDateTime now = QDateTime::currentDateTimeUtc();
    cert::CertInfo info;
    info.notBefore = now.addDays(-10);
    info.notAfter  = now.addDays(10);
    QCOMPARE(cert::validityTone(info), 0);
    QVERIFY(cert::validitySuffix(info).isEmpty());

    info.notBefore = now.addDays(10);
    info.notAfter  = now.addDays(20);
    QCOMPARE(cert::validityTone(info), 1);
    QVERIFY(cert::validitySuffix(info).contains(QStringLiteral("not yet valid")));

    info.notBefore = now.addDays(-20);
    info.notAfter  = now.addDays(-10);
    QCOMPARE(cert::validityTone(info), 2);
    QVERIFY(cert::validitySuffix(info).contains(QStringLiteral("expired")));
}

// A private-key body under an armor label that never says "PRIVATE KEY" used to
// be counted as an unknown block, which left a key-only file with no key and no
// certificate: the viewer then forwarded it to the text viewer and painted the
// key verbatim. The decoded structure has to decide, not the label.
void CertViewerTests::keyUnderForeignArmorIsNotForwarded()
{
    cert::PemParseResult parsed = cert::splitPem(readFixture("key-only.pem"));
    QCOMPARE(parsed.blocks.size(), 1);
    const QByteArray pem = armorBlock("KEY", parsed.blocks.first().body);

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY2(cert::parsePem(bundle.get(), pem, &error), qPrintable(error));
    QVERIFY2(bundle->sensitiveUnsupported,
             "an unrecognised label must not hide key material from the guard");
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().unsupported);
    QVERIFY(bundle->keyOnly);
    QCOMPARE(bundle->otherBlockCount, 0);
}

// openssl wrote the key with `-conv_form compressed`: the SEC1 [1] public point
// carries X only, while the certificate carries the same point uncompressed.
// Byte equality called that a Mismatch; X plus the encoded sign is a match.
void CertViewerTests::ecCompressedPublicPointMatchesCertificate()
{
    auto bundle = parsePemFile("ec-compressed-key.pem");
    QVERIFY(bundle);
    QCOMPARE(bundle->nodes.size(), 1);
    QCOMPARE(bundle->keys.size(), 1);
    QVERIFY(bundle->keys.first().match == cert::KeyMatch::Verified);
    QVERIFY(bundle->nodes.first().keyMatch);
}

// Same X, wrong sign: flipping the compressed prefix to 0x03 describes the
// negated point, which is a different key and must stay a Mismatch.
void CertViewerTests::compressedPointSignMismatchIsRejected()
{
    cert::PemParseResult parsed
        = cert::splitPem(readFixture("ec-compressed-key.pem"));
    QCOMPARE(parsed.blocks.size(), 2);

    QByteArray key_der;
    for (auto &block : parsed.blocks) {
        if (block.type != QLatin1String("EC PRIVATE KEY")
            && block.type != QLatin1String("PRIVATE KEY")) {
            continue;
        }
        key_der = block.body;
    }
    QVERIFY(!key_der.isEmpty());

    // SEC1: SEQUENCE { version, privateKey, [0] params, [1] publicKey }. The
    // curve parameters are optional, so the publicKey wrapper is searched for
    // rather than assumed to sit at a fixed index.
    cert::der::Tlv seq;
    QVERIFY(cert::der::read(key_der, 0, &seq) && seq.tag == 0x30);
    int p = cert::der::valueOffset(seq, key_der);
    cert::der::Tlv version;
    cert::der::Tlv priv;
    QVERIFY(cert::der::next(key_der, p, &version, &p));
    QVERIFY(cert::der::next(key_der, p, &priv, &p));
    const int end = p + seq.length;
    cert::der::Tlv public_key;
    bool found = false;
    while (p < end) {
        cert::der::Tlv member;
        if (!cert::der::next(key_der, p, &member, &p)) {
            break;
        }
        if (member.tag == 0xA1) {
            public_key = member;
            found      = true;
            break;
        }
    }
    QVERIFY2(found, "the fixture must carry a publicKey field");
    int q = cert::der::valueOffset(public_key, key_der);
    cert::der::Tlv bits;
    QVERIFY(cert::der::next(key_der, q, &bits, nullptr));
    QCOMPARE(bits.tag, quint8(0x03));
    QVERIFY(bits.length >= 2);
    // bits.value[0] is the unused-bits count, [1] is the point prefix (the DER
    // buffer is the same object the TLV points into).
    const int lead_offset = int(bits.value - reinterpret_cast<const quint8 *>(
                                                key_der.constData()))
                            + 1;
    QVERIFY(lead_offset > 0 && lead_offset < key_der.size());
    QCOMPARE(static_cast<quint8>(key_der.at(lead_offset)), quint8(0x02));
    key_der[lead_offset] = char(0x03);

    QByteArray pem = armorBlock("EC PRIVATE KEY", key_der);
    // Reuse the certificate from the same fixture so only the point sign differs.
    for (const auto &block : parsed.blocks) {
        if (block.type == QLatin1String("CERTIFICATE")) {
            pem = armorBlock("CERTIFICATE", block.body) + pem;
        }
    }

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY2(cert::parsePem(bundle.get(), pem, &error), qPrintable(error));
    cert::finalizeBundle(bundle.get());
    QCOMPARE(bundle->keys.size(), 1);
    QCOMPARE(bundle->keys.first().match, cert::KeyMatch::Mismatch);
}

// A CA that re-encodes its own DN (here: different casing) still signs a child
// whose issuer string no longer matches the rendered subject, so the textual
// lookup finds no candidate. The signature is the authority; the chain edge must
// exist anyway.
void CertViewerTests::issuerNameCaseDifferenceStillLinks()
{
    cert::PemParseResult parsed
        = cert::splitPem(readFixture("chain3-intermediate.pem"));
    QCOMPARE(parsed.blocks.size(), 1);
    QByteArray parent_der = parsed.blocks.first().body;

    // 1. Re-case the CA's own DN: same byte count, so no DER length has to be
    // recomputed and the parent's public key stays intact.
    const QByteArray marker("Seer Test Intermediate CA");
    const int pos = parent_der.indexOf(marker);
    QVERIFY(pos >= 0);
    for (int i = 0; i < marker.size(); ++i) {
        const char c = parent_der.at(pos + i);
        if (c >= 'A' && c <= 'Z') {
            parent_der[pos + i] = char(c - 'A' + 'a');
        }
    }

    // 2. Rewrite the CA's subjectKeyIdentifier in place, so the leaf's AKI no
    // longer resolves either: this is the case the issuer *name* has to carry. A
    // bundle that still matches by AKI never needed the name lookup at all.
    //    SubjectKeyIdentifier ::= KeyIdentifier ::= OCTET STRING (20 bytes)
    const QByteArray ski_oid("\x06\x03\x55\x1D\x0E", 5);
    const int oid_pos = parent_der.indexOf(ski_oid);
    QVERIFY(oid_pos >= 0);
    const int ski_len_pos = oid_pos + ski_oid.size();
    QVERIFY(ski_len_pos + 4 <= parent_der.size());
    QCOMPARE(static_cast<quint8>(parent_der.at(ski_len_pos)), quint8(0x04));
    QCOMPARE(static_cast<quint8>(parent_der.at(ski_len_pos + 2)), quint8(0x04));
    QCOMPARE(static_cast<quint8>(parent_der.at(ski_len_pos + 3)), quint8(0x14));
    const int ski_pos = ski_len_pos + 4;
    QVERIFY(ski_pos + 20 <= parent_der.size());
    parent_der[ski_pos] = char(static_cast<quint8>(parent_der.at(ski_pos)) ^ 0xFF);

    QByteArray bundle_bytes = readFixture("leaf.pem");
    bundle_bytes += armorBlock("CERTIFICATE", parent_der);

    auto bundle  = std::make_shared<cert::CertBundle>();
    bundle->kind = cert::CertBundle::Kind::Pem;
    QString error;
    QVERIFY2(cert::parsePem(bundle.get(), bundle_bytes, &error),
             qPrintable(error));
    cert::finalizeBundle(bundle.get());
    QCOMPARE(bundle->nodes.size(), 2);
    // The rendered issuer and subject really differ, so the raw lookup is a miss.
    QVERIFY(bundle->nodes.at(0).info.issuer
            != bundle->nodes.at(1).info.subject);
    QVERIFY2(!bundle->nodes.at(0).issuers.isEmpty(),
             "a verified issuer must not be dropped because its text differs");
    QCOMPARE(bundle->nodes.at(0).issuers.first(), 1);
}

// A container whose MAC digest this build cannot compute cannot be judged. The
// platform reports it with the same error code as a wrong password, so the
// verdict has to come from the scan; the supported control keeps the two
// verdicts distinct.
void CertViewerTests::unsupportedMacIsNotAPasswordVerdict()
{
    const QByteArray unsupported = readFixture("mac-sha3.pfx");
    if (unsupported.isEmpty()) {
        QSKIP("mac-sha3.pfx fixture not generated");
    }
    const cert::PfxScan scan = cert::scanPfx(unsupported);
    QVERIFY2(scan.ok, "the container is structurally valid");
    QVERIFY(scan.unsupportedAlgorithm);
    QVERIFY(!scan.unsupportedAlgorithmOid.isEmpty());
    QVERIFY(!scan.iterationsOverLimit);

    cert::PfxBlob supported = cert::makePfxBlob(readFixture("pass123.pfx"));
    const cert::PfxScan control = cert::scanPfx(readFixture("pass123.pfx"));
    QVERIFY(control.ok);
    QVERIFY(!control.unsupportedAlgorithm);
    QVERIFY(cert::checkPfxPassword(&supported.blob, QStringLiteral("pass123"))
            == cert::PfxPasswordVerdict::Verified);
    QVERIFY(cert::checkPfxPassword(&supported.blob, QStringLiteral("wrong"))
            == cert::PfxPasswordVerdict::BadPassword);
}

// PBKDF2-params ::= SEQUENCE { salt, iterationCount, keyLength INTEGER OPTIONAL,
//                               prf AlgorithmIdentifier OPTIONAL }. OpenSSL omits
// keyLength whenever the cipher fixes the key length (every AES-CBC container),
// so the prf sits at position 2 — a scan that only looks at position 3 never
// sees it and asks for a password on a container it can never open.
void CertViewerTests::unsupportedPrfWithoutKeyLengthIsRejected()
{
    QByteArray bytes = readFixture("pass123.pfx");
    if (bytes.isEmpty()) {
        QSKIP("pass123.pfx fixture not generated");
    }
    // 1.2.840.113549.2.9 (hmacWithSHA256) -> 1.2.840.113549.2.12, an unassigned
    // arc: same encoding length, so no DER length has to be recomputed.
    const QByteArray prf_sha256("\x2A\x86\x48\x86\xF7\x0D\x02\x09", 8);
    const QByteArray prf_unknown("\x2A\x86\x48\x86\xF7\x0D\x02\x0C", 8);
    const int patched = bytes.count(prf_sha256);
    QVERIFY(patched >= 1);
    bytes.replace(prf_sha256, prf_unknown);

    const cert::PfxScan scan = cert::scanPfx(bytes);
    QVERIFY2(scan.ok, "the patched container is still structurally valid");
    QVERIFY2(scan.unsupportedAlgorithm,
             "an unsupported prf at position 2 must be classified");
    QCOMPARE(scan.unsupportedAlgorithmOid,
             QStringLiteral("1.2.840.113549.2.12"));
    QVERIFY2(!scan.iterationsOverLimit,
             "the rejection must come from the prf, not from the KDF cost");
}

QTEST_MAIN(CertViewerTests)
#include "viewer_tests.moc"