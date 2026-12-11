#include "summarycard.h"

#include <QDateTime>
#include <QLabel>
#include <QTimer>
#include <QVBoxLayout>

#include "chip.h"
#include "core/certinfo.h"
#include "core/certmodel.h"
#include "flowlayout.h"
#include "metrics.h"

namespace cert::ui {

namespace {

struct ChipSpec {
    QString text;
    int tone    = 0;
    QString tip;
};

ChipSpec expiryChip(const CertInfo &info)
{
    ChipSpec chip;
    const QDateTime now = QDateTime::currentDateTimeUtc();
    if (!info.notAfter.isValid() || !info.notBefore.isValid()) {
        chip.text = QStringLiteral("Unknown validity");
        return chip;
    }
    if (info.notBefore > now) {
        chip.tone = 1;
        chip.text = QStringLiteral("Not yet valid");
        chip.tip  = QStringLiteral(
            "Check the system clock: this certificate only becomes valid on "
            "%1 UTC.")
                       .arg(info.notBefore.toString("yyyy-MM-dd HH:mm"));
        return chip;
    }
    if (info.notAfter <= now) {
        const qint64 days = info.notAfter.daysTo(now);
        chip.tone         = 2;
        chip.text = QString("Expired %1 d ago").arg(qMax<qint64>(1, days));
        return chip;
    }
    const qint64 days = now.daysTo(info.notAfter);
    chip.tone         = days <= 30 ? 1 : 0;
    chip.text         = QString("Expires in %1 d").arg(days);
    return chip;
}

QString structureText(ChainStructure s)
{
    switch (s) {
    case ChainStructure::Complete:
        return QStringLiteral("Complete");
    case ChainStructure::MissingIntermediate:
        return QStringLiteral("Missing intermediate");
    case ChainStructure::SelfSigned:
        return QStringLiteral("Self-signed");
    case ChainStructure::Orphan:
        return QStringLiteral("Orphan");
    case ChainStructure::Indeterminate:
        return QStringLiteral("Indeterminate");
    }
    return {};
}

int structureTone(ChainStructure s)
{
    return s == ChainStructure::Complete ? 0 : 1;
}

QString trustText(ChainTrust t)
{
    switch (t) {
    case ChainTrust::TrustedRoot:
        return QStringLiteral("Trusted root");
    case ChainTrust::UntrustedRoot:
        return QStringLiteral("Untrusted root");
    case ChainTrust::Unverified:
        return QStringLiteral("Unverified");
    }
    return {};
}

int trustTone(ChainTrust t)
{
    return t == ChainTrust::TrustedRoot ? 0 : 1;
}

// One verdict for the keys that belong to the certificate on screen. A bundle
// can hold keys for several certificates, or an encrypted key with no owner at
// all, so a bundle-wide "worst state wins" must never be read as a statement
// about the leaf: it would claim "matches certificate" when only an
// intermediate's key matched, or "does NOT match" when the mismatch belongs to
// a key that never touched this certificate.
int keySeverity(KeyMatch match)
{
    switch (match) {
    case KeyMatch::Mismatch:
        return 4;
    case KeyMatch::Unverified:
        return 3;
    case KeyMatch::Encrypted:
        return 2;
    case KeyMatch::Verified:
        return 1;
    case KeyMatch::None:
        break;
    }
    return 0;
}

enum class KeyScope { ThisCert, AnotherCert, Unattributed };

struct KeyVerdict {
    KeyMatch match = KeyMatch::None;
    KeyScope scope = KeyScope::Unattributed;
};

KeyVerdict leafKeyVerdict(const CertBundle &bundle, int leaf_id)
{
    KeyMatch leaf = KeyMatch::None;
    for (const auto &key : bundle.keys) {
        if (key.matchedCertIndex == leaf_id
            && keySeverity(key.match) > keySeverity(leaf)) {
            leaf = key.match;
        }
    }
    if (leaf != KeyMatch::None) {
        return {leaf, KeyScope::ThisCert};
    }

    KeyMatch other      = KeyMatch::None;  // tied to a different cert
    KeyMatch unattached = KeyMatch::None;  // encrypted / unowned
    for (const auto &key : bundle.keys) {
        KeyMatch &worst = key.matchedCertIndex >= 0 ? other : unattached;
        if (keySeverity(key.match) > keySeverity(worst)) {
            worst = key.match;
        }
    }
    if (other != KeyMatch::None) {
        return {other, KeyScope::AnotherCert};
    }
    return {unattached, KeyScope::Unattributed};
}

QString keyText(const KeyVerdict &verdict)
{
    switch (verdict.scope) {
    case KeyScope::ThisCert:
        switch (verdict.match) {
        case KeyMatch::Verified:
            return QStringLiteral("Key matches this certificate");
        case KeyMatch::Unverified:
            return QStringLiteral("Private key present · not verified");
        case KeyMatch::Mismatch:
            return QStringLiteral("Key does NOT match this certificate");
        case KeyMatch::Encrypted:
        case KeyMatch::None:
            break;
        }
        return {};
    case KeyScope::AnotherCert:
        return QStringLiteral("Key belongs to another certificate");
    case KeyScope::Unattributed:
        break;
    }
    switch (verdict.match) {
    case KeyMatch::Mismatch:
        return QStringLiteral("Key does NOT match certificate");
    case KeyMatch::Unverified:
        return QStringLiteral("Private key present · not verified");
    case KeyMatch::Encrypted:
        return QStringLiteral("Private key is encrypted");
    case KeyMatch::Verified:
    case KeyMatch::None:
        break;
    }
    return {};
}

int keyTone(const KeyVerdict &verdict)
{
    if (verdict.scope == KeyScope::ThisCert
        && verdict.match == KeyMatch::Verified) {
        return 0;
    }
    return verdict.match == KeyMatch::Mismatch ? 2 : 1;
}

enum class Purpose { ServerAuth, OtherOnly, Undetermined };

Purpose serverAuthPurpose(const CertInfo &info)
{
    if (info.keyUsagePresent) {
        // An undecodable extension is not an absent one: it cannot be read as
        // "no restriction" without inventing a permitted purpose.
        if (!info.keyUsageDecoded) {
            return Purpose::Undetermined;
        }
        const bool permits
            = info.keyUsage.contains(QStringLiteral("digitalSignature"))
              || info.keyUsage.contains(QStringLiteral("keyEncipherment"))
              || info.keyUsage.contains(QStringLiteral("keyAgreement"));
        if (!permits) {
            return Purpose::OtherOnly;
        }
    }
    if (info.ekuPresent) {
        if (!info.ekuDecoded) {
            return Purpose::Undetermined;
        }
        const bool permits
            = info.eku.contains(QStringLiteral("serverAuth"))
              || info.eku.contains(QStringLiteral("anyExtendedKeyUsage"));
        if (!permits) {
            return Purpose::OtherOnly;
        }
    }
    return Purpose::ServerAuth;
}

QString purposeText(const CertInfo &info)
{
    switch (serverAuthPurpose(info)) {
    case Purpose::ServerAuth:
        return info.eku.isEmpty() ? QStringLiteral("No EKU")
                                  : QStringLiteral("Server auth");
    case Purpose::OtherOnly:
        return QStringLiteral("Not valid for server auth");
    case Purpose::Undetermined:
        break;
    }
    return QStringLiteral("Purpose undetermined");
}

int purposeTone(const CertInfo &info)
{
    return serverAuthPurpose(info) == Purpose::ServerAuth && !info.eku.isEmpty()
               ? 0
               : 1;
}

}  // namespace

SummaryCard::~SummaryCard()
{
    qDeleteAll(m_chips);
    m_chips.clear();
}

SummaryCard::SummaryCard(QWidget *parent) : QWidget(parent)
{
    setAutoFillBackground(false);
    m_lay = new QVBoxLayout(this);
    m_lay->setContentsMargins(0, 0, 0, 0);
    m_lay->setSpacing(0);

    m_subject = new QLabel(this);
    // Certificate-controlled text must render literally: a DN containing
    // markup would otherwise be interpreted by the rich-text engine.
    m_subject->setTextFormat(Qt::PlainText);
    m_subject->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_subject->setWordWrap(false);
    // The elided text is recomputed on every resize, so the size hint must not
    // drive the layout minimum: a 200-character DN would otherwise demand
    // thousands of pixels and force the preview window wider than its default.
    m_subject->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_issuer = new QLabel(this);
    m_issuer->setTextFormat(Qt::PlainText);
    m_issuer->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_issuer->setWordWrap(false);
    m_issuer->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_lay->addWidget(m_subject);
    m_lay->addWidget(m_issuer);

    m_chip_host = new QWidget(this);
    m_chip_host->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    m_chip_row = new FlowLayout(m_chip_host, 0);
    m_lay->addWidget(m_chip_host);

    m_meta = new QLabel(this);
    m_meta->setWordWrap(true);
    m_meta->setTextFormat(Qt::PlainText);
    m_meta->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_lay->addWidget(m_meta);
}

SummaryCard::Chip *SummaryCard::addChip(const QString &text, int tone,
                                        const QString &tooltip,
                                        int max_width)
{
    auto *chip = new Chip;
    chip->label = new ChipLabel(m_chip_host);
    chip->tone  = tone;
    chip->maxWidth = max_width;
    chip->label->setText(text);
    if (!tooltip.isEmpty()) {
        chip->label->setToolTip(tooltip);
    }
    applyChipStyle(chip);
    m_chip_row->addWidget(chip->label);
    m_chips.append(chip);
    return chip;
}

void SummaryCard::applyChipStyle(Chip *chip)
{
    if (!chip || !chip->label) {
        return;
    }
    QColor fg = textColor(m_dark);
    if (chip->tone == 1) {
        fg = warningColor(m_dark);
    }
    else if (chip->tone == 2) {
        fg = errorColor(m_dark);
    }
    chip->label->setMaxWidth(chip->maxWidth > 0
                                 ? m_metrics.i(chip->maxWidth)
                                 : 0);
    chip->label->configure(chip->label->text(), fg, borderColor(m_dark),
                           m_metrics);
}

void SummaryCard::setMetrics(const Metrics &metrics)
{
    m_metrics = metrics;
    const int padding = qRound(m_metrics.cardPadding());
    m_lay->setContentsMargins(padding, padding, padding, padding);
    m_lay->setSpacing(qRound(m_metrics.cardSpacing()));
    if (m_subject) {
        m_subject->setFont(m_metrics.titleFont());
    }
    if (m_issuer) {
        m_issuer->setFont(m_metrics.smallFont());
    }
    if (m_meta) {
        m_meta->setFont(m_metrics.smallFont());
    }
    m_chip_row->setSpacing(m_metrics.i(6));
    // Restyle the existing chips instead of recreating them: theme and DPR
    // updates arrive repeatedly and must not churn the widget tree.
    for (auto *chip : m_chips) {
        applyChipStyle(chip);
    }
    updateElidedText();
    updateChipHeight();
}

void SummaryCard::updateElidedText()
{
    if (!m_subject || !m_issuer) {
        return;
    }
    const QMargins margins = m_lay->contentsMargins();
    const int avail
        = qMax(width() - margins.left() - margins.right(), m_metrics.i(80));
    m_subject->setText(m_subject->fontMetrics().elidedText(m_subject_text,
                                                           Qt::ElideRight,
                                                           avail));
    m_issuer->setText(m_issuer->fontMetrics().elidedText(m_issuer_text,
                                                         Qt::ElideRight, avail));
}

void SummaryCard::updateChipHeight()
{
    if (!m_chip_host) {
        return;
    }
    const int margins = qRound(m_metrics.cardPadding() * 2);
    const int avail   = qMax(m_chip_host->width() > 0 ? m_chip_host->width()
                                                      : width() - margins,
                             m_metrics.i(120));
    m_chip_host->setFixedHeight(m_chip_row->heightForWidth(avail));
}

void SummaryCard::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    updateElidedText();
    updateChipHeight();
}

void SummaryCard::setTheme(bool dark)
{
    m_dark = dark;
    for (auto *chip : m_chips) {
        applyChipStyle(chip);
    }
    if (m_issuer) {
        QPalette p = m_issuer->palette();
        p.setColor(QPalette::WindowText, dimTextColor(m_dark));
        m_issuer->setPalette(p);
    }
    if (m_subject) {
        QPalette p = m_subject->palette();
        p.setColor(QPalette::WindowText, textColor(m_dark));
        m_subject->setPalette(p);
    }
    if (m_meta) {
        QPalette p = m_meta->palette();
        p.setColor(QPalette::WindowText, dimTextColor(m_dark));
        m_meta->setPalette(p);
    }
}

void SummaryCard::clear()
{
    m_bundle  = nullptr;
    m_leaf_id = -1;
    rebuildChips();
}

void SummaryCard::setBundle(const CertBundle *bundle, int leaf_id)
{
    m_bundle  = bundle;
    m_leaf_id = leaf_id;
    rebuildChips();
}

void SummaryCard::rebuildChips()
{
    while (m_chip_row->count() > 0) {
        auto *item = m_chip_row->takeAt(0);
        delete item->widget();
        delete item;
    }
    qDeleteAll(m_chips);
    m_chips.clear();

    if (!m_bundle || m_leaf_id < 0 || m_leaf_id >= m_bundle->nodes.size()) {
        m_subject_text.clear();
        m_issuer_text.clear();
        if (m_meta) {
            m_meta->clear();
        }
        updateElidedText();
        return;
    }
    const CertNode &leaf = m_bundle->nodes.at(m_leaf_id);
    const CertInfo &info = leaf.info;

    // The chip text carries the required clock hint only for the future-valid
    // state; it is the one verdict users cannot explain from the certificate.
    const ChipSpec expiry = expiryChip(info);
    // At most four boxed verdicts: validity, chain, key, warnings. Quiet facts
    // move to a muted line so the card answers "whose, and is it usable" first.
    addChip(expiry.text, expiry.tone, expiry.tip);
    const int chain_tone
        = qMax(structureTone(leaf.structure), trustTone(leaf.trust));
    addChip(structureText(leaf.structure) + QStringLiteral(" \u00B7 ")
                + trustText(leaf.trust),
            chain_tone);

    const KeyVerdict key = leafKeyVerdict(*m_bundle, m_leaf_id);
    const QString key_text = keyText(key);
    if (!key_text.isEmpty()) {
        addChip(key_text, keyTone(key));
    }

    QStringList warnings;
    int warning_tone = 0;
    if (leaf.selfIssued) {
        warnings << QStringLiteral("Self-issued");
        warning_tone = qMax(warning_tone, 1);
    }
    if (m_bundle->noPassword) {
        warnings << QStringLiteral("No password set");
        warning_tone = qMax(warning_tone, 1);
    }
    if (isWeakAlgorithm(info)) {
        warnings << QStringLiteral("Weak algorithm");
        warning_tone = 2;
    }
    const QStringList notices = bundleNotices(*m_bundle);
    warnings << notices;
    if (!notices.isEmpty()) {
        warning_tone = qMax(warning_tone, 1);
    }
    if (!warnings.isEmpty()) {
        // One boxed verdict, but wrapped and capped: several warnings together
        // must not become a single item wider than the summary card.
        addChip(warnings.join(QStringLiteral(" \u00B7 ")), warning_tone,
                warnings.join(QLatin1Char('\n')), 240);
    }
    // Chips are re-flowed, not clipped, when the card narrows. The first
    // measurement before the chip labels are laid out can still be zero.
    updateChipHeight();
    QTimer::singleShot(0, this, [this]() { updateChipHeight(); });

    QStringList meta;
    meta << QStringLiteral("Revocation unchecked");
    meta << (isWeakAlgorithm(info) ? QStringLiteral("Weak · ")
                                         + algorithmChipText(info)
                                   : algorithmChipText(info));
    meta << purposeText(info);
    if (m_meta) {
        m_meta->setText(meta.join(QStringLiteral("   \u00B7   ")));
        m_meta->setToolTip(meta.join(QLatin1Char('\n')));
    }

    // Only the short form is drawn; the full DN lives in the tooltip so the
    // single line is not spent repeating the same names twice.
    m_subject_text = info.subjectShort.isEmpty() ? info.subject
                                                 : info.subjectShort;
    m_issuer_text  = QString("Issued by %1").arg(
        info.issuerShort.isEmpty() ? info.issuer : info.issuerShort);
    m_subject->setToolTip(info.subject);
    m_issuer->setToolTip(info.issuer);
    updateElidedText();
}

QString SummaryCard::copyText() const
{
    return copyText(m_leaf_id);
}

QString SummaryCard::copyText(int node_id) const
{
    if (!m_bundle || node_id < 0 || node_id >= m_bundle->nodes.size()) {
        return {};
    }
    const CertNode &leaf = m_bundle->nodes.at(node_id);
    const CertInfo &info = leaf.info;
    QStringList lines;
    lines << "Subject: " + info.subject;
    lines << "Issuer: " + info.issuer;
    lines << "NotBefore: " + info.notBefore.toString(Qt::ISODate);
    lines << "NotAfter: " + info.notAfter.toString(Qt::ISODate);
    lines << "Structure: " + structureText(leaf.structure);
    if (leaf.selfIssued) {
        lines << "Self-issued: yes";
    }
    lines << "Trust: " + trustText(leaf.trust);
    lines << "Revocation: unchecked";
    const QString key = keyText(leafKeyVerdict(*m_bundle, node_id));
    if (!key.isEmpty()) {
        lines << "Private key: " + key;
    }
    lines << "SHA-256: " + info.sha256;
    return lines.join('\n');
}

}  // namespace cert::ui
