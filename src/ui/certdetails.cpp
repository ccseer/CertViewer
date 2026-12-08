#include "certdetails.h"

#include <QApplication>
#include <QClipboard>
#include <QEvent>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QScrollArea>
#include <QScrollBar>
#include <QPushButton>
#include <QSpacerItem>
#include <QVBoxLayout>

#include "config.h"
#include "core/certinfo.h"
#include "core/certmodel.h"
#include "metrics.h"

namespace cert::ui {

namespace {

QString timeZoneLabel(const QDateTime &local)
{
    // Qt's abbreviation() returns the OS-side localized name on stock Windows
    // Qt builds ("China Standard Time"), which is far too long for this row.
    // The computed offset follows the date's own DST rules instead.
    const int offset_sec = local.offsetFromUtc();
    const int hours      = qAbs(offset_sec) / 3600;
    const int mins       = (qAbs(offset_sec) % 3600) / 60;
    return QString("UTC%1%2:%3")
        .arg(offset_sec < 0 ? QLatin1Char('-') : QLatin1Char('+'))
        .arg(hours, 2, 10, QLatin1Char('0'))
        .arg(mins, 2, 10, QLatin1Char('0'));
}

QString formatTime(const QDateTime &utc)
{
    if (!utc.isValid()) {
        return {};
    }
    // Dual time zones: UTC plus the system zone at that date's DST rules.
    const QDateTime local = utc.toLocalTime();
    return QString("%1 UTC  ·  %2  ·  %3")
        .arg(utc.toString("yyyy-MM-dd HH:mm"),
             local.toString("yyyy-MM-dd HH:mm"), timeZoneLabel(local));
}

// Qt only breaks a line at whitespace or U+200B, so a 44- or 64-character
// digest has no break opportunity at all and the label clips it instead of
// wrapping. Insert a soft break every `step` characters of any line that has
// none. Display only: Row::plain keeps the canonical value for the clipboard.
QString withSoftBreaks(const QString &text, int step = 8)
{
    if (step <= 0) {
        return text;
    }
    QStringList lines = text.split(QLatin1Char('\n'));
    for (QString &line : lines) {
        if (line.size() <= step || line.contains(QLatin1Char(' '))
            || line.contains(QChar(0x200B))) {
            continue;
        }
        QString out;
        for (int i = 0; i < line.size(); i += step) {
            out += line.mid(i, step);
            if (i + step < line.size()) {
                out += QChar(0x200B);
            }
        }
        line = out;
    }
    return lines.join(QLatin1Char('\n'));
}

QString formatFingerprint(const QString &hex)
{
    const bool as_hex = Config::ins().fingerprintFormat()
                        == QLatin1String(config::kFormatHex);
    QString out = hex;
    if (as_hex) {
        out.remove(QLatin1Char(':'));
        return withSoftBreaks(out, 8);
    }
    // The colon form already groups per byte; one break opportunity after each
    // group keeps the bytes whole when the pane narrows.
    return QString(out).replace(QLatin1Char(':'), QStringLiteral(":\u200B"));
}

QString joined(const QStringList &items)
{
    return items.isEmpty() ? QString() : items.join(QStringLiteral(", "));
}

}  // namespace

// Copyable values need QLabel's text selection, but the host's flat buttons
// paint a rounded translucent hover wash. Draw the same wash here instead of
// filling the whole label rect with another opaque surface colour. The text
// inset belongs to the label: it is DPR-derived and must follow setMetrics().
class CopyValueLabel : public QLabel {
public:
    explicit CopyValueLabel(const Metrics &metrics, QWidget *parent = nullptr)
        : QLabel(parent), m_metrics(metrics)
    {
        applyInset();
    }

    void setMetrics(const Metrics &metrics)
    {
        m_metrics = metrics;
        applyInset();
    }

    void setHoverWash(const QColor &color, qreal radius)
    {
        m_wash   = color;
        m_radius = radius;
        update();
    }

protected:
    void paintEvent(QPaintEvent *event) override
    {
        if (m_wash.alpha() > 0) {
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setBrush(m_wash);
            painter.setPen(Qt::NoPen);
            // The whole row cell: the text carries its own inset margin, so the
            // wash must not eat into it.
            painter.drawRoundedRect(
                QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), m_radius,
                m_radius);
        }
        QLabel::paintEvent(event);
    }

private:
    void applyInset()
    {
        // QLabel turns contents margins into both a text offset and a narrower
        // wrap width, which is what keeps the right edge inside the wash.
        const int pad = m_metrics.i(4);
        setContentsMargins(pad, 0, pad, 0);
    }

    Metrics m_metrics;
    QColor m_wash = QColor(Qt::transparent);
    qreal m_radius = 0;
};

CertDetails::~CertDetails()
{
    qDeleteAll(m_rows);
    m_rows.clear();
}

CertDetails::CertDetails(QWidget *parent) : QWidget(parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    m_frame = new QFrame(this);
    // The host draws StyledPanel frames with its own settings-panel colors;
    // no dynamic property override is needed here.
    m_frame->setFrameStyle(QFrame::StyledPanel);
    m_frame_lay = new QVBoxLayout(m_frame);
    const int padding = qRound(m_metrics.contentPadding());
    m_frame_lay->setContentsMargins(padding, padding, 0, padding);
    m_frame_lay->setSpacing(0);

    m_scroll = new QScrollArea(m_frame);
    m_scroll->setWidgetResizable(true);
    m_scroll->setFrameShape(QFrame::NoFrame);
    m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    // The host styles read-only scrollbars narrower; this pane is view-only.
    m_scroll->verticalScrollBar()->setProperty("is_readonly", true);

    m_content = new QWidget(m_scroll);
    m_grid    = new QGridLayout(m_content);
    m_grid->setContentsMargins(0, 0, padding, 0);
    m_grid->setHorizontalSpacing(m_metrics.i(12));
    m_grid->setVerticalSpacing(m_metrics.i(6));
    m_grid->setColumnStretch(1, 1);
    m_scroll->setWidget(m_content);
    m_frame_lay->addWidget(m_scroll);
    lay->addWidget(m_frame);

    m_context = new QLabel(this);
    m_context->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_context->setTextFormat(Qt::PlainText);
    m_context->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    m_context->hide();
    lay->insertWidget(0, m_context);
}

void CertDetails::setMetrics(const Metrics &metrics)
{
    m_metrics = metrics;
    if (m_frame_lay) {
        const int padding = qRound(m_metrics.contentPadding());
        m_frame_lay->setContentsMargins(padding, padding, 0, padding);
    }
    if (m_grid) {
        m_grid->setContentsMargins(0, 0, qRound(m_metrics.contentPadding()), 0);
        m_grid->setHorizontalSpacing(m_metrics.i(12));
        m_grid->setVerticalSpacing(m_metrics.i(6));
    }
    for (auto *gap : m_gaps) {
        gap->setFixedHeight(m_metrics.i(10));
    }
    if (m_context) {
        m_context->setFont(m_metrics.smallFont());
        m_context->setContentsMargins(
            0, m_metrics.i(4), 0, m_metrics.i(4));
    }
    if (m_ext_layout) {
        m_ext_layout->setSpacing(m_metrics.i(2));
    }
    if (m_actions_layout) {
        m_actions_layout->setSpacing(m_metrics.i(8));
    }
    // Theme/DPR updates arrive repeatedly and must restyle, not recreate, the
    // rows: rebuilding here would churn every label on each theme switch.
    for (auto *row : m_rows) {
        if (row->key) {
            row->key->setFont(m_metrics.smallFont());
        }
        if (row->value) {
            row->value->setFont(row->mono ? m_metrics.monoFont()
                                          : m_metrics.bodyFont());
            row->value->setMetrics(m_metrics);
        }
    }
    if (m_ext_list) {
        m_ext_list->setMetrics(m_metrics);
    }
    applyStyle();
}

void CertDetails::setTheme(bool dark)
{
    m_dark = dark;
    applyStyle();
}

void CertDetails::applyStyle()
{
    // The host paints StyledPanel frames with ThemeColor_FrameBg, which is
    // lighter than the general surface token in the light theme.
    const QColor surface = frameSurfaceColor(m_dark);
    const QColor border  = borderColor(m_dark);
    if (m_frame) {
        QPalette fp = m_frame->palette();
        fp.setColor(QPalette::Window, surface);
        fp.setColor(QPalette::Base, surface);
        fp.setColor(QPalette::WindowText, border);
        m_frame->setPalette(fp);
    }
    QPalette p = m_content->palette();
    p.setColor(QPalette::Window, surface);
    p.setColor(QPalette::WindowText, textColor(m_dark));
    p.setColor(QPalette::Base, surface);
    p.setColor(QPalette::Text, textColor(m_dark));
    m_content->setPalette(p);
    if (m_scroll) {
        m_scroll->setPalette(p);
    }
    if (m_context) {
        QPalette cp = p;
        cp.setColor(QPalette::WindowText, dimTextColor(m_dark));
        m_context->setPalette(cp);
    }
    for (auto *row : m_rows) {
        if (row->value) {
            row->value->setPalette(p);
            applyRowStyle(row->value, m_hovered == row->value);
        }
        if (row->key) {
            QPalette kp = p;
            kp.setColor(QPalette::WindowText, dimTextColor(m_dark));
            row->key->setPalette(kp);
        }
    }
    for (auto *button :
         {m_fp_toggle, m_pem_button, m_reveal_button, m_ext_toggle}) {
        if (!button) {
            continue;
        }
        QPalette bp = p;
        bp.setColor(QPalette::ButtonText, QColor("#0288D1"));
        button->setPalette(bp);
        button->setFont(m_metrics.smallFont());
    }
    if (m_ext_list) {
        m_ext_list->setPalette(p);
        m_ext_list->setFont(m_metrics.monoFont());
    }
}

void CertDetails::clear()
{
    m_node_id   = -1;
    m_key_index = -1;
    m_bundle    = nullptr;
    rebuild();
    if (m_context) {
        m_context->clear();
        m_context->hide();
    }
}

void CertDetails::setNode(const CertBundle *bundle, int node_id)
{
    // Selecting a node that is already displayed would rebuild the whole grid
    // for nothing; selection and activation can both report the same node.
    if (bundle == m_bundle && node_id == m_node_id && m_key_index < 0) {
        return;
    }
    m_bundle    = bundle;
    m_node_id   = node_id;
    m_key_index = -1;
    rebuild();
}

void CertDetails::setKey(const CertBundle *bundle, int key_index)
{
    if (bundle == m_bundle && key_index == m_key_index && m_node_id < 0) {
        return;
    }
    m_bundle    = bundle;
    m_node_id   = -1;
    m_key_index = key_index;
    rebuildKey();
}

void CertDetails::setContextLabel(const QString &text)
{
    if (!m_context) {
        return;
    }
    m_context->setText(text);
    m_context->setVisible(!text.isEmpty());
}

QString CertDetails::fingerprintDisplay(const QString &hex) const
{
    return formatFingerprint(hex);
}

void CertDetails::refreshFingerprints()
{
    for (auto *row : m_rows) {
        if (row->kind == 1) {
            row->value->setText(fingerprintDisplay(row->plain));
        }
    }
}

void CertDetails::copyRow(const Row &row)
{
    if (row.plain.isEmpty()) {
        return;
    }
    // The toggle changes what the user sees, so the clipboard must follow it.
    const bool as_hex = row.kind == 1
                        && Config::ins().fingerprintFormat()
                               == QLatin1String(config::kFormatHex);
    QString text = row.plain;
    if (as_hex) {
        text.remove(QLatin1Char(':'));
    }
    QApplication::clipboard()->setText(text);
    emit copied(as_hex ? QStringLiteral("Copied fingerprint (Hex)")
                       : QStringLiteral("Copied"));
}

CertDetails::Row *CertDetails::addRow(const QString &label, const QString &value,
                                     bool mono)
{
    if (value.isEmpty()) {
        return nullptr;
    }
    auto *row = new Row();
    row->plain = value;
    row->mono  = mono;

    row->key = new QLabel(label, m_content);
    row->key->setFont(m_metrics.smallFont());
    row->key->setAlignment(Qt::AlignRight | Qt::AlignTop);

    row->value = new CopyValueLabel(m_metrics, m_content);
    // Soft breaks are display only; Row::plain keeps the canonical value.
    row->value->setText(mono ? withSoftBreaks(value) : value);
    row->value->setFont(mono ? m_metrics.monoFont() : m_metrics.bodyFont());
    row->value->setWordWrap(true);
    row->value->setTextFormat(Qt::PlainText);
    // Keep QLabel's height-for-width flag. setWordWrap() turns it on, but a
    // fresh setSizePolicy(Ignored, Preferred) would clear it, and the grid then
    // sizes the row from sizeHint() - which a wrapping label computes at its own
    // narrow width, so a one-line key id would reserve five lines of height.
    QSizePolicy value_policy = row->value->sizePolicy();
    value_policy.setHorizontalPolicy(QSizePolicy::Ignored);
    row->value->setSizePolicy(value_policy);
    row->value->setTextInteractionFlags(Qt::TextSelectableByMouse);
    row->value->setContextMenuPolicy(Qt::CustomContextMenu);
    // Every row copies on click; the hover wash is the affordance and the
    // cursor stays ordinary. Dragging selects text without copying.
    row->value->setToolTip(QStringLiteral("Click to copy"));
    row->value->installEventFilter(this);
    row->value->setAttribute(Qt::WA_Hover, true);
    applyRowStyle(row->value, false);

    connect(row->value, &QWidget::customContextMenuRequested, this,
            [this, row](const QPoint &pos) {
                QMenu menu(row->value);
                QAction *copy = menu.addAction(QStringLiteral("Copy value"));
                if (menu.exec(row->value->mapToGlobal(pos)) == copy) {
                    copyRow(*row);
                }
            });

    const int index = m_grid->rowCount();
    m_grid->addWidget(row->key, index, 0, Qt::AlignTop);
    m_grid->addWidget(row->value, index, 1);
    m_rows.append(row);
    return row;
}

void CertDetails::addGroupGap()
{
    if (m_grid->rowCount() == 0) {
        return;
    }
    auto *gap = new QWidget(m_content);
    gap->setFixedHeight(m_metrics.i(10));
    m_grid->addWidget(gap, m_grid->rowCount(), 0, 1, 2);
    m_gaps.append(gap);
}

void CertDetails::applyRowStyle(QLabel *label, bool hovered)
{
    if (!label) {
        return;
    }
    // Match the host's flat-button hover: a rounded translucent wash with the
    // same alpha and corner radius, not a second opaque surface colour.
    const QColor wash = m_dark ? QColor(255, 255, 255, 15)
                               : QColor(0, 0, 0, 15);
    if (auto *value = dynamic_cast<CopyValueLabel *>(label)) {
        value->setAutoFillBackground(false);
        value->setHoverWash(hovered ? wash : QColor(Qt::transparent),
                            m_metrics.px(4));
        return;
    }
    QPalette p = label->palette();
    p.setColor(QPalette::Window,
               hovered ? wash : frameSurfaceColor(m_dark));
    label->setAutoFillBackground(hovered || label->underMouse());
    label->setPalette(p);
}

void CertDetails::rebuild()
{
    // Delete immediately: a widget only detached from the grid would keep its
    // old geometry and stay visible over the new rows until the deferred delete
    // ran, which shows up as ghost labels after a node switch.
    while (QLayoutItem *item = m_grid->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    qDeleteAll(m_rows);
    m_rows.clear();
    m_gaps.clear();
    m_hovered        = nullptr;
    m_fp_toggle      = nullptr;
    m_pem_button     = nullptr;
    m_reveal_button  = nullptr;
    m_ext_toggle     = nullptr;
    m_ext_list       = nullptr;
    m_ext_layout     = nullptr;
    m_actions_layout = nullptr;
    m_press_pos      = QPoint();
    m_press_watched  = nullptr;

    if (!m_bundle || m_node_id < 0 || m_node_id >= m_bundle->nodes.size()) {
        return;
    }
    addGroupGap();
    const CertNode &node = m_bundle->nodes.at(m_node_id);
    const CertInfo &info = node.info;

    addRow(QStringLiteral("Subject"), info.subject, true);
    addRow(QStringLiteral("Issuer"), info.issuer, true);
    addRow(QStringLiteral("Serial"), info.serial, true);
    addGroupGap();
    addRow(QStringLiteral("Not before"), formatTime(info.notBefore));
    addRow(QStringLiteral("Not after"), formatTime(info.notAfter));
    QString key = info.publicKeyAlgorithm;
    if (info.publicKeyBits > 0) {
        key += QString(" %1").arg(info.publicKeyBits);
    }
    if (!info.curve.isEmpty() && info.curve != info.publicKeyAlgorithm) {
        key += QStringLiteral("   \u00B7 %1").arg(info.curve);
    }
    addRow(QStringLiteral("Public key"), key);
    addRow(QStringLiteral("Signature"), info.signatureAlgorithm);
    // A present but undecodable extension is not the same as an absent one, and
    // dropping the row would hide the difference the summary chip reports.
    addRow(QStringLiteral("Key usage"),
           info.keyUsagePresent && !info.keyUsageDecoded
               ? QStringLiteral("(undecodable)")
               : joined(info.keyUsage));
    addRow(QStringLiteral("EKU"),
           info.ekuPresent && !info.ekuDecoded
               ? QStringLiteral("(undecodable)")
               : joined(info.eku));
    addRow(QStringLiteral("Basic constraints"), joined(info.caFlags));
    addGroupGap();
    if (Row *sha256 = addRow(QStringLiteral("SHA-256"),
                             info.sha256, true)) {
        // Row::plain stays canonical: zero-width wrap hints are display only
        // and must never reach the clipboard or the format toggle.
        sha256->value->setText(fingerprintDisplay(info.sha256));
        sha256->kind = 1;
    }
    if (Row *sha1 = addRow(QStringLiteral("SHA-1"), info.sha1, true)) {
        sha1->value->setText(fingerprintDisplay(info.sha1));
        sha1->kind = 1;
    }
    if (!info.sans.isEmpty()) {
        QStringList lines;
        for (const auto &san : info.sans) {
            lines << QString("%1: %2").arg(san.first, decodePunycode(san.second));
        }
        addRow(QStringLiteral("SAN"), lines.join('\n'), true);
    }
    if (!info.aiaUrls.isEmpty()) {
        // Only OCSP and caIssuers descriptions are collected, so the row is not
        // narrowed to one method any more.
        addRow(QStringLiteral("AIA"), info.aiaUrls.join('\n'), true);
    }
    if (!info.subjectKeyId.isEmpty()) {
        addRow(QStringLiteral("Subject key id"), info.subjectKeyId, true);
    }
    if (!info.authorityKeyId.isEmpty()) {
        addRow(QStringLiteral("Authority key id"), info.authorityKeyId, true);
    }
    if (!info.extensions.isEmpty()) {
        const int row_index = m_grid->rowCount();
        auto *ext_key       = new QLabel(QStringLiteral("Extensions"), m_content);
        ext_key->setFont(m_metrics.smallFont());
        ext_key->setAlignment(Qt::AlignRight | Qt::AlignTop);
        auto *ext_row = new Row();
        ext_row->key  = ext_key;
        m_rows.append(ext_row);

        auto *ext_host = new QWidget(m_content);
        auto *ext_lay  = new QVBoxLayout(ext_host);
        ext_lay->setContentsMargins(0, 0, 0, 0);
        ext_lay->setSpacing(m_metrics.i(2));
        m_ext_layout = ext_lay;

        m_ext_toggle = new QPushButton(ext_host);
        m_ext_toggle->setFlat(true);
        m_ext_toggle->setToolTip(
            QStringLiteral("Show the DER extension identifiers"));

        m_ext_list = new CopyValueLabel(m_metrics, ext_host);
        m_ext_list->setFont(m_metrics.monoFont());
        m_ext_list->setWordWrap(true);
        m_ext_list->setTextFormat(Qt::PlainText);
        m_ext_list->setTextInteractionFlags(Qt::TextSelectableByMouse);
        QSizePolicy ext_policy = m_ext_list->sizePolicy();
        ext_policy.setHorizontalPolicy(QSizePolicy::Ignored);
        m_ext_list->setSizePolicy(ext_policy);
        m_ext_list->setToolTip(QStringLiteral("Click to copy"));
        m_ext_list->installEventFilter(this);
        m_ext_list->hide();
        QStringList lines;
        for (const auto &ext : info.extensions) {
            lines << (ext.second
                          ? QString("%1  \u00B7 critical").arg(ext.first)
                          : ext.first);
        }
        m_ext_list->setText(lines.join('\n'));
        ext_lay->addWidget(m_ext_toggle);
        ext_lay->addWidget(m_ext_list);

        const int ext_count = info.extensions.size();
        // Plain wording, like every other control in this pane: no arrow glyph
        // that depends on font fallback.
        auto set_ext_label  = [this, ext_count](bool expanded) {
            if (m_ext_toggle) {
                m_ext_toggle->setText(
                    (expanded ? QStringLiteral("Hide %1 extension IDs")
                              : QStringLiteral("Show %1 extension IDs"))
                        .arg(ext_count));
            }
        };
        set_ext_label(false);
        connect(m_ext_toggle, &QPushButton::clicked, this,
                [this, set_ext_label](bool) {
                    if (!m_ext_list) {
                        return;
                    }
                    // isHidden(), not isVisible(): a pane whose parent is not
                    // shown yet still has its own hidden state.
                    const bool expanded = m_ext_list->isHidden();
                    m_ext_list->setVisible(expanded);
                    set_ext_label(expanded);
                });

        m_grid->addWidget(ext_key, row_index, 0, Qt::AlignTop);
        m_grid->addWidget(ext_host, row_index, 1);
    }

    addGroupGap();
    // Certificate-level actions share one row. The format toggle used to occupy
    // a third grid column on the SHA-256 row, which charged every row that
    // width; keeping both buttons in the value column leaves the text cell as
    // wide as the grid allows.
    auto *actions     = new QWidget(m_content);
    auto *actions_lay = new QHBoxLayout(actions);
    actions_lay->setContentsMargins(0, 0, 0, 0);
    actions_lay->setSpacing(m_metrics.i(8));
    m_actions_layout = actions_lay;

    auto *pem = new QPushButton(actions);
    m_pem_button = pem;
    pem->setFlat(true);
    pem->setText(QStringLiteral("Copy as PEM"));
    pem->setToolTip(QStringLiteral("Copy this certificate as PEM"));
    connect(pem, &QPushButton::clicked, this, [this]() {
        if (!m_bundle || m_node_id < 0 || m_node_id >= m_bundle->nodes.size()) {
            return;
        }
        const QString pem_text = toPem(m_bundle->nodes.at(m_node_id).info);
        if (pem_text.isEmpty()) {
            return;
        }
        QApplication::clipboard()->setText(pem_text);
        emit copied(QStringLiteral("Copied as PEM"));
    });
    actions_lay->addWidget(pem);

    if (!info.sha256.isEmpty()) {
        m_fp_toggle = new QPushButton(actions);
        m_fp_toggle->setFlat(true);
        m_fp_toggle->setText(
            Config::ins().fingerprintFormat()
                    == QLatin1String(config::kFormatHex)
                ? QStringLiteral("Format: Hex")
                : QStringLiteral("Format: AA:BB"));
        m_fp_toggle->setToolTip(
            QStringLiteral("Click to switch fingerprint format"));
        connect(m_fp_toggle, &QPushButton::clicked, this, [this]() {
            const bool to_hex = Config::ins().fingerprintFormat()
                                != QLatin1String(config::kFormatHex);
            Config::ins().setFingerprintFormat(QLatin1String(
                to_hex ? config::kFormatHex : config::kFormatColon));
            if (m_fp_toggle) {
                m_fp_toggle->setText(to_hex ? QStringLiteral("Format: Hex")
                                            : QStringLiteral("Format: AA:BB"));
            }
            refreshFingerprints();
        });
        actions_lay->addWidget(m_fp_toggle);
    }
    actions_lay->addStretch(1);
    m_grid->addWidget(actions, m_grid->rowCount(), 1);
    // Leftover viewport height belongs below the card: without a growing row the
    // grid would spread it over every row and make single-line values look like
    // three-line cells. The key page has always ended this way.
    m_grid->addItem(new QSpacerItem(0, 0, QSizePolicy::Ignored,
                                    QSizePolicy::Expanding),
                    m_grid->rowCount(), 0, 1, 2);

    applyStyle();
}

void CertDetails::rebuildKey()
{
    while (QLayoutItem *item = m_grid->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    qDeleteAll(m_rows);
    m_rows.clear();
    m_gaps.clear();
    m_hovered        = nullptr;
    m_fp_toggle      = nullptr;
    m_pem_button     = nullptr;
    m_reveal_button  = nullptr;
    m_ext_toggle     = nullptr;
    m_ext_list       = nullptr;
    m_ext_layout     = nullptr;
    m_actions_layout = nullptr;
    m_press_pos      = QPoint();
    m_press_watched  = nullptr;

    if (!m_bundle || m_key_index < 0
        || m_key_index >= m_bundle->keys.size()) {
        return;
    }
    const auto &key = m_bundle->keys.at(m_key_index);
    addRow(QStringLiteral("Block type"), key.blockType, true);
    addRow(QStringLiteral("Algorithm"), key.algorithmText());
    if (key.keyBits > 0) {
        addRow(QStringLiteral("Key size"), QStringLiteral("%1 bits").arg(key.keyBits));
    }
    if (!key.curveOid.isEmpty()) {
        addRow(QStringLiteral("Curve"), QString::fromLatin1(key.curveOid), true);
    }
    addGroupGap();
    addRow(QStringLiteral("Match status"), key.matchText());
    addRow(QStringLiteral("Encrypted"),
           key.encrypted ? QStringLiteral("Yes") : QStringLiteral("No"));
    if (key.unsupported) {
        addRow(QStringLiteral("Format"), QStringLiteral("Unsupported"));
    }
    if (key.storeBound) {
        addRow(QStringLiteral("Storage"), QStringLiteral("Container-bound"));
    }
    addGroupGap();
    auto *reveal = new QPushButton(m_content);
    reveal->setFlat(true);
    reveal->setText(QStringLiteral("Reveal in Text Viewer"));
    reveal->setToolTip(
        QStringLiteral("Leave this viewer and show the private key as text"));
    connect(reveal, &QPushButton::clicked, this,
            &CertDetails::revealKeyRequested);
    m_grid->addWidget(reveal, m_grid->rowCount(), 0, 1, 2, Qt::AlignLeft);
    m_reveal_button = reveal;
    // Absorb leftover viewport height below the card instead of stretching
    // the few metadata rows apart. A spacer is removed with the other layout
    // items on rebuild; a row stretch would persist into the next page.
    m_grid->addItem(new QSpacerItem(0, 0, QSizePolicy::Ignored,
                                    QSizePolicy::Expanding),
                    m_grid->rowCount(), 0, 1, 2);
    applyStyle();
}

bool CertDetails::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::HoverEnter
        || event->type() == QEvent::HoverLeave) {
        auto *label = qobject_cast<QLabel *>(watched);
        const bool hovered = event->type() == QEvent::HoverEnter;
        if (label && (m_hovered == label || hovered)) {
            if (m_hovered && m_hovered != label) {
                applyRowStyle(m_hovered, false);
            }
            m_hovered = hovered ? label : nullptr;
            applyRowStyle(label, hovered);
            return true;
        }
    }
    if (event->type() == QEvent::MouseButtonPress) {
        auto *mouse = static_cast<QMouseEvent *>(event);
        if (mouse->button() == Qt::LeftButton) {
            m_press_pos     = mouse->pos();
            m_press_watched = watched;
        }
    }
    else if (event->type() == QEvent::MouseButtonRelease) {
        auto *mouse = static_cast<QMouseEvent *>(event);
        // Only a click copies: a press that turned into a drag is a text
        // selection and must keep the label's own behaviour.
        if (mouse->button() == Qt::LeftButton && watched == m_press_watched
            && (mouse->pos() - m_press_pos).manhattanLength()
                   <= QApplication::startDragDistance()) {
            copyLabelText(watched);
        }
        if (watched == m_press_watched) {
            m_press_watched = nullptr;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void CertDetails::copyLabelText(QObject *watched)
{
    for (auto *row : m_rows) {
        if (row->value == watched) {
            copyRow(*row);
            return;
        }
    }
    // The extension disclosure is not a Row but is copied the same way.
    auto *label = qobject_cast<QLabel *>(watched);
    if (!label || label->text().isEmpty()) {
        return;
    }
    QApplication::clipboard()->setText(label->text());
    emit copied(QStringLiteral("Copied"));
}

}  // namespace cert::ui
