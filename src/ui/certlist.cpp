#include "certlist.h"

#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QIcon>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QSet>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>
#include <functional>

#include "core/certinfo.h"
#include "core/certmodel.h"
#include "core/chainbuilder.h"
#include "metrics.h"

namespace cert::ui {

namespace {

constexpr int kNodeIdRole   = Qt::UserRole + 1;
constexpr int kKeyIndexRole = Qt::UserRole + 2;
constexpr int kToneRole     = Qt::UserRole + 3;

QString nodeLabel(const CertNode &node)
{
    QString label = node.info.subjectShort;
    if (label.isEmpty()) {
        label = node.info.subject;
    }
    if (label.isEmpty()) {
        label = QStringLiteral("(no subject)");
    }
    label += cert::validitySuffix(node.info);
    if (cert::isWeakAlgorithm(node.info)) {
        label += QStringLiteral("   \u00B7   weak algorithm");
    }
    if (node.selfSigned) {
        label += QStringLiteral("    |   self-signed");
    }
    return label;
}

int nodeTone(const CertNode &node)
{
    if (cert::validityTone(node.info) == 2) {
        return 2;
    }
    if (node.trust == ChainTrust::UntrustedRoot) {
        return 1;
    }
    if (node.structure == ChainStructure::Orphan
        || node.structure == ChainStructure::MissingIntermediate
        || node.structure == ChainStructure::Indeterminate) {
        return 1;
    }
    if (cert::validityTone(node.info) == 1
        || cert::isWeakAlgorithm(node.info)) {
        return 1;
    }
    return 0;
}

}  // namespace

CertList::CertList(QWidget *parent) : QWidget(parent)
{
    m_tree = new QTreeWidget(this);
    m_tree->setHeaderHidden(true);
    m_tree->setRootIsDecorated(true);
    m_tree->setUniformRowHeights(true);
    m_tree->setSelectionMode(QAbstractItemView::SingleSelection);
    m_tree->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_tree->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_tree->setFrameShape(QFrame::NoFrame);

    auto *lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    lay->addWidget(m_tree);

    auto activate = [this](QTreeWidgetItem *item) {
        if (m_syncing_selection || !item) {
            return;
        }
        if (m_item_nodes.contains(item)) {
            emit nodeActivated(m_item_nodes.value(item));
            return;
        }
        const QVariant key = item->data(0, kKeyIndexRole);
        if (key.isValid()) {
            emit keyActivated(key.toInt());
        }
    };
    // Key rows select a metadata card; revealing the body is a separate,
    // explicit action so a click cannot expose a private key by accident.
    connect(m_tree, &QTreeWidget::itemClicked, this,
            [activate](QTreeWidgetItem *item, int) { activate(item); });
    connect(m_tree, &QTreeWidget::itemActivated, this,
            [this](QTreeWidgetItem *item) {
                if (!item) {
                    return;
                }
                const QVariant key = item->data(0, kKeyIndexRole);
                if (key.isValid()) {
                    emit keyRevealRequested(key.toInt());
                }
                else if (m_item_nodes.contains(item)) {
                    emit nodeActivated(m_item_nodes.value(item));
                }
            });
    connect(m_tree, &QTreeWidget::currentItemChanged, this,
            [this, activate](QTreeWidgetItem *current, QTreeWidgetItem *) {
                if (!m_mouse_down) {
                    activate(current);
                }
            });
    // The press flag is taken from the event stream, not from
    // QApplication::mouseButtons(), which synthetic events never update.
    //
    // Only the application filter is installed: an application filter already
    // sees every event sent to the viewport, and a viewport filter as well would
    // run this function twice per viewport event for no additional reach — the
    // whole reason for the wider filter is releases the viewport never receives.
    if (qApp) {
        qApp->installEventFilter(this);
    }
    m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tree, &QWidget::customContextMenuRequested, this,
            &CertList::showContextMenu);
}

CertList::~CertList()
{
    // The application outlives this widget only in a teardown race; removing the
    // filter while qApp is still alive keeps it from calling into freed memory.
    if (qApp) {
        qApp->removeEventFilter(this);
    }
}

void CertList::resetMouseDown()
{
    m_mouse_down = false;
}

bool CertList::eventFilter(QObject *watched, QEvent *event)
{
    switch (event->type()) {
    case QEvent::MouseButtonPress:
        if (watched == m_tree->viewport()) {
            m_mouse_down = true;
        }
        break;
    case QEvent::MouseButtonRelease:
        // Cleared before the view emits itemClicked, which is that click's
        // own activation: only the selection change during the press has to
        // be suppressed. Application-wide, because the release may be delivered
        // to any widget.
        resetMouseDown();
        break;
    case QEvent::Leave:
    case QEvent::FocusOut:
    case QEvent::WindowDeactivate:
    case QEvent::Hide:
        // No release will ever arrive for the press in progress.
        if (watched == m_tree->viewport() || watched == m_tree
            || watched == this) {
            resetMouseDown();
        }
        break;
    default:
        break;
    }
    return QWidget::eventFilter(watched, event);
}

void CertList::setMetrics(const Metrics &metrics)
{
    m_metrics = metrics;
    m_state_icons.clear();
    const int height = m_metrics.i(22);
    std::function<void(QTreeWidgetItem *)> resize
        = [&](QTreeWidgetItem *item) {
              item->setSizeHint(0, QSize(0, height));
              for (int i = 0; i < item->childCount(); ++i) {
                  resize(item->child(i));
              }
          };
    for (int i = 0; i < m_tree->topLevelItemCount(); ++i) {
        resize(m_tree->topLevelItem(i));
    }
    applyStyle();
    // The dots are pixmaps drawn at the previous DPR; refresh them at the new
    // icon size.
    applyTones();
}

void CertList::setTheme(bool dark)
{
    m_dark = dark;
    m_state_icons.clear();
    applyStyle();
    applyTones();
}

void CertList::applyStyle()
{
    m_tree->setFont(m_metrics.bodyFont());
    QPalette p = m_tree->palette();
    // The host paints item rows in the window colour, so the viewport has to
    // match; a surface tint here would show as a band under the last row.
    p.setColor(QPalette::Base, windowColor(m_dark));
    p.setColor(QPalette::Text, textColor(m_dark));
    p.setColor(QPalette::Highlight, QColor("#0288D1"));
    p.setColor(QPalette::HighlightedText, QColor("#FFFFFF"));
    m_tree->setPalette(p);
    m_tree->setIndentation(m_metrics.i(14));
    m_tree->setIconSize(QSize(m_metrics.i(14), m_metrics.i(14)));
    m_tree->viewport()->update();
}

QIcon CertList::statusIcon(int tone)
{
    const auto cached = m_state_icons.constFind(tone);
    if (cached != m_state_icons.constEnd()) {
        return cached.value();
    }
    // A dot of its own rather than a bare foreground colour, and a transparent
    // placeholder for the neutral tone so every row keeps the same text origin.
    const int side = qMax(m_metrics.i(14), 6);
    QPixmap dot(side, side);
    dot.fill(Qt::transparent);
    if (tone != 0) {
        QPainter painter(&dot);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(Qt::NoPen);
        painter.setBrush(toneColor(tone));
        const qreal diameter = qMax(m_metrics.i(7), 3);
        const qreal offset   = (side - diameter) / 2.0;
        painter.drawEllipse(QRectF(offset, offset, diameter, diameter));
    }
    const QIcon icon(dot);
    m_state_icons.insert(tone, icon);
    return icon;
}

QColor CertList::toneColor(int tone) const
{
    if (tone == 1) {
        return warningColor(m_dark);
    }
    if (tone == 2) {
        return errorColor(m_dark);
    }
    return textColor(m_dark);
}

void CertList::applyTones()
{
    std::function<void(QTreeWidgetItem *)> walk = [&](QTreeWidgetItem *item) {
        const int tone = item->data(0, kToneRole).toInt();
        item->setForeground(0, QBrush(toneColor(tone)));
        item->setIcon(0, statusIcon(tone));
        for (int i = 0; i < item->childCount(); ++i) {
            walk(item->child(i));
        }
    };
    for (int i = 0; i < m_tree->topLevelItemCount(); ++i) {
        walk(m_tree->topLevelItem(i));
    }
}

void CertList::showContextMenu(const QPoint &pos)
{
    QTreeWidgetItem *item = m_tree->itemAt(pos);
    if (!item || !m_bundle) {
        return;
    }
    const QVariant key_index = item->data(0, kKeyIndexRole);
    if (key_index.isValid()) {
        QMenu menu(this);
        QAction *reveal = menu.addAction(
            QStringLiteral("Reveal private key in Text Viewer"));
        if (menu.exec(m_tree->viewport()->mapToGlobal(pos)) == reveal) {
            emit keyRevealRequested(key_index.toInt());
        }
        return;
    }
    if (!m_item_nodes.contains(item)) {
        return;
    }
    const int node_id = m_item_nodes.value(item);
    if (node_id < 0 || node_id >= m_bundle->nodes.size()) {
        return;
    }
    QMenu menu(this);
    QAction *copy_pem = menu.addAction(QStringLiteral("Copy as PEM"));
    if (menu.exec(m_tree->viewport()->mapToGlobal(pos)) != copy_pem) {
        return;
    }
    // Same export the details pane offers, so a certificate can be copied from
    // the row that is already selected.
    const QString pem = toPem(m_bundle->nodes.at(node_id).info);
    if (pem.isEmpty()) {
        return;
    }
    QApplication::clipboard()->setText(pem);
    emit copied(QStringLiteral("Copied as PEM"));
}

void CertList::clear()
{
    m_bundle = nullptr;
    m_item_nodes.clear();
    m_tree->clear();
    m_other_group = nullptr;
}

void CertList::setBundle(const CertBundle *bundle)
{
    m_bundle = bundle;
    rebuild();
}

void CertList::styleItem(QTreeWidgetItem *item, int tone)
{
    if (!item) {
        return;
    }
    item->setData(0, kToneRole, tone);
    // The host style draws item text from the model's foreground role, not from
    // the widget palette, so the tone has to live on the item itself; the dot
    // makes the same warning readable without relying on colour alone.
    item->setForeground(0, QBrush(toneColor(tone)));
    item->setIcon(0, statusIcon(tone));
}

int CertList::currentLeafId() const
{
    if (!m_bundle) {
        return -1;
    }
    // The score lives in core so the trust pass resolves exactly the leaf this
    // list is about to select.
    return cert::preferredLeafId(*m_bundle);
}

void CertList::rebuild()
{
    m_item_nodes.clear();
    m_tree->clear();
    m_other_group = nullptr;
    if (!m_bundle || m_bundle->nodes.isEmpty()) {
        return;
    }

    // Start from structural roots, not only verified self-signed roots. A
    // component whose issuer is outside the bundle still keeps its top node
    // and therefore its hierarchy instead of being flattened into a list.
    const QVector<int> &display_roots = m_bundle->displayRoots;

    constexpr int kMaxRenderedItems = 20000;
    bool paths_truncated = false;
    // Cycle protection is per branch: a cross-signed certificate belongs under
    // every issuer path that reaches it, so a global "placed" set would drop
    // all but the first alternate route.
    std::function<void(QTreeWidgetItem *, int, QSet<int> &)> addNode
        = [&](QTreeWidgetItem *parent, int id, QSet<int> &path) {
              if (path.contains(id)) {
                  return;
              }
              if (m_item_nodes.size() >= kMaxRenderedItems) {
                  paths_truncated = true;
                  return;
              }
              path.insert(id);
              const CertNode &node = m_bundle->nodes.at(id);
              auto *item = new QTreeWidgetItem({nodeLabel(node)});
              if (parent) {
                  parent->addChild(item);
              }
              else {
                  m_tree->addTopLevelItem(item);
              }
              item->setData(0, kNodeIdRole, id);
              item->setSizeHint(0, QSize(0, m_metrics.i(22)));
              item->setToolTip(
                  0, QStringLiteral("%1\nIssuer: %2")
                         .arg(node.info.subject, node.info.issuer));
              styleItem(item, nodeTone(node));
              m_item_nodes.insert(item, id);
              for (int child : node.children) {
                  addNode(item, child, path);
              }
              path.remove(id);
          };
    for (int root : display_roots) {
        QSet<int> path;
        addNode(nullptr, root, path);
    }

    // Every unique certificate gets at least one row, even when the path cap
    // stopped rendering alternate routes.
    QSet<int> already_rendered;
    for (int id : m_item_nodes) {
        already_rendered.insert(id);
    }
    QVector<int> other;
    for (int id = 0; id < m_bundle->nodes.size(); ++id) {
        if (!already_rendered.contains(id)) {
            other.append(id);
        }
    }
    if (!other.isEmpty()) {
        auto *group = new QTreeWidgetItem(
            m_tree, {QString("Other certificates (%1)").arg(other.size())});
        group->setFirstColumnSpanned(true);
        group->setSizeHint(0, QSize(0, m_metrics.i(22)));
        styleItem(group, 0);
        m_other_group = group;
        for (int id : other) {
            const CertNode &node = m_bundle->nodes.at(id);
            auto *item = new QTreeWidgetItem(group, {nodeLabel(node)});
            item->setData(0, kNodeIdRole, id);
            item->setSizeHint(0, QSize(0, m_metrics.i(22)));
            item->setToolTip(
                0, QStringLiteral("%1\nIssuer: %2")
                       .arg(node.info.subject, node.info.issuer));
            m_item_nodes.insert(item, id);
            styleItem(item, nodeTone(node));
        }
    }

    if (paths_truncated) {
        auto *notice = new QTreeWidgetItem(
            m_tree, {QStringLiteral("Alternate paths truncated")});
        notice->setFirstColumnSpanned(true);
        styleItem(notice, 1);
    }

    if (!m_bundle->keys.isEmpty()) {
        auto *group = new QTreeWidgetItem(
            m_tree, {QString("Private keys (%1)").arg(m_bundle->keys.size())});
        group->setFirstColumnSpanned(true);
        group->setSizeHint(0, QSize(0, m_metrics.i(22)));
        styleItem(group, 0);
        int index = 0;
        for (const auto &key : m_bundle->keys) {
            const QString text
                = QString("%1    |   %2").arg(key.blockType, key.matchText());
            auto *item = new QTreeWidgetItem(group, {text});
            item->setData(0, kKeyIndexRole, index);
            item->setSizeHint(0, QSize(0, m_metrics.i(22)));
            item->setToolTip(
                0, QStringLiteral("%1\n%2\n%3")
                       .arg(key.blockType, key.algorithmText(),
                            key.matchText()));
            styleItem(item, key.match == KeyMatch::Mismatch ? 2 : 0);
            ++index;
        }
    }

    // Chains open fully; the out-of-chain group stays collapsed so a large
    // bundle does not render every unmapped row on the first paint.
    std::function<void(QTreeWidgetItem *)> expand = [&](QTreeWidgetItem *item) {
        if (!item || item == m_other_group) {
            return;
        }
        item->setExpanded(true);
        for (int i = 0; i < item->childCount(); ++i) {
            expand(item->child(i));
        }
    };
    for (int i = 0; i < m_tree->topLevelItemCount(); ++i) {
        expand(m_tree->topLevelItem(i));
    }
}

void CertList::selectNode(int node_id)
{
    for (auto it = m_item_nodes.cbegin(); it != m_item_nodes.cend(); ++it) {
        if (it.value() == node_id) {
            m_syncing_selection = true;
            m_tree->setCurrentItem(it.key());
            m_tree->scrollToItem(it.key());
            m_syncing_selection = false;
            return;
        }
    }
}

}  // namespace cert::ui
