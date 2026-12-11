#pragma once

#include <QHash>
#include <QIcon>
#include <QWidget>

#include "core/certmodel.h"
#include "metrics.h"

class QPoint;
class QTreeWidget;
class QTreeWidgetItem;

namespace cert::ui {

// Root -> Intermediate -> Leaf tree, plus a key list and an "Other
// certificates" group. QTreeWidget only (single code path; the 400 ms first
// paint budget already covers building 1000 rows).
class CertList : public QWidget {
    Q_OBJECT
public:
    explicit CertList(QWidget *parent = nullptr);
    ~CertList() override;

    void setMetrics(const Metrics &metrics);
    void setTheme(bool dark);
    void setBundle(const CertBundle *bundle);
    void clear();
    void selectNode(int node_id);

    int currentLeafId() const;

signals:
    void nodeActivated(int node_id);
    void keyActivated(int key_index);
    void keyRevealRequested(int key_index);
    void copied(const QString &message);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void rebuild();
    void styleItem(QTreeWidgetItem *item, int tone);
    void applyStyle();
    void applyTones();
    void showContextMenu(const QPoint &pos);
    QIcon statusIcon(int tone);
    QColor toneColor(int tone) const;
    // The press flag must never outlive the press that set it; every reset path
    // funnels through here.
    void resetMouseDown();

    Metrics m_metrics;
    bool m_dark = false;
    bool m_syncing_selection = false;
    // True between a mouse press and its release: the selection change that
    // press causes must not activate a second time (itemClicked does).
    bool m_mouse_down = false;
    const CertBundle *m_bundle = nullptr;
    QTreeWidget *m_tree = nullptr;
    QTreeWidgetItem *m_other_group = nullptr;
    QHash<QTreeWidgetItem *, int> m_item_nodes;
    // Status dots are rebuilt when the theme or the DPR token changes; one
    // pixmap per tone is kept between rebuilds.
    QHash<int, QIcon> m_state_icons;
};

}  // namespace cert::ui
