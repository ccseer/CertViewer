#pragma once

#include <QPoint>
#include <QWidget>

#include "core/certmodel.h"
#include "metrics.h"

class QEvent;
class QFrame;
class QGridLayout;
class QHBoxLayout;
class QLabel;
class QScrollArea;
class QPushButton;
class QVBoxLayout;

namespace cert::ui {

// QLabel subclass that draws the hover wash and owns its text inset.
class CopyValueLabel;

// Read-only two-column detail pane. Rows are rebuilt only when the selected
// node changes; theme/DPR changes restyle the existing labels.
class CertDetails : public QWidget {
    Q_OBJECT
public:
    explicit CertDetails(QWidget *parent = nullptr);
    ~CertDetails() override;

    void setMetrics(const Metrics &metrics);
    void setTheme(bool dark);
    void setNode(const CertBundle *bundle, int node_id);
    void setKey(const CertBundle *bundle, int key_index);
    void setContextLabel(const QString &text);
    void clear();

    int nodeId() const
    {
        return m_node_id;
    }

signals:
    void copied(const QString &message);
    void revealKeyRequested();

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    struct Row {
        QLabel *key = nullptr;
        CopyValueLabel *value = nullptr;
        QString plain;   // canonical value without wrapping hints
        bool mono = false;
        int kind = 0;    // 0 text, 1 fingerprint
    };

    void rebuild();
    void rebuildKey();
    Row *addRow(const QString &label, const QString &value, bool mono = false);
    void addGroupGap();
    void applyRowStyle(QLabel *label, bool hovered);
    void applyStyle();
    void copyRow(const Row &row);
    void copyLabelText(QObject *watched);
    QString fingerprintDisplay(const QString &hex) const;
    void refreshFingerprints();

    Metrics m_metrics;
    bool m_dark = false;
    const CertBundle *m_bundle = nullptr;
    int m_node_id = -1;
    int m_key_index = -1;

    QFrame *m_frame = nullptr;
    QVBoxLayout *m_frame_lay = nullptr;
    QLabel *m_context = nullptr;
    QScrollArea *m_scroll = nullptr;
    QWidget *m_content = nullptr;
    QGridLayout *m_grid = nullptr;
    QVector<Row *> m_rows;
    QVector<QWidget *> m_gaps;
    QLabel *m_hovered = nullptr;
    QPushButton *m_fp_toggle = nullptr;
    QPushButton *m_pem_button = nullptr;
    QPushButton *m_reveal_button = nullptr;
    QPushButton *m_ext_toggle = nullptr;
    CopyValueLabel *m_ext_list = nullptr;
    // Owned by the extension disclosure; its spacing is DPR-derived, so it has
    // to be reachable from setMetrics().
    QVBoxLayout *m_ext_layout = nullptr;
    // The bottom action row pairs "Copy as PEM" with the fingerprint format
    // toggle; its spacing is DPR-derived as well.
    QHBoxLayout *m_actions_layout = nullptr;
    // Press origin of the last pointer press on a click-to-copy label, so a
    // drag that ends there does not copy.
    QPoint m_press_pos;
    QObject *m_press_watched = nullptr;
};

}  // namespace cert::ui
