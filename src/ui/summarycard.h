#pragma once

#include <QWidget>

#include "core/certmodel.h"
#include "metrics.h"

class QLabel;
class QVBoxLayout;
class QHBoxLayout;

namespace cert::ui {

class ChipLabel;
class FlowLayout;

// Fixed, non-scrolling summary of the leaf certificate. Chips are rebuilt
// in-place on theme/DPR changes; the widget tree is never recreated.
class SummaryCard : public QWidget {
    Q_OBJECT
public:
    explicit SummaryCard(QWidget *parent = nullptr);
    ~SummaryCard() override;

    void setMetrics(const Metrics &metrics);
    void setTheme(bool dark);
    void setBundle(const CertBundle *bundle, int leaf_id);
    void clear();

    // Clipboard text for the summary leaf, or for any node the user has
    // selected: the summary stays bound to the leaf, so Ctrl+C must be told
    // which certificate it is describing.
    QString copyText() const;
    QString copyText(int node_id) const;

protected:
    void resizeEvent(QResizeEvent *event) override;

private:
    struct Chip {
        ChipLabel *label = nullptr;
        int tone         = 0;  // 0 neutral, 1 warning, 2 error
        int maxWidth     = 0;  // logical px; 0 keeps the single-line pill
    };
    void rebuildChips();
    void applyChipStyle(Chip *chip);
    Chip *addChip(const QString &text, int tone,
                  const QString &tooltip = QString(), int max_width = 0);
    // DNs can be longer than the window; they are elided to one line and kept
    // whole in the tooltip, so a long subject never widens the layout.
    void updateElidedText();
    void updateChipHeight();

    Metrics m_metrics;
    bool m_dark = false;
    const CertBundle *m_bundle = nullptr;
    int m_leaf_id = -1;
    QString m_subject_text;
    QString m_issuer_text;

    QVBoxLayout *m_lay = nullptr;
    QWidget *m_chip_host = nullptr;
    FlowLayout *m_chip_row = nullptr;
    QLabel *m_subject = nullptr;
    QLabel *m_issuer = nullptr;
    QLabel *m_meta = nullptr;
    QVector<Chip *> m_chips;
};

}  // namespace cert::ui
