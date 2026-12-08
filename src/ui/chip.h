#pragma once

#include <QColor>
#include <QLabel>
#include <QString>

#include "metrics.h"

namespace cert::ui {

// A small pill used by the summary card. Painted manually because the project
// forbids style sheets and QLabel has no rounded border.
class ChipLabel : public QLabel {
    Q_OBJECT
public:
    explicit ChipLabel(QWidget *parent = nullptr);

    void configure(const QString &text, const QColor &foreground,
                   const QColor &border, const Metrics &metrics);
    void setMaxWidth(int width);

protected:
    void paintEvent(QPaintEvent *event) override;
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

private:
    Metrics m_metrics;
    QColor m_border;
    QColor m_foreground;
    int m_max_width = 0;
};

}  // namespace cert::ui
