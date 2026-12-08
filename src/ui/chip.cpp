#include "chip.h"

#include <QPainter>
#include <QPainterPath>

namespace cert::ui {

ChipLabel::ChipLabel(QWidget *parent) : QLabel(parent)
{
    setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    setAttribute(Qt::WA_Hover, false);
}

void ChipLabel::configure(const QString &text, const QColor &foreground,
                          const QColor &border, const Metrics &metrics)
{
    m_metrics      = metrics;
    m_border       = border;
    m_foreground   = foreground;
    setText(text);
    setFont(metrics.smallFont());
    ensurePolished();
    setContentsMargins(metrics.i(7), metrics.i(3), metrics.i(7), metrics.i(3));
    setFixedHeight(sizeHint().height());
    updateGeometry();
    update();
}

void ChipLabel::setMaxWidth(int width)
{
    if (m_max_width == width) {
        return;
    }
    m_max_width = width;
    updateGeometry();
}

void ChipLabel::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setRenderHint(QPainter::TextAntialiasing);

    const QRectF box = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QPainterPath path;
    path.addRoundedRect(box, m_metrics.chipRadius(), m_metrics.chipRadius());
    painter.setPen(QPen(m_border, 1));
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(path);

    painter.setFont(m_metrics.smallFont());
    painter.setPen(m_foreground);
    const int flags = Qt::AlignCenter
                      | (m_max_width > 0 ? Qt::TextWordWrap
                                         : Qt::TextSingleLine);
    painter.drawText(rect(), flags, text());
}

QSize ChipLabel::sizeHint() const
{
    const QFontMetrics fm(m_metrics.smallFont());
    const int padding = m_metrics.i(14);
    if (m_max_width <= 0) {
        return QSize(fm.horizontalAdvance(text()) + padding,
                     fm.height() + m_metrics.i(6));
    }
    const int text_width = qMax(1, m_max_width - padding);
    const QRect bounds = fm.boundingRect(
        QRect(0, 0, text_width, 100000), Qt::TextWordWrap | Qt::AlignLeft,
        text());
    return QSize(qMin(m_max_width, bounds.width() + padding),
                 bounds.height() + m_metrics.i(6));
}

QSize ChipLabel::minimumSizeHint() const
{
    // FlowLayout uses this as the floor; a wrapped chip must not force the
    // whole unwrapped string as the window's minimum width.
    return QSize(m_metrics.i(14), sizeHint().height());
}

}  // namespace cert::ui
