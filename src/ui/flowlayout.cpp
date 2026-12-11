#include "flowlayout.h"

#include <QWidget>

namespace cert::ui {

FlowLayout::FlowLayout(QWidget *parent, int spacing) : QLayout(parent)
{
    setContentsMargins(0, 0, 0, 0);
    // QLayout::setSpacing() is not virtual, so the flow has to read the base
    // class value; a private copy would silently ignore later setSpacing calls.
    setSpacing(spacing);
}

FlowLayout::~FlowLayout()
{
    while (QLayoutItem *item = takeAt(0)) {
        delete item;
    }
}

void FlowLayout::addItem(QLayoutItem *item)
{
    m_items.append(item);
}

int FlowLayout::count() const
{
    return m_items.size();
}

QLayoutItem *FlowLayout::itemAt(int index) const
{
    return m_items.value(index, nullptr);
}

QLayoutItem *FlowLayout::takeAt(int index)
{
    if (index < 0 || index >= m_items.size()) {
        return nullptr;
    }
    return m_items.takeAt(index);
}

Qt::Orientations FlowLayout::expandingDirections() const
{
    return {};
}

bool FlowLayout::hasHeightForWidth() const
{
    return true;
}

int FlowLayout::heightForWidth(int width) const
{
    return doLayout(QRect(0, 0, width, 0), true);
}

void FlowLayout::setGeometry(const QRect &rect)
{
    QLayout::setGeometry(rect);
    doLayout(rect, false);
}

QSize FlowLayout::sizeHint() const
{
    // Chips flow, so the natural size is one row of every chip; the parent may
    // still narrow the window and rely on heightForWidth.
    const int gap = spacing();
    int width     = 0;
    int height    = 0;
    for (auto *item : m_items) {
        const QSize hint = item->sizeHint();
        if (width > 0) {
            width += gap;
        }
        width += hint.width();
        height = qMax(height, hint.height());
    }
    return QSize(width, height);
}

QSize FlowLayout::minimumSize() const
{
    // Never force a wide minimum: the widest single chip is the floor.
    QSize size;
    for (auto *item : m_items) {
        size = size.expandedTo(item->minimumSize());
    }
    return size;
}

int FlowLayout::doLayout(const QRect &rect, bool test_only) const
{
    const int gap  = spacing();
    int x          = rect.x();
    int y          = rect.y();
    int row_height = 0;
    int line_end   = rect.right() + 1;

    for (auto *item : m_items) {
        const QSize hint     = item->sizeHint();
        const QSize min_size = item->minimumSize();
        int next_x           = x + hint.width();
        if (row_height > 0 && next_x > line_end) {
            x          = rect.x();
            y += row_height + gap;
            next_x     = x + hint.width();
            row_height = 0;
        }
        if (!test_only) {
            // Wrapping is decided from the item's hint, so an item wider than
            // the line has to be clamped: painting it at full hint width runs
            // past the chip host and over the card's rounded background.
            const int width = qMax(0, qMin(hint.width(), line_end - x));
            item->setGeometry(QRect(QPoint(x, y), QSize(width, hint.height())));
        }
        x          = next_x + gap;
        row_height = qMax(row_height, qMax(hint.height(), min_size.height()));
    }
    return y + row_height - rect.y();
}

}  // namespace cert::ui
