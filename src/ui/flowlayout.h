#pragma once

#include <QLayout>
#include <QVector>

namespace cert::ui {

// Wraps children onto multiple rows when the container is narrow. Needed so the
// chip row never forces a minimum window width (the host window is fixed-size,
// so an oversized minimum would be clipped instead of re-flowed).
class FlowLayout : public QLayout {
public:
    explicit FlowLayout(QWidget *parent = nullptr, int spacing = 0);
    ~FlowLayout() override;

    void addItem(QLayoutItem *item) override;
    int count() const override;
    QLayoutItem *itemAt(int index) const override;
    QLayoutItem *takeAt(int index) override;

    Qt::Orientations expandingDirections() const override;
    bool hasHeightForWidth() const override;
    int heightForWidth(int width) const override;
    QSize minimumSize() const override;
    QSize sizeHint() const override;
    void setGeometry(const QRect &rect) override;

private:
    int doLayout(const QRect &rect, bool test_only) const;

    QVector<QLayoutItem *> m_items;
};

}  // namespace cert::ui
