#pragma once

#include <QWidget>

#include "metrics.h"

class QLabel;
class QPushButton;
class QVBoxLayout;

namespace cert::ui {

// Inline empty / key-only state with explicit escape hatches. Never a modal.
class EmptyState : public QWidget {
    Q_OBJECT
public:
    struct Actions {
        bool view_as_text = false;
        bool properties   = false;
        bool reveal_key   = false;
    };

    explicit EmptyState(QWidget *parent = nullptr);

    void setMetrics(const Metrics &metrics);
    void setTheme(bool dark);
    void showMessage(const QString &title, const QString &detail,
                     const Actions &actions);
    void clear();

signals:
    void viewAsTextRequested();
    void propertiesRequested();
    void revealKeyRequested();

private:
    Metrics m_metrics;
    bool m_dark = false;
    QLabel *m_title = nullptr;
    QLabel *m_detail = nullptr;
    QWidget *m_actions = nullptr;
    QPushButton *m_text = nullptr;
    QPushButton *m_props = nullptr;
    QPushButton *m_reveal = nullptr;
};

}  // namespace cert::ui
