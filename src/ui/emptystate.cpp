#include "emptystate.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

#include "metrics.h"

namespace cert::ui {

EmptyState::EmptyState(QWidget *parent) : QWidget(parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(m_metrics.i(8));
    lay->addStretch(1);

    m_title = new QLabel(this);
    m_title->setWordWrap(true);
    // The title and detail carry armor-derived and container-derived text, so
    // they must render literally instead of being parsed as markup.
    m_title->setTextFormat(Qt::PlainText);
    // The whole state is centred: a status page reads as one block, not as a
    // left-aligned list.
    m_title->setAlignment(Qt::AlignCenter);
    lay->addWidget(m_title);

    m_detail = new QLabel(this);
    m_detail->setWordWrap(true);
    m_detail->setTextFormat(Qt::PlainText);
    m_detail->setAlignment(Qt::AlignCenter);
    lay->addWidget(m_detail);

    m_actions = new QWidget(this);
    auto *row = new QHBoxLayout(m_actions);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(m_metrics.i(8));
    m_text = new QPushButton(QStringLiteral("View as text"), m_actions);
    m_props = new QPushButton(QStringLiteral("Properties"), m_actions);
    m_reveal
        = new QPushButton(QStringLiteral("Reveal in Text Viewer"), m_actions);
    m_text->setFlat(true);
    m_props->setFlat(true);
    m_reveal->setFlat(true);
    row->addStretch(1);
    row->addWidget(m_text);
    row->addWidget(m_props);
    row->addWidget(m_reveal);
    row->addStretch(1);
    lay->addWidget(m_actions);
    lay->addStretch(1);

    connect(m_text, &QPushButton::clicked, this,
            &EmptyState::viewAsTextRequested);
    connect(m_props, &QPushButton::clicked, this,
            &EmptyState::propertiesRequested);
    connect(m_reveal, &QPushButton::clicked, this,
            &EmptyState::revealKeyRequested);

    setTheme(false);
}

void EmptyState::setMetrics(const Metrics &metrics)
{
    m_metrics = metrics;
    m_title->setFont(m_metrics.bodyFont());
    m_detail->setFont(m_metrics.smallFont());
    if (auto *lay = qobject_cast<QVBoxLayout *>(this->layout())) {
        lay->setSpacing(m_metrics.i(8));
    }
    if (m_actions) {
        m_actions->layout()->setSpacing(m_metrics.i(8));
    }
}

void EmptyState::setTheme(bool dark)
{
    m_dark = dark;
    QPalette p = palette();
    p.setColor(QPalette::Window, windowColor(m_dark));
    p.setColor(QPalette::WindowText, textColor(m_dark));
    setPalette(p);
    if (m_title) {
        m_title->setPalette(p);
    }
    if (m_detail) {
        QPalette dp = p;
        dp.setColor(QPalette::WindowText, dimTextColor(m_dark));
        m_detail->setPalette(dp);
    }
    for (auto *btn : {m_text, m_props, m_reveal}) {
        if (!btn) {
            continue;
        }
        QPalette bp = btn->palette();
        bp.setColor(QPalette::ButtonText, QColor("#0288D1"));
        btn->setPalette(bp);
    }
    if (m_props) {
        QPalette pp = m_props->palette();
        pp.setColor(QPalette::ButtonText, dimTextColor(m_dark));
        m_props->setPalette(pp);
    }
}

void EmptyState::showMessage(const QString &title, const QString &detail,
                             const Actions &actions)
{
    m_title->setText(title);
    m_detail->setText(detail);
    m_text->setVisible(actions.view_as_text);
    m_props->setVisible(actions.properties);
    m_reveal->setVisible(actions.reveal_key);
    m_actions->setVisible(actions.view_as_text || actions.properties
                          || actions.reveal_key);
    show();
}

void EmptyState::clear()
{
    m_title->clear();
    m_detail->clear();
    hide();
}

}  // namespace cert::ui
