#include "passphrasebar.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include "metrics.h"

namespace cert::ui {

PassphraseBar::PassphraseBar(QWidget *parent) : QWidget(parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(m_metrics.i(6));

    m_title = new QLabel(QStringLiteral("This container is password protected"),
                         this);
    lay->addWidget(m_title);

    m_input = new QLineEdit(this);
    m_input->setEchoMode(QLineEdit::Password);
    m_input->setPlaceholderText(QStringLiteral("Enter password"));
    m_input->setContextMenuPolicy(Qt::NoContextMenu);
    m_input->installEventFilter(this);
    lay->addWidget(m_input);

    m_unlock = new QPushButton(QStringLiteral("Unlock"), this);
    m_cancel = new QPushButton(QStringLiteral("Cancel"), this);
    m_unlock->setFlat(true);
    m_cancel->setFlat(true);
    m_unlock->setFocusPolicy(Qt::NoFocus);
    m_cancel->setFocusPolicy(Qt::NoFocus);
    m_button_row = new QHBoxLayout();
    m_button_row->setContentsMargins(0, 0, 0, 0);
    m_button_row->setSpacing(m_metrics.i(8));
    m_button_row->addStretch(1);
    m_button_row->addWidget(m_unlock);
    m_button_row->addWidget(m_cancel);
    lay->addLayout(m_button_row);

    m_error = new QLabel(this);
    m_error->hide();
    lay->addWidget(m_error);

    connect(m_input, &QLineEdit::returnPressed, this, [this]() {
        if (!m_input->text().isEmpty()) {
            emit submitted(m_input->text());
        }
    });
    connect(m_unlock, &QPushButton::clicked, this, [this]() {
        emit submitted(m_input->text());
    });
    connect(m_cancel, &QPushButton::clicked, this,
            [this]() { emit cancelled(); });

    setTheme(false);
}

bool PassphraseBar::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == m_input) {
        // Only Copy/Cut need to be consumed; accepting every override would
        // also swallow host shortcuts such as Escape.
        if (event->type() == QEvent::ShortcutOverride) {
            auto *key = static_cast<QKeyEvent *>(event);
            if (key->matches(QKeySequence::Copy)
                || key->matches(QKeySequence::Cut)) {
                event->accept();
                return true;
            }
        }
        if (event->type() == QEvent::ContextMenu) {
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void PassphraseBar::setMetrics(const Metrics &metrics)
{
    m_metrics = metrics;
    m_title->setFont(m_metrics.bodyFont());
    m_input->setFont(m_metrics.bodyFont());
    m_input->setMinimumHeight(m_metrics.i(28));
    if (auto *lay = qobject_cast<QVBoxLayout *>(this->layout())) {
        lay->setSpacing(m_metrics.i(6));
    }
    if (m_button_row) {
        m_button_row->setSpacing(m_metrics.i(8));
    }
}

void PassphraseBar::setTheme(bool dark)
{
    m_dark = dark;
    QPalette p = palette();
    p.setColor(QPalette::Window, windowColor(m_dark));
    p.setColor(QPalette::WindowText, textColor(m_dark));
    p.setColor(QPalette::Base, surfaceColor(m_dark));
    p.setColor(QPalette::Text, textColor(m_dark));
    p.setColor(QPalette::PlaceholderText, dimTextColor(m_dark));
    setPalette(p);
    m_title->setPalette(p);
    m_input->setPalette(p);
    if (m_error) {
        QPalette ep = m_error->palette();
        ep.setColor(QPalette::WindowText, errorColor(m_dark));
        m_error->setPalette(ep);
        m_error->setFont(m_metrics.smallFont());
    }
    if (m_unlock) {
        QPalette bp = m_unlock->palette();
        bp.setColor(QPalette::ButtonText, QColor("#0288D1"));
        m_unlock->setPalette(bp);
    }
    if (m_cancel) {
        QPalette bp = m_cancel->palette();
        bp.setColor(QPalette::ButtonText, dimTextColor(m_dark));
        m_cancel->setPalette(bp);
    }
}

void PassphraseBar::reset()
{
    // Best-effort: QLineEdit's internal QString cannot be zeroed, so clear()
    // plus a fresh buffer per submit is the honest guarantee.
    m_input->clear();
    m_error->clear();
    m_error->hide();
    showBusy(false);
}

void PassphraseBar::showError(const QString &message)
{
    m_error->setText(message);
    m_error->show();
    showBusy(false);
    // Keep the typed text so the user can correct it.
    m_input->setFocus();
}

void PassphraseBar::showBusy(bool busy)
{
    m_input->setEnabled(!busy);
    m_unlock->setEnabled(!busy);
}

void PassphraseBar::setFocusToInput()
{
    m_input->setFocus();
}

QString PassphraseBar::password()
{
    return m_input->text();
}

}  // namespace cert::ui
