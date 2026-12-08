#pragma once

#include <QWidget>

#include "metrics.h"

class QLabel;
class QLineEdit;
class QPushButton;
class QHBoxLayout;

namespace cert::ui {

// Inline password row for PKCS#12. Never modal. Consumes only copy/cut
// ShortcutOverrides while focused so unrelated host shortcuts still work.
class PassphraseBar : public QWidget {
    Q_OBJECT
public:
    explicit PassphraseBar(QWidget *parent = nullptr);

    void setMetrics(const Metrics &metrics);
    void setTheme(bool dark);
    void reset();
    void showError(const QString &message);
    void showBusy(bool busy);
    void setFocusToInput();

    QString password();

signals:
    void submitted(const QString &password);
    void cancelled();

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    Metrics m_metrics;
    bool m_dark = false;
    QLabel *m_title = nullptr;
    QLabel *m_error = nullptr;
    QHBoxLayout *m_button_row = nullptr;
    QLineEdit *m_input = nullptr;
    QPushButton *m_unlock = nullptr;
    QPushButton *m_cancel = nullptr;
};

}  // namespace cert::ui
