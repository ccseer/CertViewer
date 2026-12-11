#pragma once

#include <QByteArray>
#include <QPointer>
#include <QSize>
#include <memory>

#include "core/certmodel.h"
#include "core/worker.h"
#include "seer/viewerbase.h"

class QBoxLayout;
class QHBoxLayout;
class QLabel;
class QPushButton;
class QSplitter;
class QStackedWidget;
class QWidget;

namespace cert::ui {
class SummaryCard;
class CertList;
class CertDetails;
class PassphraseBar;
class EmptyState;
}  // namespace cert::ui

// Result of the off-thread load: only plain data crosses back to the GUI.
struct LoadOutcome {
    std::shared_ptr<cert::CertBundle> bundle;
    QByteArray raw;  // PKCS#12 payload, scrubbed once it is handed over
    cert::CertBundle::Kind kind = cert::CertBundle::Kind::Binary;
    QString note;
    QString title;
    bool corrupted     = false;
    bool error         = false;
    bool forwardToText = false;
    // PKCS#12 whose algorithms this build cannot evaluate (unknown MAC digest,
    // PBE or PRF). Carried to the password loop so a rejected password is never
    // reported as "Incorrect password" for a container that could not be judged.
    bool unsupported_algo = false;
};

class CertViewer : public ViewerBase {
    Q_OBJECT
public:
    using BundlePtr = std::shared_ptr<cert::CertBundle>;

    // A container that fails to import is not the same as a wrong password:
    // only a container whose password verified but could not be opened is
    // reported as damaged.
    enum class ImportOutcome { Imported, NeedPassword, BadPassword, Failed };

    explicit CertViewer(QWidget *parent = nullptr);
    ~CertViewer() override;

    QString name() const override
    {
        return QStringLiteral("CertViewer");
    }
    QSize getContentSize() const override;
    void loadImpl(QBoxLayout *layout_content,
                  QHBoxLayout *layout_control_bar) override;
    void loadFileInfo() override;
    void onCopyTriggered() override;
    void updateDPR(qreal dpr) override;
    void updateTheme(int theme) override;

    // GUI-thread delivery points for posted worker results. The worker itself
    // never captures a CertViewer pointer.
    void deliverLoadOutcome(LoadOutcome outcome);
    void deliverImportOutcome(const BundlePtr &bundle, ImportOutcome outcome);

protected:
    void resizeEvent(QResizeEvent *event) override;

private:
    void buildUi(QBoxLayout *layout_content);
    void startLoad();
    void onLoadFinished(LoadOutcome outcome);
    void showLoadFailure(cert::CertBundle::Kind kind, const QString &note,
                         bool corrupted = false,
                         const QString &title = QString());
    void startPfxImport(QString password, bool initial_probe = false);
    void onImportFinished(const BundlePtr &bundle, ImportOutcome outcome);
    // Closes the worker handle without waiting. Every posted result retires its
    // own task; nothing on the GUI thread may join a KDF.
    void retireTask();
    void showPasswordState();
    void showEmptyForUnsupported(const QString &title = QString());
    void showKeyOnlyState();
    void renderBundle();
    void applyResponsiveLayout();
    void applyTheme();
    void revealInTextViewer();
    void selectNode(int node_id);
    void selectKey(int key_index);
    void setBusy(const QString &text);
    void scheduleBusy(const QString &text);
    void clearBusy();
    void resetPasswordInput();
    // The host promotes a viewer on the first VCV_Loaded; a PFX arrives at that
    // point with only a placeholder, so the signal is announced exactly once.
    void announceLoaded();

    BundlePtr m_bundle;
    QByteArray m_pending_bytes;  // PKCS#12 payload kept for the password retry
    cert::TaskStatePtr m_task;
    // True when the scanned container uses algorithms this build cannot open;
    // the password prompt must not claim the password is wrong in that case.
    bool m_pending_unsupported = false;
    bool m_dark = false;
    bool m_narrow = false;
    bool m_drill_active = false;
    qreal m_dpr = 1.0;
    bool m_announced = false;
    bool m_info_sent = false;
    int m_selected_node = -1;
    int m_selected_key = -1;

    QStackedWidget *m_stack = nullptr;
    QWidget *m_main_page = nullptr;
    QWidget *m_status_page = nullptr;
    QWidget *m_drill_bar = nullptr;
    cert::ui::SummaryCard *m_summary = nullptr;
    cert::ui::CertList *m_list = nullptr;
    cert::ui::CertDetails *m_details = nullptr;
    cert::ui::PassphraseBar *m_pass = nullptr;
    cert::ui::EmptyState *m_empty = nullptr;
    QLabel *m_busy = nullptr;
    QLabel *m_hint = nullptr;
    QLabel *m_breadcrumb = nullptr;
    int m_busy_generation = 0;
    QPushButton *m_back = nullptr;
    QPointer<QPushButton> m_text_btn;
};
