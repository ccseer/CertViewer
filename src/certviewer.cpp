#include "certviewer.h"

#include <QApplication>
#include <QClipboard>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSplitter>
#include <QStackedWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>
#include <mutex>
#include <qt_windows.h>

#include "core/certinfo.h"
#include "core/chainbuilder.h"
#include "core/containerprobe.h"
#include "core/pemsplitter.h"
#include "core/pfxloader.h"
#include "core/securebytes.h"
#include "core/worker.h"
#include "seer/viewoption.h"
#include "ui/certdetails.h"
#include "ui/certlist.h"
#include "ui/emptystate.h"
#include "ui/metrics.h"
#include "ui/passphrasebar.h"
#include "ui/summarycard.h"

namespace {

constexpr auto kViewerUnknown = "Unknown";
constexpr auto kViewerText    = "Text";

// The worker owns an unshared copy of the submitted password. Its destructor
// runs both when the worker finishes and when startTask fails and discards the
// functor, so no captured copy outlives the attempt.
struct PasswordHolder {
    explicit PasswordHolder(const QString &password)
    {
        value = QString::fromUtf16(password.utf16(), password.size());
    }
    ~PasswordHolder()
    {
        value.fill(QChar('\0'));
        value.clear();
    }
    QString value;
};

// Same contract for the captured container bytes: a startTask() that fails
// destroys the functor without ever running the worker body, so the scrub inside
// the lambda would never happen. The holder makes the scrub a property of the
// capture instead of a property of the code path.
struct BytesHolder {
    explicit BytesHolder(const QByteArray &bytes) : value(bytes) {}
    ~BytesHolder()
    {
        value.fill('\0');
        value.clear();
    }
    QByteArray value;
};

// Posts only plain result values. The receiver is read under the task lock;
// a queued call whose viewer was destroyed is discarded by Qt before it runs.
void postOutcome(const cert::TaskStatePtr &state,
                 std::function<void(CertViewer *)> apply)
{
    cert::postToReceiver(state, [state, apply]() {
        CertViewer *self = nullptr;
        {
            std::lock_guard<std::mutex> lock(state->m);
            self = qobject_cast<CertViewer *>(state->receiver);
        }
        if (self) {
            apply(self);
        }
    });
}

void postLoadOutcome(const cert::TaskStatePtr &state, LoadOutcome outcome)
{
    cert::ScrubBytes scrub_outcome{outcome.raw};
    postOutcome(state, [outcome](CertViewer *self) mutable {
        cert::ScrubBytes scrub_posted{outcome.raw};
        self->deliverLoadOutcome(outcome);
    });
}

void postImportOutcome(const cert::TaskStatePtr &state,
                       CertViewer::BundlePtr result,
                       CertViewer::ImportOutcome outcome)
{
    postOutcome(state, [result, outcome](CertViewer *self) {
        self->deliverImportOutcome(result, outcome);
    });
}

CertViewer::BundlePtr bundleFromStore(HCERTSTORE store, bool no_password)
{
    auto bundle        = std::make_shared<cert::CertBundle>();
    bundle->kind       = cert::CertBundle::Kind::Pkcs12;
    bundle->noPassword = no_password;
    QString error;
    if (!cert::populateFromStore(bundle.get(), store, &error)) {
        return {};
    }
    cert::finalizeBundle(bundle.get());
    // A store carrying only a shrouded key is a key-only result, not a failure.
    if (bundle->nodes.isEmpty() && !bundle->keys.isEmpty()) {
        bundle->keyOnly = true;
    }
    return bundle;
}

}  // namespace

CertViewer::CertViewer(QWidget *parent) : ViewerBase(parent)
{
    setFocusPolicy(Qt::StrongFocus);
}

CertViewer::~CertViewer()
{
    // Order matters: cancel first (the receiver must be cleared while this
    // object is still fully usable), then scrub the retained container bytes,
    // and only then drop the parsed bundle. No widget API is touched here, so
    // this is safe to run at any teardown order.
    //
    // cancelTask() does not wait: the worker holds its own module reference, and
    // joining here would freeze the host's GUI thread while a container is still
    // deriving its key.
    retireTask();
    m_pending_bytes.fill('\0');
    m_pending_bytes.clear();
    m_bundle.reset();
    if (m_pass) {
        m_pass->reset();
    }
}

QSize CertViewer::getContentSize() const
{
    const auto *opt = options();
    const qreal dpr = opt ? opt->dpr() : 1.0;
    if (opt) {
        const QSize target
            = opt->property(QString::fromLatin1(ViewOptionsKeys::kKeySizeTarget))
                  .toSize();
        if (target.isValid() && !target.isEmpty()) {
            return target;
        }
    }
    cert::ui::Metrics metrics;
    metrics.dpr = dpr;
    // Apply the plugin minimum first, then the host's own floor and ceiling: a
    // host policy may both raise the minimum above the plugin's and cap the
    // maximum below it.
    QSize size = metrics.preferredSize().expandedTo(metrics.minSize());
    if (opt) {
        const QSize min_size
            = opt->property(QString::fromLatin1(ViewOptionsKeys::kKeySizeMin))
                  .toSize();
        if (min_size.isValid() && !min_size.isEmpty()) {
            size = size.expandedTo(min_size);
        }
        const QSize max_size
            = opt->property(QString::fromLatin1(ViewOptionsKeys::kKeySizeMax))
                  .toSize();
        if (max_size.isValid() && !max_size.isEmpty()) {
            // A smaller host maximum stays authoritative, as documented above.
            size = size.boundedTo(max_size);
        }
    }
    return size;
}

void CertViewer::loadImpl(QBoxLayout *layout_content,
                          QHBoxLayout *layout_control_bar)
{
    const auto *opt = options();
    m_dpr           = opt ? opt->dpr() : 1.0;
    // theme() is often -1 during loadImpl; start light and switch on updateTheme.
    m_dark = opt && opt->theme() == 1;

    buildUi(layout_content);
    applyTheme();
    applyResponsiveLayout();

    if (layout_control_bar) {
        layout_control_bar->addStretch(1);
        m_text_btn = new QPushButton(QStringLiteral("Text"), this);
        m_text_btn->setFlat(true);
        m_text_btn->setFocusPolicy(Qt::NoFocus);
        m_text_btn->setToolTip(QStringLiteral("View as text"));
        layout_control_bar->addWidget(m_text_btn.data());
        connect(m_text_btn.data(), &QPushButton::clicked, this,
                &CertViewer::revealInTextViewer);
        applyTheme();
    }

    startLoad();
}

void CertViewer::buildUi(QBoxLayout *layout_content)
{
    m_stack = new QStackedWidget(this);

    m_main_page    = new QWidget(m_stack);
    auto *main_lay = new QVBoxLayout(m_main_page);
    main_lay->setContentsMargins(0, 0, 0, 0);
    main_lay->setSpacing(0);

    m_summary = new cert::ui::SummaryCard(m_main_page);
    main_lay->addWidget(m_summary);

    m_drill_bar     = new QWidget(m_main_page);
    auto *drill_lay = new QHBoxLayout(m_drill_bar);
    drill_lay->setContentsMargins(0, 0, 0, 0);
    drill_lay->setSpacing(0);
    m_back = new QPushButton(QStringLiteral("\u2190 Back to list"),
                             m_drill_bar);
    m_back->setFlat(true);
    m_back->setFocusPolicy(Qt::NoFocus);
    drill_lay->addWidget(m_back);
    drill_lay->addStretch(1);
    m_breadcrumb = new QLabel(m_drill_bar);
    m_breadcrumb->setTextFormat(Qt::PlainText);
    m_breadcrumb->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_breadcrumb->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    drill_lay->addWidget(m_breadcrumb, 1);
    m_drill_bar->hide();
    main_lay->addWidget(m_drill_bar);

    auto *split = new QSplitter(Qt::Horizontal, m_main_page);
    split->setChildrenCollapsible(false);
    split->setStretchFactor(0, 2);
    split->setStretchFactor(1, 3);

    m_list    = new cert::ui::CertList(split);
    m_details = new cert::ui::CertDetails(split);
    split->addWidget(m_list);
    split->addWidget(m_details);
    split->setSizes({200, 300});
    main_lay->addWidget(split, 1);
    m_stack->addWidget(m_main_page);

    m_status_page    = new QWidget(m_stack);
    auto *status_lay = new QVBoxLayout(m_status_page);
    status_lay->setContentsMargins(0, 0, 0, 0);
    status_lay->setSpacing(0);
    status_lay->addStretch(1);

    m_busy = new QLabel(QStringLiteral("Opening container..."), m_status_page);
    m_busy->setAlignment(Qt::AlignCenter);
    status_lay->addWidget(m_busy);

    m_pass = new cert::ui::PassphraseBar(m_status_page);
    m_pass->hide();
    status_lay->addWidget(m_pass);

    m_empty = new cert::ui::EmptyState(m_status_page);
    m_empty->hide();
    status_lay->addWidget(m_empty);

    m_hint = new QLabel(m_status_page);
    m_hint->setWordWrap(true);
    m_hint->setAlignment(Qt::AlignCenter);
    m_hint->hide();
    status_lay->addWidget(m_hint);
    status_lay->addStretch(2);

    m_stack->addWidget(m_status_page);
    layout_content->addWidget(m_stack);

    connect(m_list, &cert::ui::CertList::nodeActivated, this, [this](int id) {
        m_drill_active = true;
        selectNode(id);
    });
    connect(m_list, &cert::ui::CertList::keyActivated, this,
            &CertViewer::selectKey);
    connect(m_list, &cert::ui::CertList::keyRevealRequested, this,
            [this](int) { revealInTextViewer(); });
    connect(m_details, &cert::ui::CertDetails::revealKeyRequested, this,
            &CertViewer::revealInTextViewer);
    connect(m_back, &QPushButton::clicked, this, [this]() {
        m_drill_active = false;
        m_selected_key = -1;
        applyResponsiveLayout();
    });
    connect(m_pass, &cert::ui::PassphraseBar::submitted, this,
            [this](const QString &password) { startPfxImport(password); });
    connect(m_pass, &cert::ui::PassphraseBar::cancelled, this, [this]() {
        // Stop the import before leaving this viewer, so its result can never
        // reach a viewer the host has already retired. No wait: a 2,000,000
        // iteration KDF may still be running and blocking here would freeze the
        // host for the whole timeout.
        resetPasswordInput();
        retireTask();
        m_pending_bytes.fill('\0');
        m_pending_bytes.clear();
        m_pending_unsupported = false;
        if (m_bundle) {
            m_stack->setCurrentWidget(m_main_page);
        }
        else {
            emit sigCommand(VCT_LoadViewerWithNewType,
                            QString::fromLatin1(kViewerUnknown));
        }
    });
    connect(m_empty, &cert::ui::EmptyState::viewAsTextRequested, this,
            &CertViewer::revealInTextViewer);
    connect(m_empty, &cert::ui::EmptyState::propertiesRequested, this, [this]() {
        emit sigCommand(VCT_LoadViewerWithNewType,
                        QString::fromLatin1(kViewerUnknown));
    });
    connect(m_empty, &cert::ui::EmptyState::revealKeyRequested, this,
            &CertViewer::revealInTextViewer);
    connect(m_details, &cert::ui::CertDetails::copied, this,
            [this](const QString &message) {
                emit sigCommand(VCT_ShowToastMsg, message);
            });
    connect(m_list, &cert::ui::CertList::copied, this,
            [this](const QString &message) {
                emit sigCommand(VCT_ShowToastMsg, message);
            });
}

void CertViewer::startLoad()
{
    const auto *opt    = options();
    const QString path = opt ? opt->path() : QString();
    if (path.isEmpty()) {
        emit sigCommand(VCT_StateChange, VCV_Error);
        return;
    }

    // Parsing, relation building and offline trust are all off the GUI thread;
    // only the result is posted back for rendering.
    cert::cancelTask(m_task);
    auto state      = std::make_shared<cert::TaskState>();
    state->receiver = this;
    m_task          = state;
    scheduleBusy(QStringLiteral("Opening certificate..."));

    auto work = [state, path]() {
        LoadOutcome out;
        cert::ScrubBytes scrub_out{out.raw};
        cert::ReadResult read = cert::readBounded(path);
        cert::ScrubBytes scrub_read{read.bytes};
        if (!read.ok()) {
            out.error = true;
            out.note  = read.error;
            postLoadOutcome(state, out);
            return;
        }
        if (read.bytes.isEmpty()) {
            out.note = QStringLiteral("This file is empty");
            postLoadOutcome(state, out);
            return;
        }

        const cert::ProbeResult probe = cert::probe(read.bytes);
        if (probe.kind == cert::CertBundle::Kind::Text
            && !probe.has_pem_armor) {
            out.forwardToText = true;
            postLoadOutcome(state, out);
            return;
        }

        if (probe.kind == cert::CertBundle::Kind::Pkcs12) {
            const cert::PfxScan scan = cert::scanPfx(read.bytes);
            out.kind                 = cert::CertBundle::Kind::Pkcs12;
            out.unsupported_algo     = scan.unsupportedAlgorithm;
            if (!scan.ok || scan.iterationsOverLimit) {
                out.note      = scan.ok
                                    ? QStringLiteral("This container uses an "
                                                     "excessive key-derivation "
                                                     "cost and was not opened.")
                                    : scan.error;
                out.corrupted = !scan.ok;
                out.title     = scan.ok
                                    ? QStringLiteral("Container not opened")
                                    : QString();
            }
            else {
                out.raw = read.bytes;
            }
            postLoadOutcome(state, out);
            return;
        }

        QString parse_error;
        BundlePtr bundle;
        if (probe.kind == cert::CertBundle::Kind::Der) {
            auto parsed  = std::make_shared<cert::CertBundle>();
            parsed->kind = probe.kind;
            if (cert::parseDerCertificate(parsed.get(), read.bytes,
                                          &parse_error)) {
                cert::finalizeBundle(parsed.get());
                bundle = parsed;
            }
        }
        else if (probe.kind == cert::CertBundle::Kind::Pkcs7) {
            auto parsed      = std::make_shared<cert::CertBundle>();
            parsed->kind     = probe.kind;
            HCERTSTORE store = cert::loadPkcs7Store(read.bytes);
            if (cert::parsePkcs7(parsed.get(), store, &parse_error)) {
                if (parsed->store) {
                    CertCloseStore(parsed->store, 0);
                    parsed->store = nullptr;
                }
                cert::finalizeBundle(parsed.get());
                bundle = parsed;
            }
            else if (store) {
                // parsePkcs7 adopts the store before populating; clear the
                // bundle's copy so its destructor cannot close it twice.
                parsed->store = nullptr;
                CertCloseStore(store, 0);
            }
        }
        else if (probe.kind == cert::CertBundle::Kind::Pem) {
            auto parsed  = std::make_shared<cert::CertBundle>();
            parsed->kind = probe.kind;
            if (cert::parsePem(parsed.get(), read.bytes, &parse_error)) {
                if (parsed->store) {
                    CertCloseStore(parsed->store, 0);
                    parsed->store = nullptr;
                }
                cert::finalizeBundle(parsed.get());
                bundle = parsed;
            }
            else if (!parsed->note.isEmpty()) {
                // A hard structural error is an inline empty state, not a
                // silent fallback to the text viewer.
                out.note = parsed->note;
            }
            else if (parsed->sensitiveUnsupported) {
                out.note = QStringLiteral("Private key format not supported");
            }
            else {
                out.forwardToText = true;
            }
        }
        else {
            out.note = parse_error;
        }

        if (!out.forwardToText && out.note.isEmpty()) {
            if (bundle) {
                out.bundle = std::move(bundle);
                out.kind   = probe.kind;
            }
            else {
                out.note = parse_error;
            }
        }
        postLoadOutcome(state, out);
    };

    if (!cert::startTask(state, std::move(work))) {
        m_task.reset();
        showLoadFailure(cert::CertBundle::Kind::Binary,
                        QStringLiteral("Unable to start the load worker"),
                        true);
        announceLoaded();
    }
}

void CertViewer::deliverLoadOutcome(LoadOutcome outcome)
{
    onLoadFinished(std::move(outcome));
}

void CertViewer::deliverImportOutcome(const BundlePtr &bundle,
                                      ImportOutcome outcome)
{
    onImportFinished(bundle, outcome);
}

void CertViewer::onLoadFinished(LoadOutcome outcome)
{
    cert::ScrubBytes scrub{outcome.raw};
    // The worker posted its only result, so it is finished: close the kernel
    // handle now instead of holding it until the next cancel or the destructor.
    retireTask();
    m_pending_unsupported = outcome.unsupported_algo;
    if (outcome.forwardToText) {
        emit sigCommand(VCT_LoadViewerWithNewType,
                        QString::fromLatin1(kViewerText));
        return;
    }
    if (outcome.error) {
        emit sigCommand(VCT_StateChange, VCV_Error);
        return;
    }
    if (outcome.kind == cert::CertBundle::Kind::Pkcs12
        && !outcome.raw.isEmpty()) {
        m_pending_bytes = outcome.raw;
        // The window size never depends on the container, so VCV_Loaded goes
        // out now while the content area shows the opening placeholder.
        announceLoaded();
        startPfxImport(QString(), true);
        return;
    }
    if (outcome.bundle) {
        m_bundle = std::move(outcome.bundle);
        renderBundle();
        return;
    }
    showLoadFailure(outcome.kind, outcome.note, outcome.corrupted,
                    outcome.title);
    announceLoaded();
}

void CertViewer::retireTask()
{
    // A detached worker keeps running with its own module reference; closing the
    // handle is all this side has to do, and it must never wait for a KDF.
    cert::cancelTask(m_task);
    m_task.reset();
}

void CertViewer::showLoadFailure(cert::CertBundle::Kind kind,
                                 const QString &note, bool corrupted,
                                 const QString &title)
{
    auto failed       = std::make_shared<cert::CertBundle>();
    failed->kind      = kind;
    failed->corrupted = corrupted;
    failed->note      = note;
    m_bundle          = std::move(failed);
    showEmptyForUnsupported(title);
}

void CertViewer::startPfxImport(QString password, bool initial_probe)
{
    if (m_pending_bytes.isEmpty()) {
        return;
    }
    // A previous worker must be retired before its result can land, otherwise a
    // second attempt's bundle would be overwritten by the first one. No wait:
    // the old worker holds its own module reference and its post is already
    // filtered by the cancelled flag.
    cert::cancelTask(m_task);
    m_pass->hide();
    // Shown immediately, not through scheduleBusy(): the host has already
    // promoted the viewer at VCV_Loaded, and the delayed placeholder would leave
    // the status page blank for the first 120 ms of the import.
    setBusy(QStringLiteral("Opening container..."));

    auto secure_bytes      = std::make_shared<BytesHolder>(m_pending_bytes);
    auto state             = std::make_shared<cert::TaskState>();
    state->receiver        = this;
    m_task                 = state;
    const bool unsupported = m_pending_unsupported;

    // The holder owns an unshared copy; scrubbing the caller's local before
    // posting the worker leaves no second QString buffer holding the secret.
    auto secure_password = std::make_shared<PasswordHolder>(password);
    password.fill(QChar('\0'));
    password.clear();
    auto work = [state, secure_bytes, secure_password, initial_probe,
                 unsupported]() mutable {
        // The captured buffer is owned (and scrubbed) by the holder; the blob
        // takes its own copy so the Crypt32 calls never alias the capture.
        cert::PfxBlob blob = cert::makePfxBlob(secure_bytes->value);
        cert::ScrubBytes scrub_blob{blob.holder};
        const bool no_pass = secure_password->value.isEmpty();
        BundlePtr result;
        ImportOutcome outcome = ImportOutcome::Failed;
        bool opens            = false;
        HCERTSTORE store      = nullptr;
        if (no_pass) {
            cert::EmptyPasswordForm empty_form
                = cert::EmptyPasswordForm::NullPointer;
            const cert::PfxPasswordVerdict verdict
                = cert::probeEmptyPassword(&blob.blob, &empty_form);
            if (verdict == cert::PfxPasswordVerdict::Verified) {
                // The password is already proven correct: an import failure
                // here is a damaged or unsupported container, not a password
                // that still has to be asked for.
                opens   = true;
                store   = cert::importPfx(&blob.blob, QString(), empty_form);
                outcome = store ? ImportOutcome::Imported
                                : ImportOutcome::Failed;
            }
            else if (verdict == cert::PfxPasswordVerdict::Rejected
                     || unsupported) {
                // Rejected: the container could not even be evaluated.
                // Unsupported: its algorithms cannot be opened here, so a
                // password prompt would invite the user to retype a password
                // that is never the problem.
                outcome = ImportOutcome::Failed;
            }
            else if (initial_probe) {
                // Only the first automatic probe means "this file needs a
                // password"; an empty Unlock click is a rejected submission.
                outcome = ImportOutcome::NeedPassword;
            }
            else {
                outcome = ImportOutcome::BadPassword;
            }
        }
        else {
            const cert::PfxPasswordVerdict verdict
                = cert::checkPfxPassword(&blob.blob, secure_password->value);
            if (verdict == cert::PfxPasswordVerdict::Verified) {
                store   = cert::importPfx(&blob.blob, secure_password->value);
                outcome = store ? ImportOutcome::Imported
                                : ImportOutcome::Failed;
            }
            else if (verdict == cert::PfxPasswordVerdict::BadPassword
                     && !unsupported) {
                // Verification is separate from the import so a wrong password
                // can never be confused with corruption or a provider failure.
                outcome = ImportOutcome::BadPassword;
            }
            else {
                // Either the check itself failed structurally, or the container
                // names algorithms this build cannot open — in both cases the
                // password was not proven wrong.
                outcome = ImportOutcome::Failed;
            }
        }
        if (store) {
            result = bundleFromStore(store, opens);
            CertCloseStore(store, 0);
            if (!result) {
                outcome = ImportOutcome::Failed;
            }
        }
        postImportOutcome(state, result, outcome);
    };

    if (!cert::startTask(state, std::move(work))) {
        // No worker means no completion callback; never leave the busy label up.
        m_task.reset();
        m_pending_bytes.fill('\0');
        m_pending_bytes.clear();
        resetPasswordInput();
        showLoadFailure(cert::CertBundle::Kind::Pkcs12,
                        QStringLiteral("Unable to start the import worker"),
                        true);
        announceLoaded();
    }
}

void CertViewer::onImportFinished(const BundlePtr &bundle,
                                  ImportOutcome outcome)
{
    // The import worker posted its only result; close its handle now rather than
    // keeping a kernel handle open for the rest of the viewer's life.
    retireTask();
    if (bundle) {
        m_pending_bytes.fill('\0');
        m_pending_bytes.clear();
        m_bundle = bundle;
        resetPasswordInput();
        renderBundle();
        return;
    }
    if (outcome == ImportOutcome::NeedPassword) {
        showPasswordState();
        return;
    }
    if (outcome == ImportOutcome::BadPassword) {
        showPasswordState();
        m_pass->showError(QStringLiteral("Incorrect password"));
        return;
    }
    // A container that never opened is not retryable by typing another
    // password, so the payload is dropped instead of prompting forever.
    m_pending_bytes.fill('\0');
    m_pending_bytes.clear();
    resetPasswordInput();
    const QString detail
        = m_pending_unsupported
              ? QStringLiteral("This container uses a key-derivation or "
                               "encryption algorithm that cannot be opened "
                               "here.")
              : QStringLiteral("The container could not be imported. It may "
                               "use unsupported encryption or be damaged.");
    showLoadFailure(cert::CertBundle::Kind::Pkcs12, detail, false,
                    QStringLiteral("Container not opened"));
    m_pending_unsupported = false;
}

void CertViewer::resetPasswordInput()
{
    if (m_pass) {
        m_pass->reset();
    }
}

void CertViewer::renderBundle()
{
    if (!m_bundle) {
        showEmptyForUnsupported();
        announceLoaded();
        return;
    }
    if (m_bundle->keyOnly) {
        showKeyOnlyState();
        return;
    }
    if (m_bundle->nodes.isEmpty()) {
        showEmptyForUnsupported();
        announceLoaded();
        return;
    }

    clearBusy();
    m_stack->setCurrentWidget(m_main_page);
    // The list owns the leaf-candidate view, so populate it first; querying it
    // before setBundle() would resolve the leaf against a null bundle.
    m_list->setBundle(m_bundle.get());
    const int leaf = m_list->currentLeafId();
    m_summary->setBundle(m_bundle.get(), leaf);
    m_selected_node = leaf;
    m_selected_key = -1;
    if (leaf >= 0) {
        m_list->selectNode(leaf);
    }
    m_details->setNode(m_bundle.get(), leaf);
    m_details->setContextLabel(QString());
    if (m_breadcrumb) {
        m_breadcrumb->clear();
    }
    announceLoaded();
    // The host asks for properties once, right after it promotes the viewer; a
    // container that finishes later needs its own (queued) request, otherwise
    // Inspector never receives the certificate rows.
    QTimer::singleShot(0, this, [this]() { loadFileInfo(); });
}

void CertViewer::announceLoaded()
{
    if (m_announced) {
        return;
    }
    m_announced = true;
    emit sigCommand(VCT_StateChange, VCV_Loaded);
}

void CertViewer::showKeyOnlyState()
{
    m_stack->setCurrentWidget(m_status_page);
    clearBusy();
    m_empty->clear();
    m_pass->hide();
    cert::ui::EmptyState::Actions actions;
    actions.reveal_key = true;
    QStringList lines;
    if (m_bundle) {
        for (const auto &key : m_bundle->keys) {
            lines << QString("%1   -   %2").arg(key.blockType,
                                                key.algorithmText());
        }
        if (!m_bundle->pemBlockTypes.isEmpty()) {
            lines << QString("Blocks: %1").arg(m_bundle->pemBlockTypes);
        }
        // A key-only file can still have been capped, and this page is the only
        // place that says so.
        lines << cert::bundleNotices(*m_bundle);
    }
    lines << QStringLiteral("Private key body is hidden for safety");
    m_empty->showMessage(QStringLiteral("This file contains a private key"),
                         lines.join('\n'), actions);
    announceLoaded();
}

void CertViewer::showEmptyForUnsupported(const QString &title)
{
    m_stack->setCurrentWidget(m_status_page);
    clearBusy();
    m_pass->hide();
    cert::ui::EmptyState::Actions actions;
    actions.view_as_text = true;
    actions.properties   = true;
    const bool corrupted = m_bundle && m_bundle->corrupted;
    QString detail
        = QStringLiteral("The raw bytes are still available in the text "
                         "viewer.");
    if (m_bundle && !m_bundle->note.isEmpty()) {
        detail = m_bundle->note;
    }
    QString heading = title;
    if (heading.isEmpty()) {
        heading = corrupted ? QStringLiteral("Corrupted PKCS#12")
                            : QStringLiteral("No certificate content");
    }
    // Nothing was rendered, so an oversized or capped block is only visible
    // here: the summary card never exists on this path.
    if (m_bundle) {
        const QStringList notices = cert::bundleNotices(*m_bundle);
        if (!notices.isEmpty()) {
            detail += QStringLiteral("\n") + notices.join(QLatin1Char('\n'));
        }
    }
    m_empty->showMessage(heading, detail, actions);
}

void CertViewer::showPasswordState()
{
    m_stack->setCurrentWidget(m_status_page);
    clearBusy();
    m_empty->clear();
    m_pass->show();
    m_pass->setFocusToInput();
}

void CertViewer::setBusy(const QString &text)
{
    ++m_busy_generation;
    m_stack->setCurrentWidget(m_status_page);
    m_busy->setText(text);
    m_busy->show();
    m_pass->hide();
    m_empty->hide();
    m_hint->hide();
}

void CertViewer::scheduleBusy(const QString &text)
{
    const int generation = ++m_busy_generation;
    QTimer::singleShot(120, this, [this, generation, text]() {
        if (generation == m_busy_generation) {
            setBusy(text);
        }
    });
}

void CertViewer::clearBusy()
{
    ++m_busy_generation;
    if (m_busy) {
        m_busy->hide();
    }
    if (m_hint) {
        m_hint->hide();
    }
}

void CertViewer::revealInTextViewer()
{
    emit sigCommand(VCT_LoadViewerWithNewType, QString::fromLatin1(kViewerText));
}

void CertViewer::selectNode(int node_id)
{
    m_selected_node = node_id;
    m_selected_key  = -1;
    // Trust is built for the summary leaf up front and for every other node
    // only when it is actually selected.
    if (m_bundle && node_id >= 0 && node_id < m_bundle->nodes.size()
        && !m_bundle->nodes.at(node_id).trustResolved) {
        cert::updateNodeTrust(m_bundle.get(), node_id);
    }
    m_details->setNode(m_bundle.get(), node_id);
    if (m_breadcrumb && node_id >= 0 && node_id < m_bundle->nodes.size()) {
        m_breadcrumb->setText(m_bundle->nodes.at(node_id).info.subjectShort);
    }
    const int leaf = m_list ? m_list->currentLeafId() : -1;
    if (node_id >= 0 && node_id != leaf) {
        m_details->setContextLabel(QStringLiteral("Inspecting certificate \u00B7 "
                                                  "summary shows leaf"));
    }
    else {
        m_details->setContextLabel(QString());
    }
    applyResponsiveLayout();
}

void CertViewer::selectKey(int key_index)
{
    if (!m_bundle || key_index < 0 || key_index >= m_bundle->keys.size()) {
        return;
    }
    m_drill_active  = true;
    m_selected_node = -1;
    m_selected_key  = key_index;
    m_details->setKey(m_bundle.get(), key_index);
    m_details->setContextLabel(
        QStringLiteral("Private key \u00B7 body hidden for safety"));
    if (m_breadcrumb) {
        const auto &key = m_bundle->keys.at(key_index);
        m_breadcrumb->setText(key.blockType);
    }
    applyResponsiveLayout();
}

void CertViewer::applyResponsiveLayout()
{
    if (!m_list || !m_details) {
        return;
    }
    m_narrow = width() > 0 && width() < qRound(m_dpr * 600);
    if (m_narrow) {
        const bool detail = m_drill_active
                            && (m_selected_node >= 0 || m_selected_key >= 0);
        m_list->setVisible(!detail);
        m_details->setVisible(detail);
        if (m_drill_bar) {
            m_drill_bar->setVisible(detail);
        }
    }
    else {
        m_drill_active = false;
        m_list->show();
        m_details->show();
        if (m_drill_bar) {
            m_drill_bar->hide();
        }
    }
}

void CertViewer::resizeEvent(QResizeEvent *event)
{
    ViewerBase::resizeEvent(event);
    applyResponsiveLayout();
}

void CertViewer::applyTheme()
{
    cert::ui::Metrics metrics;
    metrics.dpr = m_dpr;

    QPalette p = palette();
    p.setColor(QPalette::Window, cert::ui::windowColor(m_dark));
    p.setColor(QPalette::WindowText, cert::ui::textColor(m_dark));
    p.setColor(QPalette::Base, cert::ui::surfaceColor(m_dark));
    p.setColor(QPalette::Text, cert::ui::textColor(m_dark));
    p.setColor(QPalette::Button, cert::ui::surfaceColor(m_dark));
    p.setColor(QPalette::ButtonText, cert::ui::textColor(m_dark));
    p.setColor(QPalette::Highlight, QColor("#0288D1"));
    setPalette(p);
    setAutoFillBackground(true);
    setFont(metrics.bodyFont());

    if (m_summary) {
        m_summary->setMetrics(metrics);
        m_summary->setTheme(m_dark);
    }
    if (m_list) {
        m_list->setMetrics(metrics);
        m_list->setTheme(m_dark);
    }
    if (m_details) {
        m_details->setMetrics(metrics);
        m_details->setTheme(m_dark);
    }
    if (m_pass) {
        m_pass->setMetrics(metrics);
        m_pass->setTheme(m_dark);
    }
    if (m_empty) {
        m_empty->setMetrics(metrics);
        m_empty->setTheme(m_dark);
    }
    if (m_busy) {
        m_busy->setFont(metrics.bodyFont());
        QPalette bp = p;
        bp.setColor(QPalette::WindowText, cert::ui::dimTextColor(m_dark));
        m_busy->setPalette(bp);
    }
    if (m_hint) {
        m_hint->setFont(metrics.smallFont());
        QPalette hp = p;
        hp.setColor(QPalette::WindowText, cert::ui::dimTextColor(m_dark));
        m_hint->setPalette(hp);
    }
    if (m_back) {
        QPalette bp = m_back->palette();
        bp.setColor(QPalette::ButtonText, QColor("#0288D1"));
        m_back->setPalette(bp);
        m_back->setFont(metrics.smallFont());
    }
    if (m_drill_bar) {
        m_drill_bar->layout()->setContentsMargins(
            0, metrics.i(6), 0, metrics.i(6));
    }
    if (m_breadcrumb) {
        m_breadcrumb->setFont(metrics.smallFont());
        QPalette cp = m_breadcrumb->palette();
        cp.setColor(QPalette::WindowText, cert::ui::dimTextColor(m_dark));
        m_breadcrumb->setPalette(cp);
    }
    if (m_text_btn) {
        QPalette tp = m_text_btn->palette();
        tp.setColor(QPalette::ButtonText, QColor("#0288D1"));
        m_text_btn->setPalette(tp);
        m_text_btn->setFont(metrics.smallFont());
    }
    if (m_main_page) {
        const int margin = metrics.i(14);
        m_main_page->layout()->setContentsMargins(
            margin, 0, margin, margin);
    }
    if (m_status_page) {
        m_status_page->layout()->setContentsMargins(
            metrics.i(16), metrics.i(16), metrics.i(16), metrics.i(16));
    }
}

void CertViewer::updateDPR(qreal dpr)
{
    m_dpr = dpr > 0 ? dpr : 1.0;
    applyTheme();
    applyResponsiveLayout();
}

void CertViewer::updateTheme(int theme)
{
    m_dark = theme == 1;
    applyTheme();
}

void CertViewer::onCopyTriggered()
{
    // The host binds Ctrl+C on PreviewFrame; a focused password field must not
    // leak its contents into the clipboard.
    QWidget *focus = QApplication::focusWidget();
    if (m_pass && m_pass->isVisible() && focus && m_pass->isAncestorOf(focus)) {
        return;
    }
    if (!m_bundle || m_selected_node < 0) {
        return;
    }
    // The summary card stays bound to the leaf, so the leaf text may describe a
    // different certificate than the one on screen: copy the selected node.
    const QString text
        = m_summary ? m_summary->copyText(m_selected_node) : QString();
    if (text.isEmpty()) {
        return;
    }
    QApplication::clipboard()->setText(text);
    emit sigCommand(VCT_ShowToastMsg,
                    QStringLiteral("Copied certificate summary"));
}

void CertViewer::loadFileInfo()
{
    if (m_info_sent) {
        return;
    }
    if (!m_bundle || m_bundle->nodes.isEmpty()) {
        return;
    }
    const int leaf = m_list ? m_list->currentLeafId() : 0;
    if (leaf < 0 || leaf >= m_bundle->nodes.size()) {
        return;
    }
    const auto &info = m_bundle->nodes.at(leaf).info;
    QVector<QPair<QString, QString>> props;
    props.append({QStringLiteral("Subject CN"), info.subjectShort});
    props.append({QStringLiteral("Issuer CN"), info.issuerShort});
    props.append({QStringLiteral("Not after"),
                  info.notAfter.toString("yyyy-MM-dd HH:mm")});
    if (!info.sha256.isEmpty()) {
        props.append({QStringLiteral("SHA-256"), info.sha256});
    }
    if (!info.serial.isEmpty()) {
        props.append({QStringLiteral("Serial"), info.serial});
    }
    if (!m_bundle->keys.isEmpty()) {
        const auto &key = m_bundle->keys.first();
        props.append({QStringLiteral("Private key"), key.matchText()});
    }
    m_info_sent = true;
    emit sigCommand(VCT_AppendProperty, QVariant::fromValue(props));
}
