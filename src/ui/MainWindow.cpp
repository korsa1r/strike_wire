#include "MainWindow.h"
#include "CaptureToolbar.h"
#include "StreamsToolbar.h"
#include "RulesToolbar.h"
#include "EditorToolbar.h"
#include "ConsoleToolbar.h"
#include "StatsToolbar.h"
#include "StatsPanel.h"
#include "keyscan/EtwProcessTracker.h"
#include "PacketDetailPanel.h"
#include "SearchBar.h"
#include "PacketTimelineWidget.h"
#include "ProtocolTreeWidget.h"
#include "ConsolePanel.h"
#include "PacketEditorWidget.h"
#include "RulesPanel.h"
#include "CaInstallDialog.h"
#include "ExportDialog.h"
#include "ImportDialog.h"
#include "ShortcutToast.h"
#include "SettingsDialog.h"
#include "FilterManagerDialog.h"
#include "StreamPanel.h"
#include "pcap/PcapFile.h"
#include "parsers/ParserChain.h"
#include "tls/TlsMitmController.h"
#include "tls/CertificateAuthority.h"
#include "settings/AppSettings.h"
#include "session/SessionManager.h"

#include <QSplitter>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QToolBar>
#include <QMenuBar>
#include <QMenu>
#include <QFile>
#include <QFileDialog>
#include <QMessageBox>
#include <QMetaObject>
#include <QApplication>
#include <QCoreApplication>
#include <QDateTime>
#include <QtConcurrent>
#include <QScrollBar>
#include <QScrollArea>
#include <QSet>
#include <QInputDialog>
#include <QShortcut>
#include <QStatusBar>
#include <QTableWidget>
#include <QPainter>
#include <QHeaderView>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "filter/CaptureFilter.h"
#include "log/Logger.h"

#include <algorithm>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    m_packetStore = new PacketStore;
    m_packetStore->setMaxPackets(AppSettings::instance().maxPackets);
    setupUi();

    m_captureThread = new QThread(this);
    m_captureEngine = new CaptureEngine;
    m_packetEditor->setCaptureEngine(m_captureEngine);
    m_captureEngine->moveToThread(m_captureThread);

    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(100);

    m_reassemblyTimer = new QTimer(this);
    m_reassemblyTimer->setInterval(200);
    connect(m_reassemblyTimer, &QTimer::timeout, this, [this] {
        int endIdx = m_packetStore->count();
        if (m_reassemblyPendingStart >= endIdx) return;
        auto batch = m_packetStore->readRange(m_reassemblyPendingStart, endIdx);
        for (int i = 0; i < static_cast<int>(batch.size()); ++i) {
            const auto &pkt = batch[i];
            if (pkt) m_tracker.processPacket(m_reassemblyPendingStart + i, *pkt);
        }
        m_reassemblyPendingStart = endIdx;
    });

    m_tlsMitm = new TlsMitmController(this);

    m_captureEngine->setPacketCounter(&m_packetCounter);
    m_tlsMitm->setPacketCounter(&m_packetCounter);
    m_tlsMitm->setProcessResolver(m_captureEngine->processResolver());

    m_etwTracker = new EtwProcessTracker(this);
    m_captureEngine->setEtwTracker(m_etwTracker);
    m_etwTracker->start();

    setupConnections();
    m_captureThread->start();
}

MainWindow::~MainWindow() {
    shutdownCapture();
    delete m_packetStore;
}

void MainWindow::shutdownCapture() {
    if (!m_captureThread) return;

    Logger::instance().info("StrikeWire shutting down");
    Logger::instance().flush();

    if (m_etwTracker) {
        m_etwTracker->stopTracing();
        m_etwTracker->wait(Limits::kThreadShutdownMs);
    }

    if (m_tlsMitm && m_tlsMitm->isActive())
        m_tlsMitm->stop();

    m_refreshTimer->stop();

    if (m_captureEngine)
        m_captureEngine->stopCapture();

    m_captureThread->quit();
    if (!m_captureThread->wait(Limits::kThreadShutdownMs)) {
        m_captureThread->terminate();
        m_captureThread->wait();
    }

    m_captureEngine = nullptr;
    m_captureThread = nullptr;
}

void MainWindow::closeEvent(QCloseEvent *event) {
    hide();
    shutdownCapture();
    event->accept();
    QApplication::quit();
}

void MainWindow::setupUi() {
    setWindowTitle("StrikeWire");

    auto *fileMenu = menuBar()->addMenu("&File");

    fileMenu->addAction("&Import...", this, &MainWindow::onImportDialog,
                        QKeySequence::Open);
    fileMenu->addAction("&Export...", this, &MainWindow::onExportDialog);
    fileMenu->addSeparator();
    fileMenu->addAction("&Clear Session", this, &MainWindow::onClearSession);
    fileMenu->addAction("Load &Recent Session", this, &MainWindow::onLoadRecentSession);
    fileMenu->addSeparator();
    fileMenu->addAction("&Settings...", this, &MainWindow::onOpenSettings,
                        QKeySequence(Qt::CTRL | Qt::Key_Comma));
    fileMenu->addSeparator();
    fileMenu->addAction("&Quit", this, [this] { close(); },
                        QKeySequence(Qt::CTRL | Qt::Key_Q));

    auto *tlsMenu = menuBar()->addMenu("&TLS");
    tlsMenu->addAction("&Install CA Certificate...", this, &MainWindow::onInstallCa);
    tlsMenu->addAction("&Remove CA Certificate...", this, &MainWindow::onRemoveCa);

    auto *helpMenu = menuBar()->addMenu("&Help");
    helpMenu->addAction("&Keyboard Shortcuts", this, &MainWindow::onShowShortcuts,
                        QKeySequence(Qt::CTRL | Qt::Key_Slash));
    helpMenu->addSeparator();
    helpMenu->addAction("&About", this, &MainWindow::onShowAbout);

    m_captureToolbar = new CaptureToolbar(this);
    m_streamsToolbar = new StreamsToolbar(this);
    m_streamsToolbar->setVisible(false);
    m_rulesToolbar = new RulesToolbar(this);
    m_rulesToolbar->setVisible(false);
    m_editorToolbar = new EditorToolbar(this);
    m_editorToolbar->setVisible(false);
    m_consoleToolbar = new ConsoleToolbar(this);
    m_consoleToolbar->setVisible(false);
    m_statsToolbar = new StatsToolbar(this);
    m_statsToolbar->setVisible(false);
    m_timeline = new PacketTimelineWidget(m_packetStore, this);
    m_detailPanel = new PacketDetailPanel;
    m_packetEditor = new PacketEditorWidget;

    m_detailPanel->protocolTree()->setStreamInfoResolver(
        [this](int storeIndex, const Packet &) -> StreamInfo {
            StreamInfo info;
            ConversationId convId = m_tracker.conversationForPacket(storeIndex);
            if (convId.index < 0) return info;

            switch (convId.protocol) {
            case ConvProto::Tcp: {
                info.protoName = QStringLiteral("TCP");
                auto *s = m_tracker.tcp().streamAt(convId.index);
                if (!s) return info;
                info.streamIndex = convId.index;
                info.endpointA = QString("%1:%2").arg(s->clientIp).arg(s->clientPort);
                info.endpointB = QString("%1:%2").arg(s->serverIp).arg(s->serverPort);
                info.totalPackets = static_cast<int>(s->packetIndices.size());
                for (int si : s->packetIndices) {
                    auto p = m_packetStore->packetAt(si);
                    if (p) info.packets.append({si, p->index, p->protocol});
                }
                break;
            }
            case ConvProto::Udp: {
                info.protoName = QStringLiteral("UDP");
                auto *s = m_tracker.udp().streamAt(convId.index);
                if (!s) return info;
                info.streamIndex = convId.index;
                info.endpointA = QString("%1:%2").arg(s->clientIp).arg(s->clientPort);
                info.endpointB = QString("%1:%2").arg(s->serverIp).arg(s->serverPort);
                info.totalPackets = static_cast<int>(s->packetIndices.size());
                for (int si : s->packetIndices) {
                    auto p = m_packetStore->packetAt(si);
                    if (p) info.packets.append({si, p->index, p->protocol});
                }
                break;
            }
            case ConvProto::Icmp: {
                info.protoName = QStringLiteral("ICMP");
                auto *c = m_tracker.icmp().conversationAt(convId.index);
                if (!c) return info;
                info.streamIndex = convId.index;
                info.endpointA = c->ipA;
                info.endpointB = c->ipB;
                info.totalPackets = static_cast<int>(c->packetIndices.size());
                for (int si : c->packetIndices) {
                    auto p = m_packetStore->packetAt(si);
                    if (p) info.packets.append({si, p->index, p->protocol});
                }
                break;
            }
            case ConvProto::Ip: {
                info.protoName = QStringLiteral("IP");
                auto *c = m_tracker.ip().conversationAt(convId.index);
                if (!c) return info;
                info.streamIndex = convId.index;
                info.endpointA = c->ipA;
                info.endpointB = c->ipB;
                info.totalPackets = static_cast<int>(c->packetIndices.size());
                for (int si : c->packetIndices) {
                    auto p = m_packetStore->packetAt(si);
                    if (p) info.packets.append({si, p->index, p->protocol});
                }
                break;
            }
            }
            return info;
        });

    auto *mainSplitter = new QSplitter(Qt::Vertical);
    mainSplitter->addWidget(m_timeline);
    mainSplitter->addWidget(m_detailPanel);
    mainSplitter->setStretchFactor(0, 2);
    mainSplitter->setStretchFactor(1, 1);

    m_searchBar = new SearchBar;

    m_packetsContainer = new QWidget;
    m_packetsLayout = new QVBoxLayout(m_packetsContainer);
    m_packetsLayout->setContentsMargins(0, 0, 0, 0);
    m_packetsLayout->setSpacing(0);
    m_packetsLayout->addWidget(m_searchBar);
    m_packetsLayout->addWidget(mainSplitter);

    m_streamPanel = new StreamPanel(&m_tracker, this);
    m_rulesPanel = new RulesPanel;

    m_tabBar = new QTabBar;
    m_tabBar->setExpanding(false);
    m_tabBar->setMovable(true);
    m_tabBar->setDrawBase(false);
    m_tabBar->setIconSize(QSize(18, 18));

    m_tabStack = new QStackedWidget;

    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-packets.svg")), "");
    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-editor.svg")), "");
    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-streams.svg")), "");
    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-rules.svg")), "");
    m_statsPanel = new StatsPanel(m_packetStore, this);
    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-stats.svg")), "");
    m_consolePanel = new ConsolePanel;
    m_tabBar->addTab(QIcon(QStringLiteral(":/icons/tab-console.svg")), "");
    m_tabBar->setTabToolTip(0, "Capture");
    m_tabBar->setTabToolTip(1, "Editor");
    m_tabBar->setTabToolTip(2, "Streams");
    m_tabBar->setTabToolTip(3, "Rules");
    m_tabBar->setTabToolTip(4, "Stats");
    m_tabBar->setTabToolTip(5, "Console");

    for (int i = 0; i < 6; ++i)
        m_tabBar->setTabData(i, i);

    m_tabStack->addWidget(m_packetsContainer);
    m_tabStack->addWidget(m_packetEditor);
    m_tabStack->addWidget(m_streamPanel);
    m_tabStack->addWidget(m_rulesPanel);
    m_tabStack->addWidget(m_statsPanel);
    m_tabStack->addWidget(m_consolePanel);

    restoreTabOrder();

    auto *centralWidget = new QWidget(this);
    auto *centralLayout = new QVBoxLayout(centralWidget);
    centralLayout->setContentsMargins(0, 0, 0, 0);
    centralLayout->setSpacing(0);
    centralLayout->addWidget(m_tabBar);
    centralLayout->addWidget(m_captureToolbar);
    centralLayout->addWidget(m_editorToolbar);
    centralLayout->addWidget(m_streamsToolbar);
    centralLayout->addWidget(m_rulesToolbar);
    centralLayout->addWidget(m_consoleToolbar);
    centralLayout->addWidget(m_statsToolbar);
    centralLayout->addWidget(m_tabStack, 1);

    setCentralWidget(centralWidget);

    m_statusMessageLabel = new QLabel("Ready");
    statusBar()->addWidget(m_statusMessageLabel, 1);
    connect(&Logger::instance(), &Logger::entryLogged, this, [this](LogEntry entry) {
        m_statusMessageLabel->setText(entry.message);
    }, Qt::QueuedConnection);
    statusBar()->addPermanentWidget(m_captureToolbar->interceptQueueLabel());

}

void MainWindow::setupConnections() {
    connect(m_captureToolbar, &CaptureToolbar::startClicked, this, &MainWindow::onStartCapture);
    connect(m_captureToolbar, &CaptureToolbar::stopClicked,  this, &MainWindow::onStopCapture);
    connect(m_captureToolbar, &CaptureToolbar::pauseClicked, this, &MainWindow::onPauseCapture);
    connect(m_captureToolbar->goFirstBtn(), &QToolButton::clicked, m_timeline, &PacketTimelineWidget::scrollToFirst);
    connect(m_captureToolbar->goLastBtn(),  &QToolButton::clicked, m_timeline, &PacketTimelineWidget::scrollToLast);
    connect(m_captureToolbar, &CaptureToolbar::filterClicked, this, &MainWindow::onFilterManagerOpen);

    connect(m_captureToolbar->autoScrollBtn(), &QToolButton::toggled, this, [this](bool checked) {
        m_timeline->setAutoScroll(checked);
    });
    connect(m_timeline, &PacketTimelineWidget::autoScrollChanged, this, [this](bool on) {
        m_captureToolbar->autoScrollBtn()->setChecked(on);
    });

    connect(m_captureToolbar, &CaptureToolbar::searchClicked, this, [this] {
        m_searchBar->setVisible(!m_searchBar->isVisible());
        if (m_searchBar->isVisible())
            m_searchBar->searchEdit()->setFocus();
    });

    auto *searchShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_F), this);
    connect(searchShortcut, &QShortcut::activated, this, [this] {
        m_searchBar->setVisible(true);
        m_searchBar->searchEdit()->setFocus();
        m_searchBar->searchEdit()->selectAll();
    });

    connect(m_searchBar, &SearchBar::searchTextChanged, this, &MainWindow::onSearchTextChanged);
    connect(m_searchBar, &SearchBar::searchNext, this, &MainWindow::onSearchNext);
    connect(m_searchBar, &SearchBar::searchPrev, this, &MainWindow::onSearchPrev);
    connect(m_searchBar, &SearchBar::closed, this, &MainWindow::onSearchClose);

    m_searchWatcher = new QFutureWatcher<QVector<int>>(this);
    connect(m_searchWatcher, &QFutureWatcher<QVector<int>>::finished, this, [this] {
        m_searchResults = m_searchWatcher->result();
        m_timeline->setSearchHighlight(m_searchResults);
        if (m_searchResults.isEmpty()) {
            m_searchBar->setResultCount(-1, 0);
        } else {
            m_searchCurrentIdx = 0;
            m_searchBar->setResultCount(0, m_searchResults.size());
            m_timeline->scrollToStoreIndex(m_searchResults[0]);
        }
    });

    connect(m_packetEditor, &PacketEditorWidget::packetApplied,
            this, &MainWindow::onPacketApplied);

    connect(m_captureEngine, &CaptureEngine::packetsBatch,
            this, &MainWindow::onPacketsBatch);
    connect(m_captureEngine, &CaptureEngine::captureError,
            this, &MainWindow::onCaptureError);
    connect(m_captureEngine, &CaptureEngine::processResolved,
            this, &MainWindow::onProcessResolved);

    connect(m_timeline, &PacketTimelineWidget::packetSelected,
            this, &MainWindow::onTimelinePacketSelected);
    connect(m_timeline, &PacketTimelineWidget::followStreamRequested,
            this, &MainWindow::onFollowStream);

    connect(m_timeline, &PacketTimelineWidget::packetSelected,
            this, [this](std::shared_ptr<Packet> pkt) {
        bool hasPkt = pkt != nullptr;
        m_captureToolbar->setPacketSelected(hasPkt, hasPkt);
        m_captureToolbar->setInterceptSelectionEnabled(
            m_timeline->isInterceptedSelected());
    });

    connect(m_captureToolbar, &CaptureToolbar::followStreamClicked, this, [this] {
        int idx = m_timeline->selectedStoreIndex();
        if (idx >= 0) onFollowStream(idx);
    });
    connect(m_captureToolbar, &CaptureToolbar::replayClicked, this, [this] {
        int idx = m_timeline->selectedStoreIndex();
        if (idx >= 0) onReplayPacket(idx);
    });
    connect(m_captureToolbar, &CaptureToolbar::editClicked, this, [this] {
        int idx = m_timeline->selectedStoreIndex();
        if (idx >= 0) onEditPacket(idx);
    });
    connect(m_captureToolbar, &CaptureToolbar::replayNClicked, this, [this] {
        int idx = m_timeline->selectedStoreIndex();
        if (idx < 0) return;
        bool ok;
        int count = QInputDialog::getInt(this, "Replay N Times",
            "Number of times to replay:", 10, 1, 10000, 1, &ok);
        if (ok) onReplayNTimes(idx, count);
    });
    connect(m_timeline, &PacketTimelineWidget::replayRequested,
            this, &MainWindow::onReplayPacket);
    connect(m_timeline, &PacketTimelineWidget::editReplayRequested,
            this, &MainWindow::onEditPacket);
    connect(m_timeline, &PacketTimelineWidget::replayNTimesRequested,
            this, &MainWindow::onReplayNTimes);

    connect(m_timeline, &PacketTimelineWidget::editPacketRequested,
            this, [this](std::shared_ptr<Packet> pkt) {
        if (m_packetEditor->loadPacketWithPrompt(pkt, 0, 0))
            m_tabBar->setCurrentIndex(1);
    });

    connect(m_detailPanel->protocolTree(), &ProtocolTreeWidget::fieldEdited,
            this, &MainWindow::onFieldEdited);
    connect(m_detailPanel, &PacketDetailPanel::editFieldRequested,
            this, &MainWindow::onEditFieldRequested);
    connect(m_detailPanel->protocolTree(), &ProtocolTreeWidget::linkNavigateRequested,
            this, [this](int storeIndex) {
        m_timeline->scrollToStoreIndex(storeIndex);
    });

    connect(m_captureThread, &QThread::finished,
            m_captureEngine, &QObject::deleteLater);

    connect(m_refreshTimer, &QTimer::timeout,
            this, &MainWindow::onRefreshTimer);

    connect(m_tabBar, &QTabBar::currentChanged, this, &MainWindow::onMainTabChanged);
    connect(m_tabBar, &QTabBar::tabMoved, this, [this](int from, int to) {
        QWidget *w = m_tabStack->widget(from);
        m_tabStack->removeWidget(w);
        m_tabStack->insertWidget(to, w);
        saveTabOrder();
    });

    connect(m_captureToolbar, &CaptureToolbar::modeChanged, this, [this](int index) {
        bool isIntercept = (index == 1);
        m_captureEngine->setSniffMode(!isIntercept);
        m_captureToolbar->setInterceptControlsEnabled(isIntercept);
        if (isIntercept) {
            onInterceptToggled(true);
        } else {
            onInterceptToggled(false);
        }
    });

    connect(m_captureEngine, &CaptureEngine::interceptQueueChanged,
            this, [this](int count) {
        m_captureToolbar->setInterceptQueueCount(count);
    });
    connect(m_captureEngine, &CaptureEngine::packetIntercepted,
            this, [this](std::shared_ptr<Packet>) {
    });

    connect(m_captureToolbar, &CaptureToolbar::forwardClicked,
            this, &MainWindow::onInterceptForward);
    connect(m_captureToolbar, &CaptureToolbar::dropClicked,
            this, &MainWindow::onInterceptDrop);
    connect(m_captureToolbar, &CaptureToolbar::forwardAllClicked,
            this, &MainWindow::forwardAllIntercepted);
    connect(m_captureToolbar, &CaptureToolbar::dropAllClicked,
            this, &MainWindow::dropAllIntercepted);
    auto *fwdShortcut = new QShortcut(Qt::Key_F, this);
    connect(fwdShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->modeCombo()->currentIndex() == 1 &&
            m_timeline->isInterceptedSelected())
            onInterceptForward();
    });
    auto *dropShortcut = new QShortcut(Qt::Key_D, this);
    connect(dropShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->modeCombo()->currentIndex() == 1 &&
            m_timeline->isInterceptedSelected())
            onInterceptDrop();
    });
    auto *fwdAllShortcut = new QShortcut(Qt::SHIFT | Qt::Key_F, this);
    connect(fwdAllShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->modeCombo()->currentIndex() == 1)
            forwardAllIntercepted();
    });
    auto *dropAllShortcut = new QShortcut(Qt::SHIFT | Qt::Key_D, this);
    connect(dropAllShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->modeCombo()->currentIndex() == 1)
            dropAllIntercepted();
    });

    connect(m_captureToolbar->tlsMitmBtn(), &QToolButton::toggled,
            this, &MainWindow::onTlsToggled);
    connect(m_tlsMitm, &TlsMitmController::syntheticPacketsBatch,
            this, [this](std::vector<std::shared_ptr<Packet>> packets) {
        onPacketsBatch(std::move(packets));
    });
    connect(m_tlsMitm, &TlsMitmController::tlsError,
            this, [this](const QString &err) {
        Logger::instance().error("TLS: " + err);
        statusBar()->showMessage("TLS: " + err, 5000);
    });
    connect(m_tlsMitm, &TlsMitmController::connectionCountChanged,
            this, [this](int count) {
        m_captureToolbar->setTlsConnectionCount(count);
    });
    connect(m_tlsMitm, &TlsMitmController::tlsConnectionMapped,
            this, [this](uint16_t clientPort, int connId) {
        if (m_captureEngine)
            m_captureEngine->setTlsPortMapping(clientPort, connId);
    });
    connect(m_tlsMitm, &TlsMitmController::tlsConnectionUnmapped,
            this, [this](uint16_t clientPort) {
        if (m_captureEngine)
            m_captureEngine->removeTlsPortMapping(clientPort);
    });
    connect(m_tlsMitm, &TlsMitmController::activeChanged,
            this, [this](bool active) {
        m_captureToolbar->tlsMitmBtn()->setChecked(active);
        if (!active) m_captureToolbar->setTlsConnectionCount(0);
    });

    connect(m_tlsMitm, &TlsMitmController::dataIntercepted,
            this, [this](int connectionId, const QByteArray &data,
                         bool fromClient, const QString &hostname,
                         int entryId) {
        Q_UNUSED(data); Q_UNUSED(fromClient); Q_UNUSED(hostname);
        m_tlsInterceptConnId = connectionId;
        m_tlsInterceptEntryId = entryId;
        m_tlsInterceptQueueCount.fetch_add(1);

        int ceCount = m_captureEngine ? m_captureEngine->interceptQueueSize() : 0;
        int total = ceCount + m_tlsInterceptQueueCount.load();
        m_captureToolbar->setInterceptQueueCount(total);
    });

    connect(m_streamsToolbar, &StreamsToolbar::searchClicked, m_streamPanel, &StreamPanel::showSearchBar);

    connect(m_rulesToolbar, &RulesToolbar::addClicked,      m_rulesPanel, &RulesPanel::onAdd);
    connect(m_rulesToolbar, &RulesToolbar::removeClicked,   m_rulesPanel, &RulesPanel::onRemove);
    connect(m_rulesToolbar, &RulesToolbar::editClicked,     m_rulesPanel, &RulesPanel::onEdit);
    connect(m_rulesToolbar, &RulesToolbar::moveUpClicked,   m_rulesPanel, &RulesPanel::onMoveUp);
    connect(m_rulesToolbar, &RulesToolbar::moveDownClicked, m_rulesPanel, &RulesPanel::onMoveDown);

    connect(m_editorToolbar, &EditorToolbar::undoClicked,      m_packetEditor, &PacketEditorWidget::editorUndo);
    connect(m_editorToolbar, &EditorToolbar::redoClicked,      m_packetEditor, &PacketEditorWidget::editorRedo);
    connect(m_editorToolbar, &EditorToolbar::cutClicked,       m_packetEditor, &PacketEditorWidget::editorCut);
    connect(m_editorToolbar, &EditorToolbar::copyClicked,      m_packetEditor, &PacketEditorWidget::editorCopy);
    connect(m_editorToolbar, &EditorToolbar::pasteClicked,     m_packetEditor, &PacketEditorWidget::editorPaste);
    connect(m_editorToolbar, &EditorToolbar::selectAllClicked, m_packetEditor, &PacketEditorWidget::editorSelectAll);
    connect(m_editorToolbar, &EditorToolbar::renameClicked,    m_packetEditor, &PacketEditorWidget::renameCurrent);
    connect(m_editorToolbar, &EditorToolbar::closeClicked,     m_packetEditor, &PacketEditorWidget::closeCurrent);
    connect(m_editorToolbar, &EditorToolbar::deleteClicked,    m_packetEditor, &PacketEditorWidget::deleteCurrent);
    connect(m_editorToolbar, &EditorToolbar::newClicked, this, [this] {
        m_packetEditor->newPacket();
        m_tabBar->setCurrentIndex(1);
    });
    connect(m_editorToolbar, &EditorToolbar::sendClicked,  m_packetEditor, &PacketEditorWidget::sendFromToolbar);
    connect(m_editorToolbar, &EditorToolbar::fwdQueueClicked, this, [this] {
        if (!m_packetEditor->isCurrentQueued()) return;
        m_packetEditor->forwardQueuedPacket();
        m_timeline->update();
        m_captureToolbar->setInterceptSelectionEnabled(
            m_timeline->isInterceptedSelected());
    });

    connect(m_packetEditor, &PacketEditorWidget::toolbarStateChanged,
            m_editorToolbar, &EditorToolbar::updateState);

    connect(m_consoleToolbar, &ConsoleToolbar::filterLevelChanged,
            m_consolePanel, &ConsolePanel::setFilterLevel);
    connect(m_consoleToolbar, &ConsoleToolbar::autoScrollToggled,
            m_consolePanel, &ConsolePanel::setAutoScroll);

    connect(m_statsToolbar, &StatsToolbar::resetClicked,
            m_statsPanel, &StatsPanel::reset);
    connect(m_statsToolbar, &StatsToolbar::intervalChanged,
            m_statsPanel, &StatsPanel::setTimeBucketSeconds);

    m_toast = new ShortcutToast(this);

    auto *startShortcut = new QShortcut(Qt::Key_F5, this);
    connect(startShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->startBtn()->isEnabled()) {
            onStartCapture();
            m_toast->show("Capture Started");
        }
    });

    auto *stopShortcut = new QShortcut(Qt::SHIFT | Qt::Key_F5, this);
    connect(stopShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->stopBtn()->isEnabled()) {
            onStopCapture();
            m_toast->show("Capture Stopped");
        }
    });

    auto *pauseShortcut = new QShortcut(Qt::Key_F6, this);
    connect(pauseShortcut, &QShortcut::activated, this, [this] {
        if (m_captureToolbar->pauseBtn()->isEnabled()) {
            bool wasPaused = m_captureEngine && m_captureEngine->isPaused();
            onPauseCapture();
            m_toast->show(wasPaused ? "Capture Resumed" : "Capture Paused");
        }
    });

    auto *clearShortcut = new QShortcut(Qt::Key_F8, this);
    connect(clearShortcut, &QShortcut::activated, this, [this] {
        onClearPackets();
        m_toast->show("Packets Cleared");
    });

    auto *interceptShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_I), this);
    connect(interceptShortcut, &QShortcut::activated, this, [this] {
        int cur = m_captureToolbar->modeCombo()->currentIndex();
        m_captureToolbar->modeCombo()->setCurrentIndex(cur == 0 ? 1 : 0);
        m_toast->show(cur == 0 ? "Intercept Mode" : "Sniff Mode");
    });

    auto *tlsShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_T), this);
    connect(tlsShortcut, &QShortcut::activated, this, [this] {
        m_captureToolbar->tlsMitmBtn()->toggle();
        m_toast->show(m_captureToolbar->tlsMitmBtn()->isChecked() ? "TLS Interception On" : "TLS Interception Off");
    });

    m_rulesPanel->setRulesEngine(&m_captureEngine->rulesEngine());
}

void MainWindow::onStartCapture() {
    QString captureFilter = buildCombinedFilter(FilterType::Capture);
    if (!m_captureEngine->setCaptureFilter(captureFilter)) {
        Logger::instance().warn("Invalid capture filter: " + m_captureEngine->captureFilterError());
        QMessageBox::warning(this, "Invalid Capture Filter",
                             m_captureEngine->captureFilterError());
        return;
    }

    Logger::instance().info("Capture started (filter: " + (captureFilter.isEmpty() ? "none" : captureFilter) + ")");
    m_captureToolbar->setCaptureState(true, false);
    m_lastRefreshCount = m_packetStore->count();
    m_refreshTimer->start();
    m_reassemblyTimer->start();
    QMetaObject::invokeMethod(m_captureEngine, "startCapture", Qt::QueuedConnection);
}

void MainWindow::onStopCapture() {
    if (m_captureEngine)
        m_captureEngine->stopCapture();
    m_refreshTimer->stop();
    m_reassemblyTimer->stop();

    {
        int endIdx = m_packetStore->count();
        auto batch = m_packetStore->readRange(m_reassemblyPendingStart, endIdx);
        for (int i = 0; i < static_cast<int>(batch.size()); ++i) {
            const auto &pkt = batch[i];
            if (pkt) m_tracker.processPacket(m_reassemblyPendingStart + i, *pkt);
        }
        m_reassemblyPendingStart = endIdx;
    }

    onRefreshTimer();

    m_captureToolbar->setCaptureState(false, false);
    Logger::instance().info(QString("Capture stopped (%1 packets)").arg(m_packetStore->count()));
}

void MainWindow::onPauseCapture() {
    if (!m_captureEngine) return;
    bool wasPaused = m_captureEngine->isPaused();
    m_captureEngine->setPaused(!wasPaused);

    if (wasPaused) {
        m_captureToolbar->setCaptureState(true, false);
        m_refreshTimer->start();
        Logger::instance().info("Capture resumed");
    } else {
        m_captureToolbar->setCaptureState(true, true);
        m_refreshTimer->stop();
        onRefreshTimer();
        Logger::instance().info("Capture paused");
    }
}

void MainWindow::onClearPackets() {
    Logger::instance().info("Packets cleared");
    m_packetStore->clear();
    m_tracker.clear();

    m_reassemblyPendingStart = 0;
    m_timeline->clear();
    m_streamPanel->clear();
    m_detailPanel->clear();
    m_searchResults.clear();
    m_searchCurrentIdx = -1;
    m_searchBar->clearResults();
    m_statsPanel->reset();
}

void MainWindow::onPacketsBatch(std::vector<std::shared_ptr<Packet>> packets) {
    m_packetStore->appendBatch(std::move(packets));
}

void MainWindow::onRefreshTimer() {
    int count = m_packetStore->count();
    if (count == m_lastRefreshCount)
        return;
    m_timeline->refresh();
    m_lastRefreshCount = count;
}

void MainWindow::onProcessResolved(int packetIndex, uint32_t pid, const QString &name) {
    auto pkt = m_packetStore->packetAt(packetIndex);
    if (pkt) {
        pkt->pid = pid;
        pkt->processName = name;
    }
}

void MainWindow::onTimelinePacketSelected(std::shared_ptr<Packet> pkt) {
    if (!pkt) return;
    int storeIdx = m_timeline->selectedStoreIndex();
    m_detailPanel->displayPacket(pkt, storeIdx);
}

void MainWindow::onCaptureError(const QString &error) {
    Logger::instance().error("Capture error: " + error);
    m_refreshTimer->stop();
    m_captureToolbar->setCaptureState(false, false);
    QMessageBox::critical(this, "Capture Error", error);
}

void MainWindow::onFieldEdited(int, int, const QString &) {
    auto pkt = m_timeline->selectedPacket();
    if (pkt)
        m_detailPanel->displayPacket(pkt);
}

void MainWindow::onPacketApplied(std::shared_ptr<Packet> packet) {
    m_detailPanel->displayPacket(packet);
    m_timeline->refresh();
}

void MainWindow::onEditFieldRequested(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx) {
    if (m_packetEditor->loadPacketWithPrompt(packet, layerIdx, fieldIdx))
        m_tabBar->setCurrentIndex(1);
}

void MainWindow::onOpenSettings() {
    auto *dlg = new SettingsDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);

    connect(&AppSettings::instance(), &AppSettings::settingsChanged,
            this, [this] {
        Logger::instance().info("Settings saved");
        auto &s = AppSettings::instance();

        qApp->setStyleSheet(AppSettings::generateStylesheet(
            static_cast<int>(s.theme), s.accentColor));

        m_refreshTimer->setInterval(s.uiRefreshIntervalMs);
        m_reassemblyTimer->setInterval(s.reassemblyIntervalMs);
        m_packetStore->setMaxPackets(s.maxPackets);
        m_captureToolbar->setIconSize(QSize(s.toolbarIconSize, s.toolbarIconSize));
        statusBar()->setVisible(s.showStatusBar);
        menuBar()->setVisible(s.showMenuBar);

        if (m_tlsMitm && m_tlsMitm->isActive()) {
            m_tlsMitm->stop();
            m_tlsMitm->start();
            if (m_captureToolbar->modeCombo()->currentIndex() == 1)
                m_tlsMitm->setInterceptMode(true);
        }
    });

    dlg->show();
}

void MainWindow::doImportPackets(const QString &path) {
    if (m_captureToolbar->stopBtn()->isEnabled())
        onStopCapture();

    std::vector<std::shared_ptr<Packet>> packets;
    QString error;
    if (!PcapFile::readFile(path, packets, error)) {
        Logger::instance().error("PCAP open error: " + error);
        QMessageBox::critical(this, "Open Error", error);
        return;
    }

    if (packets.empty()) {
        Logger::instance().warn("PCAP file contains no packets: " + path);
        QMessageBox::warning(this, "Open Capture",
            "The capture file contains no packets.");
        return;
    }

    onClearPackets();

    ParserChain parser;
    for (auto &pkt : packets) {
        parser.parse(*pkt);
    }

    m_packetStore->appendBatch(std::move(packets));
    int count = m_packetStore->count();
    auto allPkts = m_packetStore->readRange(0, count);
    for (int i = 0; i < static_cast<int>(allPkts.size()); ++i) {
        const auto &pkt = allPkts[i];
        if (pkt) m_tracker.processPacket(i, *pkt);
    }
    m_reassemblyPendingStart = count;

    m_timeline->refresh();
    Logger::instance().info(QString("Imported %1 packets from %2").arg(count).arg(path));
    m_lastSavePath = path;
}

void MainWindow::doExportPackets(const QString &path) {
    auto allPackets = m_packetStore->readRange(0, m_packetStore->count());

    if (allPackets.empty()) {
        Logger::instance().warn("Export attempted with no packets");
        QMessageBox::warning(this, "Export", "No packets to export.");
        return;
    }

    QString error;
    if (!PcapFile::writeClassicPcap(path, allPackets, error)) {
        Logger::instance().error("PCAP save error: " + error);
        QMessageBox::critical(this, "Export Error", error);
        return;
    }

    m_lastSavePath = path;
    Logger::instance().info(QString("Exported %1 packets to %2").arg(allPackets.size()).arg(path));
    statusBar()->showMessage(QString("Exported %1 packets").arg(allPackets.size()), 3000);
}

void MainWindow::onShowShortcuts() {
    auto *dlg = new QDialog(this);
    dlg->setWindowTitle("Keyboard Shortcuts");
    dlg->setMinimumSize(420, 360);
    auto *layout = new QVBoxLayout(dlg);

    auto *table = new QTableWidget(dlg);
    table->setColumnCount(2);
    table->setHorizontalHeaderLabels({"Shortcut", "Action"});
    table->horizontalHeader()->setStretchLastSection(true);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->verticalHeader()->hide();

    struct Entry { const char *key; const char *action; };
    Entry entries[] = {
        {"F5",           "Start Capture"},
        {"Shift+F5",     "Stop Capture"},
        {"F6",           "Pause / Resume Capture"},
        {"F8",           "Clear Packets"},
        {"Ctrl+F",       "Search"},
        {"Ctrl+I",       "Toggle Intercept Mode"},
        {"Ctrl+Shift+T", "Toggle TLS Interception"},
        {"F",            "Forward Intercepted Packet"},
        {"D",            "Drop Intercepted Packet"},
        {"Shift+F",      "Forward All Intercepted"},
        {"Shift+D",      "Drop All Intercepted"},
        {"Ctrl+S",       "Save Session"},
        {"Ctrl+Shift+O", "Load Session"},
        {"Ctrl+O",       "Import Capture File"},
        {"Ctrl+,",       "Open Settings"},
        {"Ctrl+/",       "Show This Dialog"},
        {"Ctrl+Q",       "Quit"},
    };

    int count = static_cast<int>(sizeof(entries) / sizeof(entries[0]));
    table->setRowCount(count);
    for (int i = 0; i < count; ++i) {
        table->setItem(i, 0, new QTableWidgetItem(entries[i].key));
        table->setItem(i, 1, new QTableWidgetItem(entries[i].action));
    }
    table->resizeColumnsToContents();

    layout->addWidget(table);
    auto *closeBtn = new QPushButton("Close", dlg);
    connect(closeBtn, &QPushButton::clicked, dlg, &QDialog::close);
    layout->addWidget(closeBtn, 0, Qt::AlignRight);

    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->show();
}

void MainWindow::onShowAbout() {
    auto colors = AppSettings::currentColors();

    auto *dlg = new QDialog(this);
    dlg->setWindowTitle("About");
    dlg->setFixedSize(320, 320);
    dlg->setAttribute(Qt::WA_DeleteOnClose);

    auto *outerLayout = new QVBoxLayout(dlg);
    outerLayout->setSpacing(10);
    outerLayout->setContentsMargins(24, 20, 24, 20);

    auto *iconLabel = new QLabel;
    iconLabel->setPixmap(QIcon(QStringLiteral(":/icons/app-icon.svg")).pixmap(64, 64));
    iconLabel->setAlignment(Qt::AlignCenter);
    outerLayout->addWidget(iconLabel);

    auto *nameLabel = new QLabel(
        QStringLiteral("<span style='font-size:16pt; font-weight:700; color:%1;'>StrikeWire</span>")
            .arg(colors.text));
    nameLabel->setAlignment(Qt::AlignCenter);
    outerLayout->addWidget(nameLabel);

    auto *versionLabel = new QLabel(
        QStringLiteral("<span style='font-size:10pt; color:%1;'>Version %2</span>")
            .arg(colors.subtext, QCoreApplication::applicationVersion()));
    versionLabel->setAlignment(Qt::AlignCenter);
    outerLayout->addWidget(versionLabel);

    outerLayout->addSpacing(4);

    auto *scrollContent = new QWidget;
    auto *scrollLayout = new QVBoxLayout(scrollContent);
    scrollLayout->setContentsMargins(0, 0, 0, 0);
    scrollLayout->setSpacing(4);

    auto makeSection = [&](const QString &title, const QStringList &entries) {
        auto *btn = new QToolButton(scrollContent);
        btn->setText(title);
        btn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        btn->setArrowType(Qt::RightArrow);
        btn->setCheckable(true);
        btn->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        btn->setStyleSheet(QStringLiteral(
            "QToolButton { text-align: left; padding: 4px 8px; border: 1px solid %1; "
            "border-radius: 4px; color: %2; background: %3; font-weight: 600; }"
            "QToolButton:hover { background: %1; }")
            .arg(colors.surface1, colors.text, colors.surface0));
        scrollLayout->addWidget(btn);

        auto *content = new QLabel(entries.join(QStringLiteral("\n")), scrollContent);
        content->setStyleSheet(QStringLiteral(
            "padding: 4px 20px; color: %1;").arg(colors.subtext));
        content->setVisible(false);
        scrollLayout->addWidget(content);

        QObject::connect(btn, &QToolButton::toggled, scrollContent, [btn, content](bool checked) {
            content->setVisible(checked);
            btn->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
        });
    };

    makeSection(QStringLiteral("Author"), {QStringLiteral("korsa1r")});
    makeSection(QStringLiteral("Contributors"), {QStringLiteral("korsa1r")});
    scrollLayout->addStretch();

    auto *scroll = new QScrollArea;
    scroll->setWidget(scrollContent);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    outerLayout->addWidget(scroll, 1);

    auto *closeBtn = new QPushButton("Close", dlg);
    connect(closeBtn, &QPushButton::clicked, dlg, &QDialog::close);
    outerLayout->addWidget(closeBtn, 0, Qt::AlignCenter);

    dlg->show();
}

void MainWindow::onFollowStream(int storeIndex) {
    ConversationId id = m_tracker.conversationForPacket(storeIndex);
    if (id.index < 0) {
        Logger::instance().warn(QString("No stream found for packet #%1").arg(storeIndex));
        QMessageBox::information(this, "Follow Stream",
                                 "No stream or conversation found for this packet.");
        return;
    }

    Logger::instance().info(QString("Following stream (from packet #%1)").arg(storeIndex));
    auto pkt = m_packetStore->packetAt(storeIndex);
    QString proto = pkt ? pkt->protocol : QString();
    if (m_streamPanel->openStream(id, storeIndex, proto))
        m_tabBar->setCurrentIndex(2);
}

void MainWindow::onMainTabChanged(int index) {
    QWidget *w = m_tabStack->widget(index);

    m_lastValidTab = index;
    m_tabStack->setCurrentIndex(index);

    w = m_tabStack->widget(index);
    m_captureToolbar->setVisible(w == m_packetsContainer);
    m_editorToolbar->setVisible(w == m_packetEditor);
    m_streamsToolbar->setVisible(w == m_streamPanel);
    m_rulesToolbar->setVisible(w == m_rulesPanel);
    m_consoleToolbar->setVisible(w == m_consolePanel);
    m_statsToolbar->setVisible(w == m_statsPanel);
}

void MainWindow::onSearchTextChanged(const QString &text) {
    performSearch(text);
}

void MainWindow::onSearchNext() {
    if (m_searchResults.isEmpty()) return;
    m_searchCurrentIdx = (m_searchCurrentIdx + 1) % m_searchResults.size();
    m_searchBar->setResultCount(m_searchCurrentIdx, m_searchResults.size());
    m_timeline->scrollToStoreIndex(m_searchResults[m_searchCurrentIdx]);
}

void MainWindow::onSearchPrev() {
    if (m_searchResults.isEmpty()) return;
    m_searchCurrentIdx = (m_searchCurrentIdx - 1 + m_searchResults.size()) % m_searchResults.size();
    m_searchBar->setResultCount(m_searchCurrentIdx, m_searchResults.size());
    m_timeline->scrollToStoreIndex(m_searchResults[m_searchCurrentIdx]);
}

void MainWindow::onSearchClose() {
    m_searchResults.clear();
    m_searchCurrentIdx = -1;
    m_timeline->clearSearchHighlight();
}

void MainWindow::performSearch(const QString &text) {
    m_searchResults.clear();
    m_searchCurrentIdx = -1;

    if (text.isEmpty()) {
        m_timeline->clearSearchHighlight();
        m_searchBar->clearResults();
        return;
    }

    const int count = m_packetStore->count();
    PacketStore *store = m_packetStore;

    auto future = QtConcurrent::run([store, text, count]() -> QVector<int> {
        QVector<int> results;

        bool needleIsNumber = false;
        uint16_t needlePort = 0;
        {
            bool ok;
            int val = text.toInt(&ok);
            if (ok && val >= 0 && val <= 65535) {
                needleIsNumber = true;
                needlePort = static_cast<uint16_t>(val);
            }
        }

        const QByteArray needleBytes = text.toLatin1();

        for (int i = 0; i < count; ++i) {
            auto pkt = store->packetAt(i);
            if (!pkt) continue;

            if (pkt->srcIp.contains(text, Qt::CaseInsensitive) ||
                pkt->dstIp.contains(text, Qt::CaseInsensitive) ||
                (needleIsNumber && (pkt->srcPort == needlePort || pkt->dstPort == needlePort)) ||
                pkt->protocol.contains(text, Qt::CaseInsensitive) ||
                pkt->rawData.contains(needleBytes)) {
                results.append(i);
            }
        }

        return results;
    });

    m_searchWatcher->setFuture(future);
}

void MainWindow::onReplayPacket(int storeIndex) {
    if (!m_captureEngine) return;
    auto pkt = m_packetStore->packetAt(storeIndex);
    if (!pkt) return;
    bool ok = m_captureEngine->reinjectPacket(*pkt);
    if (ok)
        Logger::instance().info(QString("Packet #%1 replayed").arg(pkt->index));
    else
        Logger::instance().error(QString("Packet #%1 replay failed").arg(pkt->index));
    statusBar()->showMessage(ok ? "Packet replayed" : "Replay failed", 3000);
}

void MainWindow::onEditPacket(int storeIndex) {
    auto pkt = m_packetStore->packetAt(storeIndex);
    if (!pkt) return;
    if (m_packetEditor->loadPacketWithPrompt(pkt, -1, -1))
        m_tabBar->setCurrentIndex(1);
}

void MainWindow::onReplayNTimes(int storeIndex, int count) {
    if (!m_captureEngine) return;
    auto pkt = m_packetStore->packetAt(storeIndex);
    if (!pkt) return;

    int success = 0;
    for (int i = 0; i < count; ++i) {
        if (m_captureEngine->reinjectPacket(*pkt))
            ++success;
    }
    Logger::instance().info(QString("Replayed packet #%1: %2/%3 succeeded").arg(pkt->index).arg(success).arg(count));
    statusBar()->showMessage(QString("Replayed %1/%2 times").arg(success).arg(count), 3000);
}

void MainWindow::onInterceptToggled(bool enabled) {
    if (!m_captureEngine) return;
    if (enabled) {
        QString expr = buildCombinedFilter(FilterType::Intercept);
        if (!m_captureEngine->setInterceptFilter(expr)) {
            Logger::instance().warn("Intercept filter error: " + m_captureEngine->interceptFilterError());
            m_captureToolbar->modeCombo()->setCurrentIndex(0);
            return;
        }
    }
    Logger::instance().info(enabled ? "Intercept mode enabled" : "Intercept mode disabled");
    m_captureEngine->setInterceptMode(enabled);

    if (m_tlsMitm && m_tlsMitm->isActive())
        m_tlsMitm->setInterceptMode(enabled);

    if (!enabled) {
        m_captureToolbar->setInterceptQueueCount(0);
        m_tlsInterceptConnId = -1;
        m_tlsInterceptQueueCount.store(0);
        m_timeline->update();
    }
}

void MainWindow::onInterceptForward() {
    auto pkt = m_timeline->selectedPacket();
    if (!pkt || !pkt->isIntercepted) return;
    Logger::instance().info("Intercepted packet forwarded");
    if (m_tlsInterceptConnId >= 0 && m_tlsInterceptEntryId >= 0 && m_tlsMitm) {
        m_tlsMitm->forwardTlsIntercepted(m_tlsInterceptConnId, m_tlsInterceptEntryId);
        m_tlsInterceptConnId = -1;
        m_tlsInterceptEntryId = -1;
        m_tlsInterceptQueueCount.store(qMax(0, m_tlsInterceptQueueCount.load() - 1));
    } else if (m_captureEngine) {
        int storeIdx = m_timeline->selectedStoreIndex();
        m_captureEngine->forwardInterceptedByPacket(pkt);
        m_captureEngine->forwardInterceptedByPacket(pkt);
        if (storeIdx >= 0) m_timeline->invalidateDisplayCache(storeIdx);
    }
    m_captureToolbar->setInterceptSelectionEnabled(false);
    m_timeline->invalidateAllDisplayCache();
}

void MainWindow::onInterceptDrop() {
    auto pkt = m_timeline->selectedPacket();
    if (!pkt || !pkt->isIntercepted) return;
    Logger::instance().info("Intercepted packet dropped");
    if (m_tlsInterceptConnId >= 0 && m_tlsInterceptEntryId >= 0 && m_tlsMitm) {
        m_tlsMitm->dropTlsIntercepted(m_tlsInterceptConnId, m_tlsInterceptEntryId);
        m_tlsInterceptConnId = -1;
        m_tlsInterceptEntryId = -1;
        m_tlsInterceptQueueCount.store(qMax(0, m_tlsInterceptQueueCount.load() - 1));
    } else if (m_captureEngine) {
        m_captureEngine->dropInterceptedByPacket(pkt);
    }
    m_captureToolbar->setInterceptSelectionEnabled(false);
    m_timeline->invalidateAllDisplayCache();
}

void MainWindow::forwardAllIntercepted() {
    Logger::instance().info("All intercepted packets forwarded");
    if (m_captureEngine)
        m_captureEngine->forwardAllIntercepted();
    if (m_tlsInterceptConnId >= 0 && m_tlsInterceptEntryId >= 0 && m_tlsMitm) {
        m_tlsMitm->forwardTlsIntercepted(m_tlsInterceptConnId, m_tlsInterceptEntryId);
        m_tlsInterceptConnId = -1;
        m_tlsInterceptEntryId = -1;
        m_tlsInterceptQueueCount.store(0);
    }
    m_timeline->invalidateAllDisplayCache();
    statusBar()->showMessage("All intercepted packets forwarded", 3000);
}

void MainWindow::dropAllIntercepted() {
    Logger::instance().info("All intercepted packets dropped");
    if (m_captureEngine)
        m_captureEngine->dropAllIntercepted();
    if (m_tlsInterceptConnId >= 0 && m_tlsInterceptEntryId >= 0 && m_tlsMitm) {
        m_tlsMitm->dropTlsIntercepted(m_tlsInterceptConnId, m_tlsInterceptEntryId);
        m_tlsInterceptConnId = -1;
        m_tlsInterceptEntryId = -1;
        m_tlsInterceptQueueCount.store(0);
    }
    m_timeline->invalidateAllDisplayCache();
    statusBar()->showMessage("All intercepted packets dropped", 3000);
}

void MainWindow::onTlsToggled(bool enabled) {
    if (!m_tlsMitm) return;


    if (enabled) {
        if (!m_tlsMitm->ca()->isInitialized()) {
            if (!m_tlsMitm->ca()->initialize()) {
                Logger::instance().error("TLS CA init failed: " + m_tlsMitm->ca()->errorString());
                QMessageBox::critical(this, "TLS Error",
                    "Failed to initialize CA: " + m_tlsMitm->ca()->errorString());
                m_captureToolbar->tlsMitmBtn()->setChecked(false);
                return;
            }
        }

        if (!m_tlsMitm->isCaInstalled()) {
            CaInstallDialog dlg(m_tlsMitm->ca(), this);
            dlg.exec();
            if (!m_tlsMitm->isCaInstalled()) {
                QMessageBox::warning(this, "TLS",
                    "CA certificate must be installed in Windows trust store "
                    "for TLS interception to work.");
                m_captureToolbar->tlsMitmBtn()->setChecked(false);
                return;
            }
        }

        if (!m_tlsMitm->start()) {
            m_captureToolbar->tlsMitmBtn()->setChecked(false);
            return;
        }

        if (m_captureEngine) {
            m_captureEngine->setMitmPortExclusions(
                m_tlsMitm->proxyPort(),
                m_tlsMitm->altPortBase(),
                m_tlsMitm->tlsPortCount(),
                AppSettings::instance().tlsInterceptPorts);
        }

        if (m_captureToolbar->modeCombo()->currentIndex() == 1)
            m_tlsMitm->setInterceptMode(true);

        int portCount = AppSettings::instance().tlsInterceptPorts.size();
        m_captureToolbar->tlsMitmBtn()->setToolTip(
            QString("TLS MITM active — intercepting %1 ports").arg(portCount));
        Logger::instance().info(QString("TLS interception started — intercepting %1 ports").arg(portCount));
        statusBar()->showMessage(QString("TLS interception active (%1 ports)").arg(portCount), 3000);
    } else {
        m_tlsMitm->stop();
        if (m_captureEngine)
            m_captureEngine->clearMitmPortExclusions();
        m_captureToolbar->tlsMitmBtn()->setToolTip("Toggle TLS MITM");
        Logger::instance().info("TLS interception stopped");
        statusBar()->showMessage("TLS interception stopped", 3000);
    }
}

void MainWindow::onInstallCa() {
    if (!m_tlsMitm->ca()->isInitialized()) {
        if (!m_tlsMitm->ca()->initialize()) {
            Logger::instance().error("CA init failed: " + m_tlsMitm->ca()->errorString());
            QMessageBox::critical(this, "Error",
                "Failed to initialize CA: " + m_tlsMitm->ca()->errorString());
            return;
        }
    }
    CaInstallDialog dlg(m_tlsMitm->ca(), this);
    dlg.exec();
}

void MainWindow::onRemoveCa() {
    if (!m_tlsMitm->ca()->isInitialized()) {
        QMessageBox::information(this, "TLS", "No CA certificate exists yet.");
        return;
    }
    if (m_tlsMitm->ca()->removeFromWindows()) {
        Logger::instance().info("CA certificate removed");
        QMessageBox::information(this, "TLS", "CA certificate removed from Windows trust store.");
    } else {
        Logger::instance().error("CA remove failed: " + m_tlsMitm->ca()->errorString());
        QMessageBox::warning(this, "TLS", "Failed to remove: " + m_tlsMitm->ca()->errorString());
    }
}

void MainWindow::doExportCa(const QString &path) {
    if (!m_tlsMitm->ca()->isInitialized()) {
        if (!m_tlsMitm->ca()->initialize()) {
            QMessageBox::critical(this, "Error",
                "Failed to initialize CA: " + m_tlsMitm->ca()->errorString());
            return;
        }
    }

    if (m_tlsMitm->ca()->exportCert(path)) {
        Logger::instance().info("CA certificate exported to: " + path);
        statusBar()->showMessage("CA exported to " + path, 3000);
    } else {
        QMessageBox::critical(this, "Export Error",
            "Failed to export: " + m_tlsMitm->ca()->errorString());
    }
}

void MainWindow::saveTabOrder() {
    auto &s = AppSettings::instance();
    s.tabOrder.clear();
    for (int i = 0; i < m_tabBar->count(); ++i)
        s.tabOrder.append(m_tabBar->tabData(i).toInt());
    s.apply();
}

void MainWindow::restoreTabOrder() {
    const auto &order = AppSettings::instance().tabOrder;
    if (order.size() != m_tabBar->count()) return;

    QSet<int> seen;
    for (int v : order) {
        if (v < 0 || v >= m_tabBar->count() || seen.contains(v)) return;
        seen.insert(v);
    }

    for (int targetPos = 0; targetPos < order.size(); ++targetPos) {
        int logicalId = order[targetPos];
        for (int currentPos = targetPos; currentPos < m_tabBar->count(); ++currentPos) {
            if (m_tabBar->tabData(currentPos).toInt() == logicalId) {
                if (currentPos != targetPos)
                    m_tabBar->moveTab(currentPos, targetPos);
                break;
            }
        }
    }
}

SessionData MainWindow::collectSessionData() {
    SessionData data;
    data.timestamp = QDateTime::currentDateTime().toString(Qt::ISODate);
    data.name = QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss");
    data.packetCount = m_packetStore->count();
    data.selectedPacketIndex = m_timeline->selectedStoreIndex();
    data.currentTab = m_tabBar->currentIndex();

    data.tabOrder.clear();
    for (int i = 0; i < m_tabBar->count(); ++i)
        data.tabOrder.append(m_tabBar->tabData(i).toInt());

    data.captureMode = (m_captureToolbar->modeCombo()->currentIndex() == 0) ? "sniff" : "intercept";
    data.captureFilter = buildCombinedFilter(FilterType::Capture);
    data.interceptFilter = buildCombinedFilter(FilterType::Intercept);
    data.filters = m_savedFilters;
    data.logDir = Logger::instance().currentLogPath();
    data.rules = m_rulesPanel->rules();
    data.editorTabs = m_packetEditor->editorTabsState();
    data.packets = m_packetStore->readRange(0, m_packetStore->count());
    return data;
}

void MainWindow::doSessionSave(SessionData data, const QString &targetPath) {
    if (!m_sessionSaveWatcher) {
        m_sessionSaveWatcher = new QFutureWatcher<QString>(this);
        connect(m_sessionSaveWatcher, &QFutureWatcher<QString>::finished,
                this, [this] {
            QString result = m_sessionSaveWatcher->result();
            if (result.isEmpty()) {
                Logger::instance().error("Failed to save session");
            } else {
                m_currentSessionPath = result;
                QString logsDir = result + "/logs";
                Logger::instance().setLogDir(logsDir);
                Logger::instance().info("Session saved: " + result);
                m_toast->show("Session Saved");
            }
        });
    }

    if (targetPath.isEmpty()) {
        QString sessionsDir = SessionManager::sessionsBaseDir();
        QDir().mkpath(sessionsDir);
        m_sessionSaveWatcher->setFuture(
            QtConcurrent::run([data = std::move(data), sessionsDir]() {
                return SessionManager::saveSession(data, sessionsDir);
            })
        );
    } else {
        m_sessionSaveWatcher->setFuture(
            QtConcurrent::run([data = std::move(data), targetPath]() {
                return SessionManager::saveSessionTo(data, targetPath);
            })
        );
    }
}

void MainWindow::doExportSession(const QString &path) {
    SessionData data = collectSessionData();
    doSessionSave(std::move(data), path);
}

void MainWindow::doLoadSession(const QString &dir) {
    SessionData data;
    QString error;
    if (!SessionManager::loadSession(dir, data, error)) {
        QMessageBox::critical(this, "Load Session Error", error);
        return;
    }

    if (m_captureToolbar->stopBtn()->isEnabled())
        onStopCapture();

    onClearPackets();
    m_packetEditor->clearEditor();

    m_packetStore->appendBatch(std::move(data.packets));
    int count = m_packetStore->count();
    auto allPkts = m_packetStore->readRange(0, count);
    for (int i = 0; i < static_cast<int>(allPkts.size()); ++i) {
        if (allPkts[i]) m_tracker.processPacket(i, *allPkts[i]);
    }
    m_reassemblyPendingStart = count;
    m_timeline->refresh();

    if (data.selectedPacketIndex >= 0 && data.selectedPacketIndex < count)
        m_timeline->scrollToStoreIndex(data.selectedPacketIndex);

    m_rulesPanel->setRules(data.rules);
    m_packetEditor->restoreEditorTabs(data.editorTabs);

    if (!data.filters.isEmpty()) {
        m_savedFilters = data.filters;
    } else {
        m_savedFilters.clear();
        if (!data.captureFilter.isEmpty()) {
            SavedFilter f;
            f.name = QStringLiteral("Capture Filter");
            f.expression = data.captureFilter;
            f.type = FilterType::Capture;
            f.active = true;
            m_savedFilters.append(std::move(f));
        }
        if (!data.interceptFilter.isEmpty()) {
            SavedFilter f;
            f.name = QStringLiteral("Intercept Filter");
            f.expression = data.interceptFilter;
            f.type = FilterType::Intercept;
            f.active = true;
            m_savedFilters.append(std::move(f));
        }
    }
    applyActiveFilters();
    updateFilterBadge();

    m_captureToolbar->modeCombo()->setCurrentIndex(data.captureMode == "intercept" ? 1 : 0);

    if (!data.tabOrder.isEmpty()) {
        AppSettings::instance().tabOrder = data.tabOrder;
        restoreTabOrder();
    }

    if (data.currentTab >= 0 && data.currentTab < m_tabBar->count())
        m_tabBar->setCurrentIndex(data.currentTab);

    if (!data.logDir.isEmpty())
        Logger::instance().setLogDir(data.logDir);

    m_currentSessionPath = dir;

    Logger::instance().info(QString("Session loaded: %1 packets from %2").arg(count).arg(dir));
    m_toast->show("Session Loaded");
}

void MainWindow::onClearSession() {
    auto result = QMessageBox::warning(this, "Clear Session?",
        "This will clear all captured packets, rules, editor tabs, filters, and statistics. "
        "This cannot be undone.",
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (result != QMessageBox::Yes) return;

    if (m_captureToolbar->stopBtn()->isEnabled())
        onStopCapture();

    onClearPackets();
    m_rulesPanel->setRules({});
    m_packetEditor->clearEditor();
    m_savedFilters.clear();
    updateFilterBadge();
    m_consolePanel->clear();
    m_captureToolbar->modeCombo()->setCurrentIndex(0);

    QString defaultLogDir = QCoreApplication::applicationDirPath() + "/logs";
    Logger::instance().setLogDir(defaultLogDir);

    m_currentSessionPath.clear();

    Logger::instance().info("Session cleared");
    m_toast->show("Session Cleared");
}

void MainWindow::doExportStats(const QString &path) {
    QFile file(path);
    if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        file.write(m_statsPanel->exportCsv().toUtf8());
        file.close();
        Logger::instance().info("Stats exported to " + path);
        statusBar()->showMessage("Stats exported", 3000);
    }
}

void MainWindow::doImportRules(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QMessageBox::critical(this, "Import Error", "Cannot open file: " + path);
        return;
    }

    QVector<Rule> rules;
    QString error;
    if (!SessionManager::deserializeRulesFromJson(file.readAll(), rules, error)) {
        QMessageBox::critical(this, "Import Error", error);
        return;
    }

    m_rulesPanel->setRules(rules);
    Logger::instance().info(QString("Imported %1 rules from %2").arg(rules.size()).arg(path));
    statusBar()->showMessage(QString("Imported %1 rules").arg(rules.size()), 3000);
}

void MainWindow::doExportRules(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::critical(this, "Export Error", "Cannot write file: " + path);
        return;
    }

    QVector<Rule> rules = m_rulesPanel->rules();
    file.write(SessionManager::serializeRulesToJson(rules));
    file.close();
    Logger::instance().info(QString("Exported %1 rules to %2").arg(rules.size()).arg(path));
    statusBar()->showMessage(QString("Exported %1 rules").arg(rules.size()), 3000);
}

void MainWindow::doExportStream(const QString &path) {
    m_streamPanel->saveStreamTo(path);
}

void MainWindow::onImportDialog() {
    auto *dlg = new ImportDialog(this);
    if (dlg->exec() != QDialog::Accepted) return;

    QString path = dlg->filePath();
    switch (dlg->selectedType()) {
    case ImportDialog::ImportType::Packets:
        doImportPackets(path);
        break;
    case ImportDialog::ImportType::Rules:
        doImportRules(path);
        break;
    case ImportDialog::ImportType::PacketFile:
        m_packetEditor->importPacketFileFrom(path);
        m_tabBar->setCurrentIndex(1);
        break;
    case ImportDialog::ImportType::Session:
        doLoadSession(path);
        break;
    case ImportDialog::ImportType::Filters: {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Import Error", "Cannot open file: " + path);
            break;
        }
        QVector<SavedFilter> imported;
        QString error;
        if (!SessionManager::deserializeFiltersFromJson(file.readAll(), imported, error)) {
            QMessageBox::critical(this, "Import Error", error);
            break;
        }
        m_savedFilters.append(imported);
        applyActiveFilters();
        updateFilterBadge();
        Logger::instance().info(QString("Imported %1 filters from %2").arg(imported.size()).arg(path));
        statusBar()->showMessage(QString("Imported %1 filters").arg(imported.size()), 3000);
        break;
    }
    }
}

void MainWindow::onExportDialog() {
    auto *dlg = new ExportDialog(this);
    dlg->setPacketFileName(m_packetEditor->currentPacketName());
    dlg->setStreamName(m_streamPanel->currentStreamName());
    if (dlg->exec() != QDialog::Accepted) return;

    QString path = dlg->filePath();
    switch (dlg->selectedType()) {
    case ExportDialog::ExportType::Packets:
        doExportPackets(path);
        break;
    case ExportDialog::ExportType::Rules:
        doExportRules(path);
        break;
    case ExportDialog::ExportType::PacketFile:
        m_packetEditor->exportPacketFileTo(path);
        break;
    case ExportDialog::ExportType::Statistics:
        doExportStats(path);
        break;
    case ExportDialog::ExportType::Stream:
        doExportStream(path);
        break;
    case ExportDialog::ExportType::Session:
        doExportSession(path);
        break;
    case ExportDialog::ExportType::CaCertificate:
        doExportCa(path);
        break;
    case ExportDialog::ExportType::Filters: {
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Export Error", "Cannot write file: " + path);
            break;
        }
        file.write(SessionManager::serializeFiltersToJson(m_savedFilters));
        file.close();
        Logger::instance().info(QString("Exported %1 filters to %2").arg(m_savedFilters.size()).arg(path));
        statusBar()->showMessage(QString("Exported %1 filters").arg(m_savedFilters.size()), 3000);
        break;
    }
    }
}

void MainWindow::onLoadRecentSession() {
    QString sessionsDir = SessionManager::sessionsBaseDir();
    QDir dir(sessionsDir);
    if (!dir.exists()) {
        QMessageBox::information(this, "Load Recent Session", "No saved sessions found.");
        return;
    }

    QFileInfoList entries = dir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Time);

    QString recentPath;
    for (const auto &entry : entries) {
        if (QFileInfo::exists(entry.absoluteFilePath() + "/session.json")) {
            recentPath = entry.absoluteFilePath();
            break;
        }
    }

    if (recentPath.isEmpty()) {
        QMessageBox::information(this, "Load Recent Session", "No saved sessions found.");
        return;
    }

    doLoadSession(recentPath);
}

void MainWindow::onFilterManagerOpen() {
    auto *dlg = new FilterManagerDialog(m_savedFilters, this);
    if (dlg->exec() == QDialog::Accepted) {
        m_savedFilters = dlg->filters();
        applyActiveFilters();
        updateFilterBadge();
    }
    dlg->deleteLater();
}

QString MainWindow::buildCombinedFilter(FilterType type) const {
    QStringList parts;
    for (const auto &f : m_savedFilters) {
        if (f.active && f.type == type && !f.expression.isEmpty())
            parts.append(QStringLiteral("(%1)").arg(f.expression));
    }
    return parts.join(QStringLiteral(" and "));
}

void MainWindow::applyActiveFilters() {
    if (!m_captureEngine) return;

    QString captureExpr = buildCombinedFilter(FilterType::Capture);
    m_captureEngine->setCaptureFilter(captureExpr);

    if (m_captureToolbar->modeCombo()->currentIndex() == 1) {
        QString interceptExpr = buildCombinedFilter(FilterType::Intercept);
        m_captureEngine->setInterceptFilter(interceptExpr);
    }
}

void MainWindow::updateFilterBadge() {
    int active = 0;
    for (const auto &f : m_savedFilters) {
        if (f.active) ++active;
    }
    m_captureToolbar->setActiveFilterCount(active);
}

