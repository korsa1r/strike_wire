#pragma once

#include <QMainWindow>
#include <QCloseEvent>
#include <QThread>
#include <QToolBar>
#include <QLabel>
#include <QTimer>
#include <QSet>
#include <QTabBar>
#include <QStackedWidget>
#include <memory>
#include <atomic>
#include <QFutureWatcher>

#include "model/Packet.h"
#include "model/PacketStore.h"
#include "capture/CaptureEngine.h"
#include "stream/ConversationTracker.h"
#include "session/SessionManager.h"
#include "filter/SavedFilter.h"

class QVBoxLayout;
class QMenu;
class PacketEditorWidget;
class RulesPanel;
class ConsolePanel;
class TlsMitmController;
class ShortcutToast;
class SettingsDialog;
class PacketTimelineWidget;

class CaptureToolbar;
class StreamsToolbar;
class RulesToolbar;
class EditorToolbar;
class ConsoleToolbar;
class StatsToolbar;
class PacketDetailPanel;
class SearchBar;
class StreamPanel;
class StatsPanel;
class EtwProcessTracker;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onStartCapture();
    void onStopCapture();
    void onPauseCapture();
    void onClearPackets();
    void onPacketsBatch(std::vector<std::shared_ptr<Packet>> packets);
    void onTimelinePacketSelected(std::shared_ptr<Packet> pkt);
    void onCaptureError(const QString &error);
    void onFieldEdited(int layerIndex, int fieldIndex, const QString &newValue);
    void onRefreshTimer();

    void onClearSession();
    void onImportDialog();
    void onExportDialog();
    void onLoadRecentSession();

    void onOpenSettings();

    void onFollowStream(int storeIndex);

    void onMainTabChanged(int index);

    void onSearchTextChanged(const QString &text);
    void onSearchNext();
    void onSearchPrev();
    void onSearchClose();

    void onReplayPacket(int storeIndex);
    void onEditPacket(int storeIndex);
    void onReplayNTimes(int storeIndex, int count);

    void onInterceptToggled(bool enabled);
    void onInterceptForward();
    void onInterceptDrop();

    void onTlsToggled(bool enabled);
    void onInstallCa();
    void onRemoveCa();

    void onShowShortcuts();
    void onShowAbout();

    void onPacketApplied(std::shared_ptr<Packet> packet);
    void onEditFieldRequested(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx);
    void onProcessResolved(int packetIndex, uint32_t pid, const QString &name);

private:
    void setupUi();
    void setupConnections();
    void shutdownCapture();
    void performSearch(const QString &text);
    void forwardAllIntercepted();
    void dropAllIntercepted();
    void saveTabOrder();
    void restoreTabOrder();
    SessionData collectSessionData();
    void doSessionSave(SessionData data, const QString &targetPath);

    void onFilterManagerOpen();
    void applyActiveFilters();
    void updateFilterBadge();
    QString buildCombinedFilter(FilterType type) const;

    void doImportPackets(const QString &path);
    void doImportRules(const QString &path);
    void doLoadSession(const QString &path);
    void doExportPackets(const QString &path);
    void doExportRules(const QString &path);
    void doExportStats(const QString &path);
    void doExportCa(const QString &path);
    void doExportStream(const QString &path);
    void doExportSession(const QString &path);

    QThread         *m_captureThread = nullptr;
    CaptureEngine   *m_captureEngine = nullptr;

    CaptureToolbar  *m_captureToolbar  = nullptr;
    StreamsToolbar  *m_streamsToolbar  = nullptr;
    RulesToolbar    *m_rulesToolbar    = nullptr;
    EditorToolbar   *m_editorToolbar   = nullptr;
    ConsoleToolbar  *m_consoleToolbar  = nullptr;
    StatsToolbar    *m_statsToolbar    = nullptr;

    QLabel          *m_statusMessageLabel = nullptr;

    ShortcutToast   *m_toast = nullptr;

    QVector<SavedFilter> m_savedFilters;

    QTabBar          *m_tabBar      = nullptr;
    QStackedWidget   *m_tabStack    = nullptr;

    QWidget              *m_packetsContainer = nullptr;
    QVBoxLayout          *m_packetsLayout    = nullptr;
    PacketTimelineWidget *m_timeline     = nullptr;
    PacketDetailPanel    *m_detailPanel  = nullptr;

    PacketEditorWidget *m_packetEditor = nullptr;

    StreamPanel     *m_streamPanel = nullptr;

    RulesPanel      *m_rulesPanel = nullptr;

    ConsolePanel    *m_consolePanel = nullptr;
    StatsPanel      *m_statsPanel   = nullptr;

    EtwProcessTracker        *m_etwTracker     = nullptr;

    SearchBar       *m_searchBar = nullptr;
    QVector<int>     m_searchResults;
    int              m_searchCurrentIdx = -1;

    PacketStore     *m_packetStore  = nullptr;
    QTimer          *m_refreshTimer = nullptr;
    int              m_lastRefreshCount = 0;

    ConversationTracker m_tracker;
    QTimer         *m_reassemblyTimer = nullptr;
    int             m_reassemblyPendingStart = 0;

    TlsMitmController *m_tlsMitm = nullptr;
    std::atomic<int>   m_packetCounter{0};


    int  m_tlsInterceptConnId = -1;
    int  m_tlsInterceptEntryId = -1;
    std::atomic<int> m_tlsInterceptQueueCount{0};

    QFutureWatcher<QVector<int>> *m_searchWatcher = nullptr;

    QString m_lastSavePath;

    QFutureWatcher<QString> *m_sessionSaveWatcher = nullptr;
    QString m_currentSessionPath;

    int     m_lastValidTab = 0;
};
