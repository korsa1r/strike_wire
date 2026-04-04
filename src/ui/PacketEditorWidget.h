#pragma once

#include <QWidget>
#include <QSplitter>
#include <QTabWidget>
#include <QListWidget>
#include <QPushButton>
#include <QToolButton>
#include <QLabel>
#include <QVBoxLayout>
#include <QTimer>
#include <memory>

#include "model/Packet.h"
#include "parsers/ParserChain.h"
#include "packet/PacketFormat.h"
#include "utils/PacketNameUtils.h"
#include "session/SessionManager.h"

class PacketCodeEditor;
class HexViewWidget;
class CaptureEngine;

class PacketEditorWidget : public QWidget {
    Q_OBJECT
public:
    explicit PacketEditorWidget(QWidget *parent = nullptr);

    void setCaptureEngine(CaptureEngine *engine) { m_engine = engine; }

    void loadPacket(std::shared_ptr<Packet> packet);
    void loadPacketAndFocus(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx);

    bool loadPacketWithPrompt(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx);

    bool isCurrentQueued() const;

    bool hasUnsavedChanges() const;
    void clearEditor();

    QVector<EditorTabData> editorTabsState() const;
    void restoreEditorTabs(const QVector<EditorTabData> &tabs);

    void newPacket(const QString &networkLayer = "IPv4",
                   const QString &transportLayer = "TCP");

    void editorUndo();
    void editorRedo();
    void editorCut();
    void editorCopy();
    void editorPaste();
    void editorSelectAll();
    void renameCurrent();
    void closeCurrent();
    void deleteCurrent();

    void importFromToolbar() { importPacketFile(); }
    void savePacket() { exportPacketFile(); }
    void sendFromToolbar() { sendPacket(); }

    void importPacketFileFrom(const QString &path);
    void exportPacketFileTo(const QString &path);
    QString currentPacketName() const;
    void forwardQueuedPacket();

signals:
    void packetApplied(std::shared_ptr<Packet> packet);
    void editorStateChanged(bool hasDocument, bool isDirty, bool hasErrors);
    void toolbarStateChanged(bool hasDoc, bool canUndo, bool canRedo, bool isQueued);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private slots:
    void onSidebarItemClicked(QListWidgetItem *item);
    void onTabCloseRequested(int index);
    void onCurrentTabChanged(int index);
    void onEditorModified();
    void onHexUpdateTimer();
    void onCursorPositionChanged();

private:
    void setupUi();
    void updateHexPreview();
    void updateSidebarHighlight();
    void updateStatusLabel();
    void emitToolbarState();
    void highlightFieldAtCursor();

    int openTab(const QString &title, const QString &text);

    void reopenFromSidebar(int sidebarRow);

    int tabIndexForSidebarRow(int row) const;

    int sidebarRowForTab(int tabIndex) const;

    PacketFormat::BuildResult buildCurrentPacket();

    PacketCodeEditor *currentEditor() const;

    void sendPacket();
    void importPacketFile();
    void exportPacketFile();
    void renameSidebarItem(int row);

    QListWidget   *m_sidebar = nullptr;

    QTabWidget    *m_editorTabs = nullptr;
    HexViewWidget *m_hexPreview = nullptr;
    QLabel        *m_statusLabel = nullptr;

    QTimer        *m_hexTimer = nullptr;

    QTimer        *m_statusResetTimer = nullptr;

    CaptureEngine *m_engine = nullptr;
    ParserChain    m_parserChain;
    int            m_untitledCounter = 0;

    static constexpr int kRoleText  = Qt::UserRole;
    static constexpr int kRoleOpen  = Qt::UserRole + 1;
    static constexpr int kRoleDirty = Qt::UserRole + 2;

    struct TabInfo {
        std::shared_ptr<Packet> sourcePacket;
        bool dirty = false;
        int sidebarRow = -1;
    };
    QMap<QWidget*, TabInfo> m_tabInfo;

    QString m_styleIdle, m_styleOk, m_styleErr, m_styleQueued;
    QString m_sidebarStyle, m_sidebarLabelStyle, m_sidebarListStyle;
    QString m_tabStyle, m_statusLabelStyle;
    void refreshColors();
};
