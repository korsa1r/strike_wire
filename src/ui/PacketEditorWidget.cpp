#include "PacketEditorWidget.h"
#include "PacketCodeEditor.h"
#include "HexViewWidget.h"
#include "NewPacketDialog.h"
#include "capture/CaptureEngine.h"
#include "utils/PacketNameUtils.h"
#include "settings/AppSettings.h"
#include "log/Logger.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QSplitter>
#include <QFileDialog>
#include <QFileInfo>
#include <QInputDialog>
#include <QMessageBox>
#include <QScrollBar>
#include <QTabBar>
#include <QTextDocument>
#include <QDesktopServices>
#include <QUrl>
#include <QApplication>
#include <QClipboard>
#include <QEvent>
#include <QMouseEvent>

void PacketEditorWidget::refreshColors() {
    auto tc = AppSettings::currentColors();

    m_styleIdle = QStringLiteral("background: %1; color: %2; padding: 3px 10px; font-size: 11px;")
        .arg(tc.mantle, tc.surface2);
    m_styleOk = QStringLiteral("background: %1; color: %2; padding: 3px 10px; font-size: 11px;")
        .arg(tc.mantle, tc.green);
    m_styleErr = QStringLiteral("background: %1; color: %2; padding: 3px 10px; font-size: 11px;")
        .arg(tc.mantle, tc.red);
    m_styleQueued = QStringLiteral("background: %1; color: %2; padding: 3px 10px; font-size: 11px;")
        .arg(tc.mantle, tc.yellow);

    m_sidebarStyle = QStringLiteral(
        "QWidget { background: %1; }"
        "QPushButton { text-align: left; padding: 5px 10px; border: none; "
        "  color: %2; background: transparent; }"
        "QPushButton:hover { background: %3; }")
        .arg(tc.mantle, tc.text, tc.surface0);

    m_sidebarLabelStyle = QStringLiteral("color: %1; font-size: 10px; font-weight: bold; "
                                         "padding: 8px 0 4px 0;")
        .arg(tc.surface2);

    m_sidebarListStyle = QStringLiteral(
        "QListWidget { background: transparent; border: none; color: %1; }"
        "QListWidget::item { padding: 4px 10px; }"
        "QListWidget::item:selected { background: %2; }"
        "QListWidget::item:hover { background: %3; }")
        .arg(tc.text, tc.surface0, tc.surface0);

    m_tabStyle = QStringLiteral(
        "QTabWidget::pane { border: none; }"
        "QTabBar::tab { background: %1; color: %2; padding: 6px 14px; "
        "  min-width: 80px; max-width: 300px; border: none; border-right: 1px solid %3; }"
        "QTabBar::tab:selected { background: %4; color: %5; }"
        "QTabBar::tab:hover { color: %6; }")
        .arg(tc.base, tc.overlay, tc.surface0, tc.mantle, tc.text, tc.subtext);

    m_statusLabelStyle = QStringLiteral("background: %1;").arg(tc.surface0);
}

PacketEditorWidget::PacketEditorWidget(QWidget *parent) : QWidget(parent) {
    setupUi();

    connect(&AppSettings::instance(), &AppSettings::settingsChanged, this, [this]() {
        refreshColors();
        updateStatusLabel();
        update();
    });

    m_hexTimer = new QTimer(this);
    m_hexTimer->setSingleShot(true);
    m_hexTimer->setInterval(300);
    connect(m_hexTimer, &QTimer::timeout, this, &PacketEditorWidget::onHexUpdateTimer);

    m_statusResetTimer = new QTimer(this);
    m_statusResetTimer->setSingleShot(true);
    m_statusResetTimer->setInterval(3000);
    connect(m_statusResetTimer, &QTimer::timeout, this, &PacketEditorWidget::updateStatusLabel);
}

void PacketEditorWidget::setupUi() {
    refreshColors();

    auto *mainLayout = new QHBoxLayout(this);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);

    auto *sidebarWidget = new QWidget;
    sidebarWidget->setFixedWidth(200);
    sidebarWidget->setStyleSheet(m_sidebarStyle);

    auto *sidebarLayout = new QVBoxLayout(sidebarWidget);
    sidebarLayout->setContentsMargins(0, 0, 0, 0);
    sidebarLayout->setSpacing(0);

    auto *openLabel = new QLabel("  OPEN PACKETS");
    openLabel->setStyleSheet(m_sidebarLabelStyle);
    sidebarLayout->addWidget(openLabel);

    m_sidebar = new QListWidget;
    m_sidebar->setStyleSheet(m_sidebarListStyle);
    sidebarLayout->addWidget(m_sidebar, 1);

    auto *rightWidget = new QWidget;
    auto *rightLayout = new QVBoxLayout(rightWidget);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    rightLayout->setSpacing(0);

    auto *editorSplitter = new QSplitter(Qt::Horizontal);

    m_editorTabs = new QTabWidget;
    m_editorTabs->setTabsClosable(true);
    m_editorTabs->setMovable(false);
    m_editorTabs->setDocumentMode(true);
    m_editorTabs->tabBar()->setElideMode(Qt::ElideMiddle);
    m_editorTabs->setStyleSheet(m_tabStyle);

    m_hexPreview = new HexViewWidget;
    m_hexPreview->setMinimumWidth(200);

    editorSplitter->addWidget(m_editorTabs);
    editorSplitter->addWidget(m_hexPreview);
    editorSplitter->setStretchFactor(0, 3);
    editorSplitter->setStretchFactor(1, 1);
    editorSplitter->setSizes({600, 250});

    rightLayout->addWidget(editorSplitter, 1);

    m_statusLabel = new QLabel("No packets open");
    m_statusLabel->setStyleSheet(m_styleIdle);
    rightLayout->addWidget(m_statusLabel);

    mainLayout->addWidget(sidebarWidget);

    auto *vSep = new QWidget;
    vSep->setFixedWidth(1);
    vSep->setStyleSheet(m_statusLabelStyle);
    mainLayout->addWidget(vSep);

    mainLayout->addWidget(rightWidget, 1);

    connect(m_editorTabs, &QTabWidget::tabCloseRequested,
            this, &PacketEditorWidget::onTabCloseRequested);
    connect(m_editorTabs, &QTabWidget::currentChanged,
            this, &PacketEditorWidget::onCurrentTabChanged);
    connect(m_sidebar, &QListWidget::itemClicked,
            this, &PacketEditorWidget::onSidebarItemClicked);

    m_sidebar->viewport()->installEventFilter(this);

    connect(m_sidebar, &QListWidget::itemDoubleClicked,
            this, [this](QListWidgetItem *item) {
        int row = m_sidebar->row(item);
        if (row >= 0) renameSidebarItem(row);
    });

    emitToolbarState();
}

PacketCodeEditor *PacketEditorWidget::currentEditor() const {
    return qobject_cast<PacketCodeEditor*>(m_editorTabs->currentWidget());
}

void PacketEditorWidget::emitToolbarState() {
    bool hasTab = m_editorTabs->count() > 0;
    auto *ed = currentEditor();
    bool hasEditor = ed != nullptr;
    bool canUndo = hasEditor && ed->document()->isUndoAvailable();
    bool canRedo = hasEditor && ed->document()->isRedoAvailable();
    bool queued = isCurrentQueued();
    emit toolbarStateChanged(hasTab, canUndo, canRedo, queued);
}

int PacketEditorWidget::tabIndexForSidebarRow(int row) const {
    if (row < 0 || row >= m_sidebar->count()) return -1;
    auto *item = m_sidebar->item(row);
    if (!item->data(kRoleOpen).toBool()) return -1;

    for (int i = 0; i < m_editorTabs->count(); ++i) {
        auto *w = m_editorTabs->widget(i);
        auto it = m_tabInfo.find(w);
        if (it != m_tabInfo.end() && it->sidebarRow == row)
            return i;
    }
    return -1;
}

int PacketEditorWidget::sidebarRowForTab(int tabIndex) const {
    if (tabIndex < 0 || tabIndex >= m_editorTabs->count()) return -1;
    auto *w = m_editorTabs->widget(tabIndex);
    auto it = m_tabInfo.find(w);
    if (it != m_tabInfo.end()) return it->sidebarRow;
    return -1;
}

void PacketEditorWidget::editorUndo() {
    auto *ed = currentEditor();
    if (ed) ed->undo();
}

void PacketEditorWidget::editorRedo() {
    auto *ed = currentEditor();
    if (ed) ed->redo();
}

void PacketEditorWidget::editorCut() {
    auto *ed = currentEditor();
    if (ed) ed->cut();
}

void PacketEditorWidget::editorCopy() {
    auto *ed = currentEditor();
    if (ed) ed->copy();
}

void PacketEditorWidget::editorPaste() {
    auto *ed = currentEditor();
    if (ed) ed->paste();
}

void PacketEditorWidget::editorSelectAll() {
    auto *ed = currentEditor();
    if (ed) ed->selectAll();
}

void PacketEditorWidget::renameCurrent() {
    int tabIdx = m_editorTabs->currentIndex();
    int row = sidebarRowForTab(tabIdx);
    if (row >= 0) renameSidebarItem(row);
}

void PacketEditorWidget::closeCurrent() {
    int idx = m_editorTabs->currentIndex();
    if (idx >= 0) onTabCloseRequested(idx);
}

void PacketEditorWidget::deleteCurrent() {
    int tabIdx = m_editorTabs->currentIndex();
    int row = sidebarRowForTab(tabIdx);
    if (row < 0 && m_sidebar->currentRow() >= 0)
        row = m_sidebar->currentRow();
    if (row < 0) return;
    Logger::instance().info("Packet deleted: " + m_sidebar->item(row)->text());

    int ti = tabIndexForSidebarRow(row);
    if (ti >= 0) {
        auto *w = m_editorTabs->widget(ti);
        m_tabInfo.remove(w);
        m_editorTabs->removeTab(ti);
        w->deleteLater();

        for (auto it = m_tabInfo.begin(); it != m_tabInfo.end(); ++it) {
            if (it->sidebarRow > row)
                it->sidebarRow--;
        }
    }

    delete m_sidebar->takeItem(row);

    if (ti < 0) {
        for (auto it = m_tabInfo.begin(); it != m_tabInfo.end(); ++it) {
            if (it->sidebarRow > row)
                it->sidebarRow--;
        }
    }

    updateStatusLabel();
    emitToolbarState();

    if (m_editorTabs->count() == 0) {
        m_hexPreview->setData({});
        emit editorStateChanged(false, false, false);
    }
}

bool PacketEditorWidget::eventFilter(QObject *obj, QEvent *event) {
    if (event->type() == QEvent::FocusIn) {
        auto *editor = qobject_cast<PacketCodeEditor*>(obj);
        if (editor) {
            m_sidebar->clearSelection();
        }
    }

    if (obj == m_sidebar->viewport() && event->type() == QEvent::MouseButtonPress) {
        auto *me = static_cast<QMouseEvent*>(event);
        if (!m_sidebar->itemAt(me->pos())) {
            m_sidebar->clearSelection();
        }
    }

    return QWidget::eventFilter(obj, event);
}

bool PacketEditorWidget::isCurrentQueued() const {
    auto *w = m_editorTabs->currentWidget();
    if (!w) return false;
    auto it = m_tabInfo.find(w);
    return it != m_tabInfo.end() && it->sourcePacket && it->sourcePacket->isIntercepted;
}

void PacketEditorWidget::loadPacket(std::shared_ptr<Packet> packet) {
    if (!packet) return;

    for (int i = 0; i < m_sidebar->count(); ++i) {
        int ti = tabIndexForSidebarRow(i);
        if (ti >= 0) {
            auto *w = m_editorTabs->widget(ti);
            auto it = m_tabInfo.find(w);
            if (it != m_tabInfo.end() && it->sourcePacket == packet) {
                m_editorTabs->setCurrentIndex(ti);
                return;
            }
        }
    }

    QString text = PacketFormat::serialize(*packet);

    QString title = QString("PKT-%1").arg(packet->index, 5, 10, QChar('0'));

    int idx = openTab(title, text);
    if (idx >= 0) {
        auto *w = m_editorTabs->widget(idx);
        m_tabInfo[w].sourcePacket = packet;
        m_tabInfo[w].dirty = false;
    }
}

void PacketEditorWidget::loadPacketAndFocus(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx) {
    loadPacket(packet);

    if (layerIdx < 0 || !packet) return;

    auto *editor = currentEditor();
    if (!editor) return;

    if (layerIdx < static_cast<int>(packet->layers.size())) {
        auto fields = packet->layers[layerIdx]->fields();
        if (fieldIdx >= 0 && fieldIdx < fields.size()) {
            QString fieldName = fields[fieldIdx].name;
            QString text = editor->toPlainText();
            int pos = text.indexOf(fieldName);
            if (pos >= 0) {
                QTextCursor cursor = editor->textCursor();
                cursor.setPosition(pos);
                cursor.movePosition(QTextCursor::EndOfLine, QTextCursor::KeepAnchor);
                editor->setTextCursor(cursor);
                editor->ensureCursorVisible();
            }
        }
    }
}

bool PacketEditorWidget::loadPacketWithPrompt(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx) {
    if (!packet) return false;

    for (int i = 0; i < m_editorTabs->count(); ++i) {
        auto *w = m_editorTabs->widget(i);
        auto it = m_tabInfo.find(w);
        if (it != m_tabInfo.end() && it->sourcePacket == packet) {
            m_editorTabs->setCurrentIndex(i);
            if (layerIdx >= 0 && fieldIdx >= 0)
                loadPacketAndFocus(packet, layerIdx, fieldIdx);
            return true;
        }
    }

    QString suggested = QString("PKT-%1").arg(packet->index, 5, 10, QChar('0'));

    bool ok = false;
    QString name = QInputDialog::getText(this, "Name This Packet",
        "Enter a name for the packet file (.packet):", QLineEdit::Normal,
        suggested, &ok);
    if (!ok || name.trimmed().isEmpty()) return false;

    QString fullName = PacketNameUtils::withExtension(name);
    QString text = PacketFormat::serialize(*packet);
    int idx = openTab(PacketNameUtils::displayName(fullName), text);
    if (idx >= 0) {
        auto *w = m_editorTabs->widget(idx);
        m_tabInfo[w].sourcePacket = packet;
        m_tabInfo[w].dirty = false;
    }

    if (layerIdx >= 0 && fieldIdx >= 0)
        loadPacketAndFocus(packet, layerIdx, fieldIdx);

    return true;
}

bool PacketEditorWidget::hasUnsavedChanges() const {
    for (auto it = m_tabInfo.begin(); it != m_tabInfo.end(); ++it) {
        if (it->dirty) return true;
    }
    for (int i = 0; i < m_sidebar->count(); ++i) {
        if (m_sidebar->item(i)->data(kRoleDirty).toBool())
            return true;
    }
    return false;
}

QVector<EditorTabData> PacketEditorWidget::editorTabsState() const {
    QVector<EditorTabData> result;
    for (int i = 0; i < m_sidebar->count(); ++i) {
        auto *item = m_sidebar->item(i);
        EditorTabData tab;
        QString name = item->text();
        if (name.startsWith("* ")) name = name.mid(2);
        tab.name = name;
        tab.dirty = item->data(kRoleDirty).toBool();

        int ti = tabIndexForSidebarRow(i);
        if (ti >= 0) {
            auto *editor = qobject_cast<PacketCodeEditor*>(m_editorTabs->widget(ti));
            if (editor)
                tab.textContent = editor->toPlainText().toUtf8();
        } else {
            tab.textContent = item->data(kRoleText).toString().toUtf8();
        }
        result.append(std::move(tab));
    }
    return result;
}

void PacketEditorWidget::restoreEditorTabs(const QVector<EditorTabData> &tabs) {
    clearEditor();
    for (const auto &tab : tabs) {
        QString text = QString::fromUtf8(tab.textContent);
        int idx = openTab(tab.name, text);
        if (idx >= 0 && tab.dirty) {
            auto *w = m_editorTabs->widget(idx);
            auto it = m_tabInfo.find(w);
            if (it != m_tabInfo.end()) {
                it->dirty = true;
                m_editorTabs->setTabText(idx, "* " + tab.name);
                int row = it->sidebarRow;
                if (row >= 0 && row < m_sidebar->count()) {
                    auto *item = m_sidebar->item(row);
                    item->setText("* " + tab.name);
                    item->setData(kRoleDirty, true);
                }
            }
        }
    }
}

void PacketEditorWidget::clearEditor() {
    while (m_editorTabs->count() > 0) {
        auto *w = m_editorTabs->widget(0);
        m_tabInfo.remove(w);
        m_editorTabs->removeTab(0);
        w->deleteLater();
    }
    m_sidebar->clear();
    m_hexPreview->setData({});
    updateStatusLabel();
    emitToolbarState();
    emit editorStateChanged(false, false, false);
}

void PacketEditorWidget::newPacket(const QString &networkLayer,
                                    const QString &transportLayer) {
    ++m_untitledCounter;

    NewPacketDialog dlg(m_untitledCounter, this);
    if (dlg.exec() != QDialog::Accepted) return;

    QString title = PacketNameUtils::displayName(dlg.packetName());
    QString choice = dlg.templateChoice();

    QString text;
    if (choice == "Empty") {
        text = "@direction outbound\n";
    } else {
        QStringList parts = choice.split(" / ");
        QString net = parts.value(0, networkLayer).trimmed();
        QString trans = parts.value(1, transportLayer).trimmed();
        text = PacketFormat::newTemplate(net, trans);
    }

    Logger::instance().info("New packet created: " + title);
    int idx = openTab(title, text);
    m_editorTabs->setCurrentIndex(idx);
}

int PacketEditorWidget::openTab(const QString &title, const QString &text) {
    auto *editor = new PacketCodeEditor;
    editor->setPlainText(text);

    editor->installEventFilter(this);

    int idx = m_editorTabs->addTab(editor, title);
    m_editorTabs->setCurrentIndex(idx);

    int sidebarRow = m_sidebar->count();
    auto *item = new QListWidgetItem(title);
    item->setData(kRoleOpen, true);
    item->setData(kRoleDirty, false);
    m_sidebar->addItem(item);

    m_tabInfo[editor] = TabInfo{nullptr, false, sidebarRow};

    connect(editor, &PacketCodeEditor::contentModified,
            this, &PacketEditorWidget::onEditorModified);
    connect(editor, &QPlainTextEdit::cursorPositionChanged,
            this, &PacketEditorWidget::onCursorPositionChanged);

    connect(editor->document(), &QTextDocument::undoAvailable,
            this, [this](bool) { emitToolbarState(); });
    connect(editor->document(), &QTextDocument::redoAvailable,
            this, [this](bool) { emitToolbarState(); });

    updateSidebarHighlight();
    updateStatusLabel();
    emitToolbarState();

    return idx;
}

void PacketEditorWidget::reopenFromSidebar(int sidebarRow) {
    if (sidebarRow < 0 || sidebarRow >= m_sidebar->count()) return;
    auto *item = m_sidebar->item(sidebarRow);
    if (item->data(kRoleOpen).toBool()) return;

    QString text = item->data(kRoleText).toString();
    QString title = item->text();
    if (title.startsWith("* ")) title = title.mid(2);

    auto *editor = new PacketCodeEditor;
    editor->setPlainText(text);
    editor->installEventFilter(this);

    bool dirty = item->data(kRoleDirty).toBool();
    QString tabTitle = dirty ? "* " + title : title;
    int idx = m_editorTabs->addTab(editor, tabTitle);
    m_editorTabs->setCurrentIndex(idx);

    m_tabInfo[editor] = TabInfo{nullptr, dirty, sidebarRow};
    item->setData(kRoleOpen, true);

    item->setForeground(QBrush());

    connect(editor, &PacketCodeEditor::contentModified,
            this, &PacketEditorWidget::onEditorModified);
    connect(editor, &QPlainTextEdit::cursorPositionChanged,
            this, &PacketEditorWidget::onCursorPositionChanged);
    connect(editor->document(), &QTextDocument::undoAvailable,
            this, [this](bool) { emitToolbarState(); });
    connect(editor->document(), &QTextDocument::redoAvailable,
            this, [this](bool) { emitToolbarState(); });

    updateSidebarHighlight();
    updateStatusLabel();
    emitToolbarState();
}

void PacketEditorWidget::onTabCloseRequested(int index) {
    auto *w = m_editorTabs->widget(index);
    auto it = m_tabInfo.find(w);
    if (it == m_tabInfo.end()) return;

    int sidebarRow = it->sidebarRow;

    auto *editor = qobject_cast<PacketCodeEditor*>(w);
    if (editor && sidebarRow >= 0 && sidebarRow < m_sidebar->count()) {
        auto *item = m_sidebar->item(sidebarRow);
        item->setData(kRoleText, editor->toPlainText());
        item->setData(kRoleOpen, false);
        item->setData(kRoleDirty, it->dirty);
        item->setForeground(QColor(AppSettings::currentColors().surface2));
    }

    m_tabInfo.remove(w);
    m_editorTabs->removeTab(index);
    w->deleteLater();

    updateStatusLabel();
    emitToolbarState();

    if (m_editorTabs->count() == 0) {
        m_hexPreview->setData({});
        emit editorStateChanged(false, false, false);
    }
}

void PacketEditorWidget::onCurrentTabChanged(int index) {
    Q_UNUSED(index);
    updateHexPreview();
    updateSidebarHighlight();
    updateStatusLabel();
    emitToolbarState();

    bool hasDoc = m_editorTabs->count() > 0;
    auto *w = m_editorTabs->currentWidget();
    bool dirty = w && m_tabInfo.contains(w) && m_tabInfo[w].dirty;
    emit editorStateChanged(hasDoc, dirty, false);
}

void PacketEditorWidget::onSidebarItemClicked(QListWidgetItem *item) {
    int row = m_sidebar->row(item);
    if (row < 0) return;

    if (!item->data(kRoleOpen).toBool()) {
        reopenFromSidebar(row);
    } else {
        int ti = tabIndexForSidebarRow(row);
        if (ti >= 0)
            m_editorTabs->setCurrentIndex(ti);
    }
}

void PacketEditorWidget::renameSidebarItem(int row) {
    if (row < 0 || row >= m_sidebar->count()) return;

    auto *item = m_sidebar->item(row);
    QString current = item->text();
    if (current.startsWith("* ")) current = current.mid(2);
    current = PacketNameUtils::displayName(current);

    bool ok;
    QString name = QInputDialog::getText(this, "Rename Packet",
        "New name (.packet):", QLineEdit::Normal, current, &ok);
    if (!ok || name.trimmed().isEmpty()) return;

    QString display = PacketNameUtils::displayName(PacketNameUtils::withExtension(name));
    bool dirty = item->data(kRoleDirty).toBool();
    QString shown = dirty ? "* " + display : display;
    item->setText(shown);

    int ti = tabIndexForSidebarRow(row);
    if (ti >= 0)
        m_editorTabs->setTabText(ti, shown);
}

void PacketEditorWidget::onEditorModified() {
    auto *editor = qobject_cast<PacketCodeEditor*>(sender());
    if (!editor) return;

    auto it = m_tabInfo.find(editor);
    if (it == m_tabInfo.end()) return;

    if (!it->dirty) {
        it->dirty = true;

        int idx = m_editorTabs->indexOf(editor);
        if (idx >= 0) {
            QString title = m_editorTabs->tabText(idx);
            if (!title.startsWith("* "))
                m_editorTabs->setTabText(idx, "* " + title);
        }

        int row = it->sidebarRow;
        if (row >= 0 && row < m_sidebar->count()) {
            auto *item = m_sidebar->item(row);
            QString text = item->text();
            if (!text.startsWith("* "))
                item->setText("* " + text);
            item->setData(kRoleDirty, true);
        }
    }

    m_hexTimer->start();

    updateStatusLabel();
    bool hasDoc = m_editorTabs->count() > 0;
    emit editorStateChanged(hasDoc, true, false);
}

void PacketEditorWidget::onHexUpdateTimer() {
    updateHexPreview();
}

void PacketEditorWidget::updateHexPreview() {
    auto *editor = currentEditor();
    if (!editor) {
        m_hexPreview->setData({});
        return;
    }

    auto result = PacketFormat::build(editor->toPlainText());
    if (result.valid) {
        m_hexPreview->setData(result.rawData);
        updateStatusLabel();
    } else {
        updateStatusLabel();
    }
}

void PacketEditorWidget::updateSidebarHighlight() {
    int tabIdx = m_editorTabs->currentIndex();
    int row = sidebarRowForTab(tabIdx);
    if (row >= 0 && row < m_sidebar->count()) {
        m_sidebar->setCurrentRow(row);
    }
}

void PacketEditorWidget::updateStatusLabel() {
    if (m_editorTabs->count() == 0) {
        m_statusLabel->setText("No packets open");
        m_statusLabel->setStyleSheet(m_styleIdle);
        return;
    }

    auto *editor = currentEditor();
    if (!editor) return;

    auto result = PacketFormat::build(editor->toPlainText());
    bool queued = isCurrentQueued();
    if (result.valid) {
        QString status = QString("Valid packet | %1 bytes | %2")
            .arg(result.rawData.size())
            .arg(result.outbound ? "outbound" : "inbound");
        if (queued)
            status = QString("QUEUED | ") + status;
        m_statusLabel->setText(status);
        m_statusLabel->setStyleSheet(queued
            ? m_styleQueued
            : m_styleOk);
    } else {
        QString err = result.error.isEmpty() ? "Invalid packet" : result.error;
        if (queued)
            err = QString("QUEUED | ") + err;
        m_statusLabel->setText(err);
        m_statusLabel->setStyleSheet(m_styleErr);
    }
}

PacketFormat::BuildResult PacketEditorWidget::buildCurrentPacket() {
    auto *editor = currentEditor();
    if (!editor) return {};
    return PacketFormat::build(editor->toPlainText());
}

void PacketEditorWidget::sendPacket() {
    if (!m_engine) {
        Logger::instance().error("Send failed: capture engine not initialized");
        m_statusLabel->setText("Send failed: capture engine not initialized");
        m_statusLabel->setStyleSheet(m_styleErr);
        m_statusResetTimer->start();
        return;
    }

    auto result = buildCurrentPacket();
    if (!result.valid) {
        QString err = result.error.isEmpty() ? "Invalid packet data" : result.error;
        Logger::instance().error("Send failed: " + err);
        m_statusLabel->setText("Send failed: " + err);
        m_statusLabel->setStyleSheet(m_styleErr);
        m_statusResetTimer->start();
        return;
    }

    Packet pkt;
    pkt.rawData = result.rawData;
    pkt.outbound = result.outbound;
    m_parserChain.parse(pkt);

    bool ok = m_engine->sendCraftedPacket(result.rawData, result.outbound);
    if (ok) {
        QString dest;
        if (!pkt.dstIp.isEmpty()) {
            dest = pkt.dstIp;
            if (pkt.dstPort > 0)
                dest += ":" + QString::number(pkt.dstPort);
        }
        QString proto = pkt.protocol.isEmpty() ? "Packet" : pkt.protocol;
        QString dir = result.outbound ? "outbound" : "inbound";
        QString size = QString::number(result.rawData.size()) + " bytes";

        QString msg = "Sent " + proto + " (" + size + ", " + dir + ")";
        if (!dest.isEmpty())
            msg += " to " + dest;

        Logger::instance().info(msg);
        m_statusLabel->setText(msg);
        m_statusLabel->setStyleSheet(m_styleOk);
    } else {
        Logger::instance().error("Send failed: WinDivert could not inject the packet");
        m_statusLabel->setText("Send failed: WinDivert could not inject the packet (try running as admin)");
        m_statusLabel->setStyleSheet(m_styleErr);
    }
    m_statusResetTimer->start();

    auto *w = m_editorTabs->currentWidget();
    auto it = m_tabInfo.find(w);
    if (it != m_tabInfo.end() && it->sourcePacket) {
        it->sourcePacket->rawData = result.rawData;
        it->sourcePacket->layers.clear();
        m_parserChain.parse(*it->sourcePacket);
        emit packetApplied(it->sourcePacket);
    }
}

void PacketEditorWidget::importPacketFile() {
    QString path = QFileDialog::getOpenFileName(this, "Open Packet",
        QString(), "Packet Files (*.packet);;All Files (*)");
    if (path.isEmpty()) return;

    QString text = PacketFormat::loadFromFile(path);
    if (text.isEmpty()) {
        Logger::instance().error("Packet import failed (unreadable): " + path);
        QMessageBox::warning(this, "Import Error",
            "Could not read file:\n" + path);
        return;
    }

    auto result = PacketFormat::build(text);
    if (!result.valid) {
        QString detail = result.error.isEmpty()
            ? "The file does not contain valid packet data."
            : result.error;
        Logger::instance().error("Packet import failed (invalid format): " + path + " - " + detail);
        QMessageBox::critical(this, "Import Error",
            "Failed to import packet file:\n" + path + "\n\n" + detail);
        return;
    }

    Logger::instance().info("Packet imported: " + path);
    QFileInfo fi(path);
    openTab(PacketNameUtils::displayName(fi.fileName()), text);
}

void PacketEditorWidget::exportPacketFile() {
    auto *editor = currentEditor();
    if (!editor) return;

    int idx = m_editorTabs->currentIndex();
    QString suggested = PacketNameUtils::withExtension(m_editorTabs->tabText(idx));

    QString path = QFileDialog::getSaveFileName(this, "Save Packet",
        suggested, "Packet Files (*.packet);;All Files (*)");
    if (path.isEmpty()) return;

    bool ok = PacketFormat::saveToFile(path, editor->toPlainText());
    if (!ok) {
        Logger::instance().error("Packet export failed: " + path);
        QMessageBox::warning(this, "Save Error", "Could not write file.");
        return;
    }

    Logger::instance().info("Packet exported: " + path);

    auto *w = m_editorTabs->currentWidget();
    auto it = m_tabInfo.find(w);
    if (it != m_tabInfo.end()) {
        it->dirty = false;
        QString title = m_editorTabs->tabText(idx);
        if (title.startsWith("* "))
            m_editorTabs->setTabText(idx, title.mid(2));
        int row = it->sidebarRow;
        if (row >= 0 && row < m_sidebar->count()) {
            auto *item = m_sidebar->item(row);
            QString sText = item->text();
            if (sText.startsWith("* "))
                item->setText(sText.mid(2));
            item->setData(kRoleDirty, false);
        }
    }

    m_statusLabel->setText("Saved: " + path);
    m_statusLabel->setStyleSheet(m_styleOk);
    m_statusResetTimer->start();
}

QString PacketEditorWidget::currentPacketName() const {
    if (!m_editorTabs || m_editorTabs->count() == 0) return {};
    int idx = m_editorTabs->currentIndex();
    QString title = m_editorTabs->tabText(idx);
    if (title.startsWith("* "))
        title = title.mid(2);
    return PacketNameUtils::displayName(title);
}

void PacketEditorWidget::importPacketFileFrom(const QString &path) {
    QString text = PacketFormat::loadFromFile(path);
    if (text.isEmpty()) {
        Logger::instance().error("Packet import failed (unreadable): " + path);
        QMessageBox::warning(this, "Import Error",
            "Could not read file:\n" + path);
        return;
    }

    auto result = PacketFormat::build(text);
    if (!result.valid) {
        QString detail = result.error.isEmpty()
            ? "The file does not contain valid packet data."
            : result.error;
        Logger::instance().error("Packet import failed (invalid format): " + path + " - " + detail);
        QMessageBox::critical(this, "Import Error",
            "Failed to import packet file:\n" + path + "\n\n" + detail);
        return;
    }

    Logger::instance().info("Packet imported: " + path);
    QFileInfo fi(path);
    openTab(PacketNameUtils::displayName(fi.fileName()), text);
}

void PacketEditorWidget::exportPacketFileTo(const QString &path) {
    auto *editor = currentEditor();
    if (!editor) return;

    int idx = m_editorTabs->currentIndex();

    bool ok = PacketFormat::saveToFile(path, editor->toPlainText());
    if (!ok) {
        Logger::instance().error("Packet export failed: " + path);
        QMessageBox::warning(this, "Save Error", "Could not write file.");
        return;
    }

    Logger::instance().info("Packet exported: " + path);

    auto *w = m_editorTabs->currentWidget();
    auto it = m_tabInfo.find(w);
    if (it != m_tabInfo.end()) {
        it->dirty = false;
        QString title = m_editorTabs->tabText(idx);
        if (title.startsWith("* "))
            m_editorTabs->setTabText(idx, title.mid(2));
        int row = it->sidebarRow;
        if (row >= 0 && row < m_sidebar->count()) {
            auto *item = m_sidebar->item(row);
            QString sText = item->text();
            if (sText.startsWith("* "))
                item->setText(sText.mid(2));
            item->setData(kRoleDirty, false);
        }
    }

    m_statusLabel->setText("Saved: " + path);
    m_statusLabel->setStyleSheet(m_styleOk);
    m_statusResetTimer->start();
}

void PacketEditorWidget::forwardQueuedPacket() {
    if (!m_engine) {
        Logger::instance().error("Forward failed: capture engine not initialized");
        m_statusLabel->setText("Forward failed: capture engine not initialized");
        m_statusLabel->setStyleSheet(m_styleErr);
        m_statusResetTimer->start();
        return;
    }

    auto *w = m_editorTabs->currentWidget();
    if (!w) return;
    auto it = m_tabInfo.find(w);
    if (it == m_tabInfo.end() || !it->sourcePacket || !it->sourcePacket->isIntercepted) return;

    auto result = buildCurrentPacket();
    if (!result.valid) {
        QString err = result.error.isEmpty() ? "Invalid packet data" : result.error;
        Logger::instance().error("Forward failed: " + err);
        m_statusLabel->setText("Forward failed: " + err);
        m_statusLabel->setStyleSheet(m_styleErr);
        m_statusResetTimer->start();
        return;
    }

    it->sourcePacket->layers.clear();
    it->sourcePacket->rawData = result.rawData;
    m_parserChain.parse(*it->sourcePacket);
    m_engine->editForwardInterceptedByPacket(it->sourcePacket, result.rawData);

    Logger::instance().info(QString("Queued packet forwarded (%1 bytes)").arg(result.rawData.size()));
    m_statusLabel->setText(QString("Forwarded | %1 bytes | %2")
        .arg(result.rawData.size())
        .arg(result.outbound ? "outbound" : "inbound"));
    m_statusLabel->setStyleSheet(m_styleOk);
    m_statusResetTimer->start();
    emitToolbarState();
}

void PacketEditorWidget::onCursorPositionChanged() {
    highlightFieldAtCursor();
}

void PacketEditorWidget::highlightFieldAtCursor() {
    auto *editor = currentEditor();
    if (!editor) return;

    auto *w = m_editorTabs->currentWidget();
    if (!w) return;
    auto it = m_tabInfo.find(w);
    if (it == m_tabInfo.end() || !it->sourcePacket) return;

    const auto &packet = it->sourcePacket;
    if (packet->layers.empty()) return;

    QTextCursor cursor = editor->textCursor();
    int cursorLine = cursor.blockNumber();

    QString fullText = editor->toPlainText();
    QStringList lines = fullText.split('\n');
    if (cursorLine < 0 || cursorLine >= lines.size()) return;

    QString currentLine = lines[cursorLine].trimmed();

    int colonIdx = currentLine.indexOf(':');
    if (colonIdx <= 0) return;
    if (currentLine.startsWith("//") || currentLine.startsWith("@")) return;

    QString fieldName = currentLine.left(colonIdx).trimmed();

    QString sectionName;
    for (int i = cursorLine - 1; i >= 0; --i) {
        QString ln = lines[i].trimmed();
        if (ln.endsWith("{")) {
            sectionName = ln.left(ln.length() - 1).trimmed();
            break;
        }
    }

    if (sectionName.isEmpty() || sectionName == "Payload") return;

    for (const auto &layer : packet->layers) {
        if (layer->name() != sectionName) continue;

        auto fieldList = layer->fields();
        for (const auto &field : fieldList) {
            if (field.name == fieldName && field.byteLength > 0) {
                m_hexPreview->highlightRange(field.byteOffset, field.byteLength);
                return;
            }
        }
        break;
    }
}
