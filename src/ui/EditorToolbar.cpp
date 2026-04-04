#include "EditorToolbar.h"
#include "ToolbarHelper.h"

EditorToolbar::EditorToolbar(QWidget *parent) : QToolBar("Editor", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_newBtn       = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/add-rule.svg"),   "New Packet");
    m_undoBtn      = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/undo.svg"),       "Undo (Ctrl+Z)");
    m_redoBtn      = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/redo.svg"),       "Redo (Ctrl+Y)");
    m_cutBtn       = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/cut.svg"),        "Cut (Ctrl+X)");
    m_copyBtn      = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/copy.svg"),       "Copy (Ctrl+C)");
    m_pasteBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/paste.svg"),      "Paste (Ctrl+V)");
    m_selectAllBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/select-all.svg"), "Select All (Ctrl+A)");
    m_renameBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/rename.svg"),     "Rename Packet");
    m_closeBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/close-tab.svg"),  "Close Tab");
    m_deleteBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/clear.svg"),      "Delete Packet");
    m_sendBtn      = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/send.svg"),       "Send Packet");
    m_fwdQueueBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/forward-queue.svg"), "Forward Queued Packet", false, false);

    addWidget(m_newBtn);
    addSeparator();
    addWidget(m_undoBtn);
    addWidget(m_redoBtn);
    addSeparator();
    addWidget(m_cutBtn);
    addWidget(m_copyBtn);
    addWidget(m_pasteBtn);
    addWidget(m_selectAllBtn);
    addSeparator();
    addWidget(m_renameBtn);
    addWidget(m_closeBtn);
    addWidget(m_deleteBtn);
    addSeparator();
    addWidget(m_sendBtn);
    addWidget(m_fwdQueueBtn);

    connect(m_undoBtn,      &QToolButton::clicked, this, &EditorToolbar::undoClicked);
    connect(m_redoBtn,      &QToolButton::clicked, this, &EditorToolbar::redoClicked);
    connect(m_cutBtn,       &QToolButton::clicked, this, &EditorToolbar::cutClicked);
    connect(m_copyBtn,      &QToolButton::clicked, this, &EditorToolbar::copyClicked);
    connect(m_pasteBtn,     &QToolButton::clicked, this, &EditorToolbar::pasteClicked);
    connect(m_selectAllBtn, &QToolButton::clicked, this, &EditorToolbar::selectAllClicked);
    connect(m_renameBtn,    &QToolButton::clicked, this, &EditorToolbar::renameClicked);
    connect(m_closeBtn,     &QToolButton::clicked, this, &EditorToolbar::closeClicked);
    connect(m_deleteBtn,    &QToolButton::clicked, this, &EditorToolbar::deleteClicked);
    connect(m_newBtn,       &QToolButton::clicked, this, &EditorToolbar::newClicked);
    connect(m_sendBtn,      &QToolButton::clicked, this, &EditorToolbar::sendClicked);
    connect(m_fwdQueueBtn,  &QToolButton::clicked, this, &EditorToolbar::fwdQueueClicked);
}

void EditorToolbar::updateState(bool hasDoc, bool canUndo, bool canRedo, bool isQueued) {
    m_undoBtn->setEnabled(canUndo);
    m_redoBtn->setEnabled(canRedo);
    m_cutBtn->setEnabled(hasDoc);
    m_copyBtn->setEnabled(hasDoc);
    m_pasteBtn->setEnabled(hasDoc);
    m_selectAllBtn->setEnabled(hasDoc);
    m_renameBtn->setEnabled(hasDoc);
    m_closeBtn->setEnabled(hasDoc);
    m_deleteBtn->setEnabled(hasDoc);
    m_sendBtn->setEnabled(hasDoc);
    m_fwdQueueBtn->setEnabled(hasDoc && isQueued);
}
