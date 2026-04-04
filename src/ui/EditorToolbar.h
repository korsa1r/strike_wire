#pragma once

#include <QToolBar>
#include <QToolButton>

class EditorToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit EditorToolbar(QWidget *parent = nullptr);

    QToolButton *fwdQueueBtn() const { return m_fwdQueueBtn; }

    void updateState(bool hasDoc, bool canUndo, bool canRedo, bool isQueued);

signals:
    void undoClicked();
    void redoClicked();
    void cutClicked();
    void copyClicked();
    void pasteClicked();
    void selectAllClicked();
    void renameClicked();
    void closeClicked();
    void deleteClicked();
    void newClicked();
    void sendClicked();
    void fwdQueueClicked();

private:
    QToolButton *m_undoBtn      = nullptr;
    QToolButton *m_redoBtn      = nullptr;
    QToolButton *m_cutBtn       = nullptr;
    QToolButton *m_copyBtn      = nullptr;
    QToolButton *m_pasteBtn     = nullptr;
    QToolButton *m_selectAllBtn = nullptr;
    QToolButton *m_renameBtn    = nullptr;
    QToolButton *m_closeBtn     = nullptr;
    QToolButton *m_deleteBtn    = nullptr;
    QToolButton *m_newBtn       = nullptr;
    QToolButton *m_sendBtn      = nullptr;
    QToolButton *m_fwdQueueBtn  = nullptr;
};
