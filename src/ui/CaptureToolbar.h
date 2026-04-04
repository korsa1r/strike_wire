#pragma once

#include <QToolBar>
#include <QToolButton>
#include <QComboBox>
#include <QLabel>

class CaptureToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit CaptureToolbar(QWidget *parent = nullptr);

    QToolButton *startBtn()        const { return m_startBtn; }
    QToolButton *stopBtn()         const { return m_stopBtn; }
    QToolButton *pauseBtn()        const { return m_pauseBtn; }
    QToolButton *goFirstBtn()      const { return m_goFirstBtn; }
    QToolButton *goLastBtn()       const { return m_goLastBtn; }
    QToolButton *filterBtn()       const { return m_filterBtn; }
    QToolButton *autoScrollBtn()   const { return m_autoScrollBtn; }
    QToolButton *searchBtn()       const { return m_searchBtn; }
    QToolButton *followStreamBtn() const { return m_followStreamBtn; }
    QToolButton *replayBtn()       const { return m_replayBtn; }
    QToolButton *editBtn()         const { return m_editBtn; }
    QToolButton *replayNBtn()      const { return m_replayNBtn; }
    QToolButton *tlsMitmBtn()      const { return m_tlsMitmBtn; }
    QLabel      *tlsMitmStatusLabel()   const { return m_tlsMitmStatusLabel; }
    QLabel      *interceptQueueLabel()  const { return m_interceptQueueLabel; }
    QComboBox   *modeCombo()       const { return m_modeCombo; }

    QToolButton *forwardBtn()      const { return m_forwardBtn; }
    QToolButton *dropBtn()         const { return m_dropBtn; }
    QToolButton *fwdAllBtn()       const { return m_fwdAllBtn; }
    QToolButton *dropAllBtn()      const { return m_dropAllBtn; }

    void setCaptureState(bool running, bool paused);
    void setPacketSelected(bool has, bool hasStream);
    void setInterceptQueueCount(int count);
    void setTlsConnectionCount(int count);
    void setInterceptControlsEnabled(bool enabled);
    void setInterceptSelectionEnabled(bool hasSelection);
    void setActiveFilterCount(int count);

signals:
    void startClicked();
    void stopClicked();
    void pauseClicked();
    void filterClicked();
    void searchClicked();
    void followStreamClicked();
    void replayClicked();
    void editClicked();
    void replayNClicked();
    void modeChanged(int index);
    void forwardClicked();
    void dropClicked();
    void forwardAllClicked();
    void dropAllClicked();

private:
    QComboBox   *m_modeCombo         = nullptr;
    QToolButton *m_startBtn          = nullptr;
    QToolButton *m_stopBtn           = nullptr;
    QToolButton *m_pauseBtn          = nullptr;
    QToolButton *m_goFirstBtn        = nullptr;
    QToolButton *m_goLastBtn         = nullptr;
    QToolButton *m_filterBtn         = nullptr;
    QLabel      *m_filterBadge       = nullptr;
    QToolButton *m_autoScrollBtn     = nullptr;
    QToolButton *m_searchBtn         = nullptr;
    QToolButton *m_followStreamBtn   = nullptr;
    QToolButton *m_replayBtn         = nullptr;
    QToolButton *m_editBtn           = nullptr;
    QToolButton *m_replayNBtn        = nullptr;
    QToolButton *m_tlsMitmBtn        = nullptr;
    QLabel      *m_tlsMitmStatusLabel  = nullptr;
    QLabel      *m_interceptQueueLabel = nullptr;

    void refreshStyles();

    QToolButton *m_forwardBtn        = nullptr;
    QToolButton *m_dropBtn           = nullptr;
    QToolButton *m_fwdAllBtn         = nullptr;
    QToolButton *m_dropAllBtn        = nullptr;
};
