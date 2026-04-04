#include "CaptureToolbar.h"
#include "ToolbarHelper.h"
#include "settings/AppSettings.h"

CaptureToolbar::CaptureToolbar(QWidget *parent) : QToolBar("Packets", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_modeCombo = new QComboBox(this);
    m_modeCombo->addItem(QIcon(QStringLiteral(":/icons/mode-sniff.svg")), QString());
    m_modeCombo->addItem(QIcon(QStringLiteral(":/icons/mode-intercept.svg")), QString());
    m_modeCombo->setCurrentIndex(0);
    m_modeCombo->setToolTip("Capture mode: Sniff (passive) or Intercept (divert + reinject)");
    m_modeCombo->setIconSize(QSize(16, 16));
    m_modeCombo->setFixedWidth(48);
    addWidget(m_modeCombo);
    addSeparator();

    m_startBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/start.svg"),    "Start Capture (F5)");
    m_stopBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/stop.svg"),     "Stop Capture (Shift+F5)", false, false);
    m_pauseBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/pause.svg"),    "Pause Capture (F6)", false, false);
    m_goFirstBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/go-first.svg"), "Go to First Packet");
    m_goLastBtn   = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/go-last.svg"),  "Go to Last Packet");
    m_filterBtn   = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/filter.svg"),   "Manage Filters");
    m_autoScrollBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/auto-scroll.svg"), "Auto-scroll", true);
    m_searchBtn   = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/search.svg"),   "Search Packets (Ctrl+F)");

    m_filterBadge = new QLabel(m_filterBtn);
    m_filterBadge->setAlignment(Qt::AlignCenter);
    m_filterBadge->setFixedSize(14, 14);
    m_filterBadge->move(12, -2);
    m_filterBadge->setVisible(false);

    m_interceptQueueLabel = new QLabel(this);
    m_interceptQueueLabel->setVisible(false);

    m_followStreamBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/follow-stream.svg"), "Follow Stream", false, false);
    m_replayBtn   = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/replay.svg"),       "Replay Packet", false, false);
    m_editBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/edit-replay.svg"),   "Edit", false, false);
    m_replayNBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/replay-n.svg"),     "Replay N Times", false, false);

    m_forwardBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/forward-queue.svg"), "Forward (F)", false, false);
    m_fwdAllBtn   = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/forward-all.svg"), "Forward All (Shift+F)", false, false);
    m_dropBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/drop.svg"),         "Drop (D)", false, false);
    m_dropAllBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/drop-all.svg"),     "Drop All (Shift+D)", false, false);

    m_tlsMitmBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/tls.svg"), "Toggle TLS/HTTPS MITM (Ctrl+Shift+T)", true);
    m_tlsMitmStatusLabel = new QLabel(this);
    m_tlsMitmStatusLabel->setVisible(false);

    addWidget(m_startBtn);
    addWidget(m_stopBtn);
    addWidget(m_pauseBtn);
    addSeparator();
    addWidget(m_goFirstBtn);
    addWidget(m_goLastBtn);
    addSeparator();
    addWidget(m_filterBtn);
    addSeparator();
    addWidget(m_autoScrollBtn);
    addWidget(m_searchBtn);
    addSeparator();
    addWidget(m_followStreamBtn);
    addWidget(m_replayBtn);
    addWidget(m_editBtn);
    addWidget(m_replayNBtn);
    addSeparator();
    addWidget(m_forwardBtn);
    addWidget(m_fwdAllBtn);
    addWidget(m_dropBtn);
    addWidget(m_dropAllBtn);
    addWidget(m_interceptQueueLabel);
    addSeparator();
    addWidget(m_tlsMitmBtn);
    addWidget(m_tlsMitmStatusLabel);

    connect(m_startBtn,        &QToolButton::clicked, this, &CaptureToolbar::startClicked);
    connect(m_stopBtn,         &QToolButton::clicked, this, &CaptureToolbar::stopClicked);
    connect(m_pauseBtn,        &QToolButton::clicked, this, &CaptureToolbar::pauseClicked);
    connect(m_filterBtn,       &QToolButton::clicked, this, &CaptureToolbar::filterClicked);
    connect(m_searchBtn,       &QToolButton::clicked, this, &CaptureToolbar::searchClicked);
    connect(m_followStreamBtn, &QToolButton::clicked, this, &CaptureToolbar::followStreamClicked);
    connect(m_replayBtn,       &QToolButton::clicked, this, &CaptureToolbar::replayClicked);
    connect(m_editBtn,         &QToolButton::clicked, this, &CaptureToolbar::editClicked);
    connect(m_replayNBtn,      &QToolButton::clicked, this, &CaptureToolbar::replayNClicked);
    connect(m_forwardBtn,      &QToolButton::clicked, this, &CaptureToolbar::forwardClicked);
    connect(m_fwdAllBtn,       &QToolButton::clicked, this, &CaptureToolbar::forwardAllClicked);
    connect(m_dropBtn,         &QToolButton::clicked, this, &CaptureToolbar::dropClicked);
    connect(m_dropAllBtn,      &QToolButton::clicked, this, &CaptureToolbar::dropAllClicked);
    connect(m_modeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &CaptureToolbar::modeChanged);

    refreshStyles();
    connect(&AppSettings::instance(), &AppSettings::settingsChanged,
            this, &CaptureToolbar::refreshStyles);
}

void CaptureToolbar::setCaptureState(bool running, bool paused) {
    m_startBtn->setEnabled(!running);
    m_stopBtn->setEnabled(running);
    m_pauseBtn->setEnabled(running);
    m_modeCombo->setEnabled(!running);

    if (running && paused) {
        m_pauseBtn->setIcon(QIcon(QStringLiteral(":/icons/resume.svg")));
        m_pauseBtn->setToolTip("Resume Capture (F6)");
    } else {
        m_pauseBtn->setIcon(QIcon(QStringLiteral(":/icons/pause.svg")));
        m_pauseBtn->setToolTip("Pause Capture (F6)");
    }
}

void CaptureToolbar::setPacketSelected(bool has, bool hasStream) {
    m_followStreamBtn->setEnabled(hasStream);
    m_replayBtn->setEnabled(has);
    m_editBtn->setEnabled(has);
    m_replayNBtn->setEnabled(has);
}

void CaptureToolbar::setInterceptQueueCount(int count) {
    m_interceptQueueLabel->setText(count > 0 ? QString(" Q:%1 ").arg(count) : "");
    m_interceptQueueLabel->setVisible(count > 0);
}

void CaptureToolbar::setTlsConnectionCount(int count) {
    if (count > 0) {
        m_tlsMitmStatusLabel->setText(QString(" TLS:%1 ").arg(count));
        m_tlsMitmStatusLabel->setVisible(true);
    } else {
        m_tlsMitmStatusLabel->setVisible(false);
    }
}

void CaptureToolbar::setInterceptControlsEnabled(bool enabled) {
    m_fwdAllBtn->setEnabled(enabled);
    m_dropAllBtn->setEnabled(enabled);
    if (!enabled) {
        m_forwardBtn->setEnabled(false);
        m_dropBtn->setEnabled(false);
    }
}

void CaptureToolbar::setInterceptSelectionEnabled(bool hasSelection) {
    bool isIntercept = (m_modeCombo->currentIndex() == 1);
    m_forwardBtn->setEnabled(isIntercept && hasSelection);
    m_dropBtn->setEnabled(isIntercept && hasSelection);
}

void CaptureToolbar::setActiveFilterCount(int count) {
    if (count > 0) {
        m_filterBadge->setText(QString::number(count));
        m_filterBadge->setVisible(true);
        m_filterBadge->move(12, -2);
    } else {
        m_filterBadge->setVisible(false);
    }
}

void CaptureToolbar::refreshStyles() {
    auto tc = AppSettings::currentColors();
    m_modeCombo->setStyleSheet(
        QString("QComboBox { background: %1; color: %2; border: 1px solid %3;"
                "  border-radius: 3px; padding: 2px 0px 2px 15px; }"
                "QComboBox::drop-down { width: 0px; border: none; }"
                "QComboBox::down-arrow { image: none; width: 0; height: 0; }"
                "QComboBox QAbstractItemView { background: %4; color: %2;"
                "  selection-background-color: %3; }")
            .arg(tc.surface0, tc.text, tc.surface1, tc.mantle));
    m_interceptQueueLabel->setStyleSheet(
        QString("color: %1; font-weight: bold;").arg(tc.red));
    m_tlsMitmStatusLabel->setStyleSheet(
        QString("color: %1; font-weight: bold;").arg(tc.yellow));
    m_filterBadge->setStyleSheet(QString(
        "background-color: %1; color: %2; font-size: 9px; "
        "font-weight: bold; border-radius: 7px;")
            .arg(tc.green, tc.base));
}
