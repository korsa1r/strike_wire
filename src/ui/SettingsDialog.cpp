#include "SettingsDialog.h"
#include "settings/AppSettings.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QMessageBox>
#include <QScrollArea>
#include <QIcon>

static QWidget *scrollWrap(QWidget *inner) {
    auto *scroll = new QScrollArea;
    scroll->setWidget(inner);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    return scroll;
}

static QGroupBox *group(const QString &title, QLayout *layout) {
    auto *g = new QGroupBox(title);
    g->setLayout(layout);
    return g;
}

SettingsDialog::SettingsDialog(QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle("Settings");
    setMinimumSize(740, 540);
    resize(800, 600);

    auto *root = new QVBoxLayout(this);

    auto *body = new QHBoxLayout;
    root->addLayout(body, 1);

    m_sidebar = new QListWidget;
    m_sidebar->setViewMode(QListView::ListMode);
    m_sidebar->setIconSize(QSize(20, 20));
    m_sidebar->setSpacing(2);
    m_sidebar->setFixedWidth(170);
    m_sidebar->setFrameShape(QFrame::NoFrame);
    m_sidebar->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto stc = AppSettings::currentColors();
    QColor sidebarAccent(stc.accent);
    m_sidebar->setStyleSheet(
        QString("QListWidget { background: transparent; outline: none; }"
                "QListWidget::item {"
                "    padding: 8px 12px;"
                "    border-radius: 6px;"
                "    margin: 1px 4px;"
                "}"
                "QListWidget::item:selected {"
                "    background-color: rgba(%1, %2, %3, 0.15);"
                "    color: %4;"
                "}"
                "QListWidget::item:hover:!selected {"
                "    background-color: rgba(255, 255, 255, 0.05);"
                "}")
            .arg(sidebarAccent.red()).arg(sidebarAccent.green())
            .arg(sidebarAccent.blue()).arg(stc.accent)
    );

    m_stack = new QStackedWidget;

    body->addWidget(m_sidebar);
    body->addWidget(m_stack, 1);

    auto *appearanceW    = new QWidget;
    auto *performanceW   = new QWidget;
    auto *captureW       = new QWidget;
    auto *networkW       = new QWidget;
    auto *accessibilityW = new QWidget;
    auto *hexviewW       = new QWidget;
    auto *exportW        = new QWidget;

    buildAppearanceTab(appearanceW);
    buildPerformanceTab(performanceW);
    buildCaptureTab(captureW);
    buildNetworkTab(networkW);
    buildAccessibilityTab(accessibilityW);
    buildHexViewTab(hexviewW);
    buildExportTab(exportW);

    struct TabInfo { const char *icon; const char *label; QWidget *page; };
    TabInfo tabs[] = {
        { ":/icons/settings-appearance.svg",    "Appearance",    appearanceW },
        { ":/icons/settings-performance.svg",   "Performance",   performanceW },
        { ":/icons/settings-capture.svg",       "Capture",       captureW },
        { ":/icons/settings-network.svg",       "Network",       networkW },
        { ":/icons/settings-accessibility.svg", "Accessibility", accessibilityW },
        { ":/icons/settings-hexview.svg",       "Hex View",      hexviewW },
        { ":/icons/settings-export.svg",        "Export",        exportW },
    };

    for (auto &t : tabs) {
        auto *item = new QListWidgetItem(QIcon(t.icon), t.label);
        item->setSizeHint(QSize(160, 36));
        m_sidebar->addItem(item);
        m_stack->addWidget(scrollWrap(t.page));
    }

    connect(m_sidebar, &QListWidget::currentRowChanged,
            m_stack, &QStackedWidget::setCurrentIndex);
    m_sidebar->setCurrentRow(0);

    auto *btnRow = new QHBoxLayout;
    m_defaultsBtn = new QPushButton("Revert to Defaults");
    m_closeBtn    = new QPushButton("Close");
    auto tc = AppSettings::currentColors();
    m_applyBtn    = new QPushButton("Apply");
    m_applyBtn->setDefault(true);
    m_applyBtn->setStyleSheet(
        QString("QPushButton { background-color: %1; color: %2; font-weight: bold; }"
                "QPushButton:hover { background-color: %3; }")
            .arg(tc.accent, tc.base,
                 QColor(tc.accent).lighter(120).name()));

    btnRow->addWidget(m_defaultsBtn);
    btnRow->addStretch();
    btnRow->addWidget(m_closeBtn);
    btnRow->addWidget(m_applyBtn);
    root->addLayout(btnRow);

    connect(m_applyBtn,    &QPushButton::clicked, this, &SettingsDialog::onApply);
    connect(m_closeBtn,    &QPushButton::clicked, this, &QDialog::close);
    connect(m_defaultsBtn, &QPushButton::clicked, this, &SettingsDialog::onRevertToDefaults);

    loadFromSettings();
}

void SettingsDialog::buildAppearanceTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *themeForm = new QFormLayout;
    m_appearance.themeCb = new QComboBox;
    m_appearance.themeCb->addItem("Catppuccin Mocha (Dark)", 0);
    m_appearance.themeCb->addItem("Catppuccin Latte (Light)", 1);
    m_appearance.themeCb->addItem("Nord",     2);
    m_appearance.themeCb->addItem("Dracula",  3);
    m_appearance.themeCb->addItem("Solarized", 4);
    themeForm->addRow("Theme:", m_appearance.themeCb);

    m_appearance.accentEdit = new QLineEdit;
    m_appearance.accentEdit->setPlaceholderText("#89b4fa");
    m_appearance.accentEdit->setMaximumWidth(120);
    themeForm->addRow("Accent color (hex):", m_appearance.accentEdit);

    layout->addWidget(group("Theme", themeForm));

    auto *fontForm = new QFormLayout;
    m_appearance.uiFontCb = new QFontComboBox;
    fontForm->addRow("UI font family:", m_appearance.uiFontCb);
    m_appearance.uiFontSizeSb = new QSpinBox;
    m_appearance.uiFontSizeSb->setRange(8, 30);
    m_appearance.uiFontSizeSb->setSuffix(" px");
    fontForm->addRow("UI font size:", m_appearance.uiFontSizeSb);
    m_appearance.monoFontCb = new QFontComboBox;
    m_appearance.monoFontCb->setFontFilters(QFontComboBox::MonospacedFonts);
    fontForm->addRow("Monospace font:", m_appearance.monoFontCb);
    m_appearance.monoFontSizeSb = new QSpinBox;
    m_appearance.monoFontSizeSb->setRange(8, 30);
    m_appearance.monoFontSizeSb->setSuffix(" px");
    fontForm->addRow("Monospace size:", m_appearance.monoFontSizeSb);

    layout->addWidget(group("Fonts", fontForm));

    auto *layoutForm = new QFormLayout;
    m_appearance.toolbarTextCk = new QCheckBox("Show text labels next to toolbar icons");
    layoutForm->addRow(m_appearance.toolbarTextCk);
    m_appearance.iconSizeSb = new QSpinBox;
    m_appearance.iconSizeSb->setRange(12, 48);
    m_appearance.iconSizeSb->setSuffix(" px");
    layoutForm->addRow("Toolbar icon size:", m_appearance.iconSizeSb);
    m_appearance.rowHeightSb = new QSpinBox;
    m_appearance.rowHeightSb->setRange(16, 60);
    m_appearance.rowHeightSb->setSuffix(" px");
    layoutForm->addRow("Packet row height:", m_appearance.rowHeightSb);
    m_appearance.statusBarCk = new QCheckBox("Show status bar");
    layoutForm->addRow(m_appearance.statusBarCk);
    m_appearance.menuBarCk = new QCheckBox("Show menu bar");
    layoutForm->addRow(m_appearance.menuBarCk);

    layout->addWidget(group("Layout", layoutForm));
    layout->addStretch();
}

void SettingsDialog::buildPerformanceTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *bufForm = new QFormLayout;
    m_perf.maxPacketsSb = new QSpinBox;
    m_perf.maxPacketsSb->setRange(1000, 10000000);
    m_perf.maxPacketsSb->setSingleStep(10000);
    m_perf.maxPacketsSb->setSuffix(" packets");
    bufForm->addRow("Max packets in memory:", m_perf.maxPacketsSb);

    layout->addWidget(group("Packet Buffer", bufForm));

    auto *uiForm = new QFormLayout;
    m_perf.refreshMsSb = new QSpinBox;
    m_perf.refreshMsSb->setRange(16, 2000);
    m_perf.refreshMsSb->setSuffix(" ms");
    uiForm->addRow("UI refresh interval:", m_perf.refreshMsSb);
    m_perf.reassemblyMsSb = new QSpinBox;
    m_perf.reassemblyMsSb->setRange(50, 5000);
    m_perf.reassemblyMsSb->setSuffix(" ms");
    uiForm->addRow("Stream reassembly interval:", m_perf.reassemblyMsSb);

    layout->addWidget(group("UI Refresh", uiForm));

    auto *tsForm = new QFormLayout;
    m_perf.tsCacheCountSb = new QSpinBox;
    m_perf.tsCacheCountSb->setRange(1, 10000);
    m_perf.tsCacheCountSb->setSuffix(" packets");
    tsForm->addRow("Timestamp refresh count:", m_perf.tsCacheCountSb);
    m_perf.tsCacheMsSb = new QSpinBox;
    m_perf.tsCacheMsSb->setRange(1, 1000);
    m_perf.tsCacheMsSb->setSuffix(" ms");
    tsForm->addRow("Timestamp refresh time:", m_perf.tsCacheMsSb);

    layout->addWidget(group("Timestamp Caching", tsForm));

    auto *wdForm = new QFormLayout;
    m_perf.wdQueueLenSb = new QSpinBox;
    m_perf.wdQueueLenSb->setRange(512, 65535);
    wdForm->addRow("WinDivert queue length:", m_perf.wdQueueLenSb);
    m_perf.wdQueueSizeSb = new QSpinBox;
    m_perf.wdQueueSizeSb->setRange(1048576, 134217728);
    m_perf.wdQueueSizeSb->setSingleStep(1048576);
    m_perf.wdQueueSizeSb->setSuffix(" bytes");
    wdForm->addRow("WinDivert queue size:", m_perf.wdQueueSizeSb);
    m_perf.wdQueueTimeSb = new QSpinBox;
    m_perf.wdQueueTimeSb->setRange(1000, 60000);
    m_perf.wdQueueTimeSb->setSuffix(" ms");
    wdForm->addRow("WinDivert queue timeout:", m_perf.wdQueueTimeSb);

    layout->addWidget(group("WinDivert Driver", wdForm));

    auto *procForm = new QFormLayout;
    m_perf.resolveProcessCk = new QCheckBox("Resolve process names for each packet");
    procForm->addRow(m_perf.resolveProcessCk);
    m_perf.processRefreshSb = new QSpinBox;
    m_perf.processRefreshSb->setRange(100, 10000);
    m_perf.processRefreshSb->setSuffix(" ms");
    procForm->addRow("Process table refresh:", m_perf.processRefreshSb);

    layout->addWidget(group("Process Resolution", procForm));
    layout->addStretch();
}

void SettingsDialog::buildCaptureTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *form = new QFormLayout;
    m_capture.defaultFilterEdit = new QLineEdit;
    m_capture.defaultFilterEdit->setPlaceholderText("e.g. tcp or udp");
    form->addRow("Default capture filter:", m_capture.defaultFilterEdit);

    m_capture.snapLenSb = new QSpinBox;
    m_capture.snapLenSb->setRange(64, 65535);
    m_capture.snapLenSb->setSuffix(" bytes");
    form->addRow("Snap length:", m_capture.snapLenSb);

    m_capture.autoStartCk = new QCheckBox("Automatically start capture on launch");
    form->addRow(m_capture.autoStartCk);
    m_capture.autoScrollCk = new QCheckBox("Auto-scroll to newest packet during capture");
    form->addRow(m_capture.autoScrollCk);
    m_capture.promiscuousCk = new QCheckBox("Promiscuous mode (capture all traffic on segment)");
    form->addRow(m_capture.promiscuousCk);

    layout->addWidget(group("Capture Defaults", form));
    layout->addStretch();
}

void SettingsDialog::buildNetworkTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *protoLayout = new QVBoxLayout;
    auto *infoLabel = new QLabel("Enable or disable protocol parsers. Disabling unused parsers improves performance.");
    infoLabel->setWordWrap(true);
    infoLabel->setStyleSheet("font-style: italic; opacity: 0.7;");
    protoLayout->addWidget(infoLabel);
    m_network.parseDnsCk  = new QCheckBox("DNS");
    m_network.parseHttpCk = new QCheckBox("HTTP");
    m_network.parseTlsCk  = new QCheckBox("TLS / HTTPS");
    m_network.parseDhcpCk = new QCheckBox("DHCP");
    m_network.parseFtpCk  = new QCheckBox("FTP");
    m_network.parseSmtpCk = new QCheckBox("SMTP");
    m_network.parseWsCk   = new QCheckBox("WebSocket");
    m_network.parseSshCk  = new QCheckBox("SSH");
    protoLayout->addWidget(m_network.parseDnsCk);
    protoLayout->addWidget(m_network.parseHttpCk);
    protoLayout->addWidget(m_network.parseTlsCk);
    protoLayout->addWidget(m_network.parseDhcpCk);
    protoLayout->addWidget(m_network.parseFtpCk);
    protoLayout->addWidget(m_network.parseSmtpCk);
    protoLayout->addWidget(m_network.parseWsCk);
    protoLayout->addWidget(m_network.parseSshCk);

    layout->addWidget(group("Protocol Parsers", protoLayout));

    auto *tlsLayout = new QVBoxLayout;
    auto *tlsInfoLabel = new QLabel(
        "Ports to intercept when TLS MITM is active. Comma-separated. "
        "Changes apply on next TLS MITM toggle.");
    tlsInfoLabel->setWordWrap(true);
    tlsInfoLabel->setStyleSheet("font-style: italic; opacity: 0.7;");
    tlsLayout->addWidget(tlsInfoLabel);
    m_network.tlsPortsEdit = new QLineEdit;
    m_network.tlsPortsEdit->setPlaceholderText("443, 853, 993, 995, ...");
    tlsLayout->addWidget(m_network.tlsPortsEdit);
    auto *tlsResetBtn = new QPushButton("Reset to defaults");
    connect(tlsResetBtn, &QPushButton::clicked, this, [this]() {
        QStringList portStrs;
        for (uint16_t p : AppSettings::defaultTlsPorts())
            portStrs << QString::number(p);
        m_network.tlsPortsEdit->setText(portStrs.join(", "));
    });
    tlsLayout->addWidget(tlsResetBtn);
    layout->addWidget(group("TLS Interception", tlsLayout));

    auto *exclLayout = new QVBoxLayout;
    auto *exclInfoLabel = new QLabel(
        "Hostnames to exclude from TLS MITM interception. Comma-separated. "
        "Supports wildcards (e.g. *.example.com). Excluded traffic passes through unmodified.");
    exclInfoLabel->setWordWrap(true);
    exclInfoLabel->setStyleSheet("font-style: italic; opacity: 0.7;");
    exclLayout->addWidget(exclInfoLabel);
    m_network.tlsExclusionsEdit = new QLineEdit;
    m_network.tlsExclusionsEdit->setPlaceholderText("*.bank.com, sensitive.example.org, ...");
    exclLayout->addWidget(m_network.tlsExclusionsEdit);
    layout->addWidget(group("TLS MITM Exclusions", exclLayout));

    auto *miscForm = new QFormLayout;
    m_network.resolveHostsCk = new QCheckBox("Resolve hostnames via reverse DNS");
    miscForm->addRow(m_network.resolveHostsCk);
    m_network.streamMaxSegSb = new QSpinBox;
    m_network.streamMaxSegSb->setRange(1000, 500000);
    m_network.streamMaxSegSb->setSingleStep(1000);
    m_network.streamMaxSegSb->setSuffix(" segments");
    miscForm->addRow("Max stream segments:", m_network.streamMaxSegSb);

    layout->addWidget(group("Miscellaneous", miscForm));
    layout->addStretch();
}

void SettingsDialog::buildAccessibilityTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *visualForm = new QFormLayout;
    m_access.highContrastCk = new QCheckBox("High contrast mode");
    visualForm->addRow(m_access.highContrastCk);
    m_access.focusHighlightCk = new QCheckBox("Show focus highlight ring on active widgets");
    visualForm->addRow(m_access.focusHighlightCk);
    m_access.blinkCaretCk = new QCheckBox("Blinking text cursor");
    visualForm->addRow(m_access.blinkCaretCk);

    layout->addWidget(group("Visual", visualForm));

    auto *motionForm = new QFormLayout;
    m_access.animationsCk = new QCheckBox("Enable animations");
    motionForm->addRow(m_access.animationsCk);
    m_access.animDurationSb = new QSpinBox;
    m_access.animDurationSb->setRange(0, 2000);
    m_access.animDurationSb->setSuffix(" ms");
    motionForm->addRow("Animation duration:", m_access.animDurationSb);
    m_access.scrollSpeedSb = new QDoubleSpinBox;
    m_access.scrollSpeedSb->setRange(0.1, 5.0);
    m_access.scrollSpeedSb->setSingleStep(0.1);
    m_access.scrollSpeedSb->setSuffix("x");
    motionForm->addRow("Scroll speed multiplier:", m_access.scrollSpeedSb);

    layout->addWidget(group("Motion", motionForm));

    auto *tipForm = new QFormLayout;
    m_access.tooltipsCk = new QCheckBox("Show tooltips");
    tipForm->addRow(m_access.tooltipsCk);
    m_access.tooltipDelaySb = new QSpinBox;
    m_access.tooltipDelaySb->setRange(0, 5000);
    m_access.tooltipDelaySb->setSuffix(" ms");
    tipForm->addRow("Tooltip delay:", m_access.tooltipDelaySb);

    layout->addWidget(group("Tooltips", tipForm));

    auto *confirmForm = new QFormLayout;
    m_access.confirmClearCk = new QCheckBox("Confirm before clearing packets");
    confirmForm->addRow(m_access.confirmClearCk);

    layout->addWidget(group("Confirmations", confirmForm));
    layout->addStretch();
}

void SettingsDialog::buildHexViewTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *form = new QFormLayout;
    m_hexView.hexBplSb = new QSpinBox;
    m_hexView.hexBplSb->setRange(8, 64);
    m_hexView.hexBplSb->setSuffix(" bytes");
    form->addRow("Bytes per line:", m_hexView.hexBplSb);
    m_hexView.hexAsciiCk = new QCheckBox("Show ASCII column");
    form->addRow(m_hexView.hexAsciiCk);
    m_hexView.hexUpperCk = new QCheckBox("Uppercase hex digits");
    form->addRow(m_hexView.hexUpperCk);

    layout->addWidget(group("Hex View Display", form));
    layout->addStretch();
}

void SettingsDialog::buildExportTab(QWidget *tab) {
    auto *layout = new QVBoxLayout(tab);

    auto *form = new QFormLayout;
    m_export.exportFormatCb = new QComboBox;
    m_export.exportFormatCb->addItem("Classic pcap (.pcap)", 0);
    m_export.exportFormatCb->addItem("pcapng (.pcapng)", 1);
    form->addRow("Default export format:", m_export.exportFormatCb);
    m_export.exportFilteredCk = new QCheckBox("Export only packets matching the current display filter");
    form->addRow(m_export.exportFilteredCk);

    layout->addWidget(group("Export Defaults", form));
    layout->addStretch();
}

void SettingsDialog::loadFromSettings() {
    auto &s = AppSettings::instance();

    m_appearance.themeCb->setCurrentIndex(static_cast<int>(s.theme));
    m_appearance.accentEdit->setText(s.accentColor);
    m_appearance.uiFontSizeSb->setValue(s.uiFontSize);
    if (!s.uiFontFamily.isEmpty())
        m_appearance.uiFontCb->setCurrentFont(QFont(s.uiFontFamily));
    m_appearance.monoFontSizeSb->setValue(s.monoFontSize);
    m_appearance.monoFontCb->setCurrentFont(QFont(s.monoFontFamily));
    m_appearance.toolbarTextCk->setChecked(s.showToolbarText);
    m_appearance.iconSizeSb->setValue(s.toolbarIconSize);
    m_appearance.statusBarCk->setChecked(s.showStatusBar);
    m_appearance.menuBarCk->setChecked(s.showMenuBar);
    m_appearance.rowHeightSb->setValue(s.rowHeight);

    m_perf.maxPacketsSb->setValue(s.maxPackets);
    m_perf.refreshMsSb->setValue(s.uiRefreshIntervalMs);
    m_perf.reassemblyMsSb->setValue(s.reassemblyIntervalMs);
    m_perf.tsCacheCountSb->setValue(s.timestampCacheCount);
    m_perf.tsCacheMsSb->setValue(s.timestampCacheMs);
    m_perf.wdQueueLenSb->setValue(s.windivertQueueLen);
    m_perf.wdQueueSizeSb->setValue(s.windivertQueueSize);
    m_perf.wdQueueTimeSb->setValue(s.windivertQueueTime);
    m_perf.resolveProcessCk->setChecked(s.resolveProcessNames);
    m_perf.processRefreshSb->setValue(s.processRefreshMs);

    m_capture.defaultFilterEdit->setText(s.defaultCaptureFilter);
    m_capture.autoStartCk->setChecked(s.autoStartCapture);
    m_capture.autoScrollCk->setChecked(s.autoScrollOnCapture);
    m_capture.promiscuousCk->setChecked(s.promiscuousMode);
    m_capture.snapLenSb->setValue(s.snapLength);

    m_network.parseDnsCk->setChecked(s.parseDns);
    m_network.parseHttpCk->setChecked(s.parseHttp);
    m_network.parseTlsCk->setChecked(s.parseTls);
    m_network.parseDhcpCk->setChecked(s.parseDhcp);
    m_network.parseFtpCk->setChecked(s.parseFtp);
    m_network.parseSmtpCk->setChecked(s.parseSmtp);
    m_network.parseWsCk->setChecked(s.parseWebSocket);
    m_network.parseSshCk->setChecked(s.parseSsh);
    m_network.resolveHostsCk->setChecked(s.resolveHostnames);
    m_network.streamMaxSegSb->setValue(s.streamMaxSegments);

    {
        QStringList portStrs;
        for (uint16_t p : s.tlsInterceptPorts)
            portStrs << QString::number(p);
        m_network.tlsPortsEdit->setText(portStrs.join(", "));
    }

    m_network.tlsExclusionsEdit->setText(s.tlsMitmExclusions.join(", "));

    m_access.highContrastCk->setChecked(s.highContrast);
    m_access.animationsCk->setChecked(s.animationsEnabled);
    m_access.animDurationSb->setValue(s.animationDurationMs);
    m_access.blinkCaretCk->setChecked(s.blinkCaret);
    m_access.scrollSpeedSb->setValue(s.scrollSpeed);
    m_access.focusHighlightCk->setChecked(s.focusHighlight);
    m_access.tooltipsCk->setChecked(s.tooltipsEnabled);
    m_access.tooltipDelaySb->setValue(s.tooltipDelayMs);
    m_access.confirmClearCk->setChecked(s.confirmOnClear);

    m_hexView.hexBplSb->setValue(s.hexBytesPerLine);
    m_hexView.hexAsciiCk->setChecked(s.hexShowAscii);
    m_hexView.hexUpperCk->setChecked(s.hexUppercase);

    m_export.exportFormatCb->setCurrentIndex(static_cast<int>(s.defaultExportFormat));
    m_export.exportFilteredCk->setChecked(s.exportOnlyFiltered);
}

void SettingsDialog::onApply() {
    auto &s = AppSettings::instance();

    s.theme           = static_cast<AppSettings::Theme>(m_appearance.themeCb->currentIndex());
    s.accentColor     = m_appearance.accentEdit->text().trimmed();
    if (s.accentColor.isEmpty()) s.accentColor = "#89b4fa";
    s.uiFontSize      = m_appearance.uiFontSizeSb->value();
    s.uiFontFamily    = m_appearance.uiFontCb->currentFont().family();
    s.monoFontSize    = m_appearance.monoFontSizeSb->value();
    s.monoFontFamily  = m_appearance.monoFontCb->currentFont().family();
    s.showToolbarText = m_appearance.toolbarTextCk->isChecked();
    s.toolbarIconSize = m_appearance.iconSizeSb->value();
    s.showStatusBar   = m_appearance.statusBarCk->isChecked();
    s.showMenuBar     = m_appearance.menuBarCk->isChecked();
    s.rowHeight       = m_appearance.rowHeightSb->value();

    s.maxPackets           = m_perf.maxPacketsSb->value();
    s.uiRefreshIntervalMs  = m_perf.refreshMsSb->value();
    s.reassemblyIntervalMs = m_perf.reassemblyMsSb->value();
    s.timestampCacheCount  = m_perf.tsCacheCountSb->value();
    s.timestampCacheMs     = m_perf.tsCacheMsSb->value();
    s.windivertQueueLen    = m_perf.wdQueueLenSb->value();
    s.windivertQueueSize   = m_perf.wdQueueSizeSb->value();
    s.windivertQueueTime   = m_perf.wdQueueTimeSb->value();
    s.resolveProcessNames  = m_perf.resolveProcessCk->isChecked();
    s.processRefreshMs     = m_perf.processRefreshSb->value();

    s.defaultCaptureFilter = m_capture.defaultFilterEdit->text().trimmed();
    s.autoStartCapture     = m_capture.autoStartCk->isChecked();
    s.autoScrollOnCapture  = m_capture.autoScrollCk->isChecked();
    s.promiscuousMode      = m_capture.promiscuousCk->isChecked();
    s.snapLength           = m_capture.snapLenSb->value();

    s.parseDns         = m_network.parseDnsCk->isChecked();
    s.parseHttp        = m_network.parseHttpCk->isChecked();
    s.parseTls         = m_network.parseTlsCk->isChecked();
    s.parseDhcp        = m_network.parseDhcpCk->isChecked();
    s.parseFtp         = m_network.parseFtpCk->isChecked();
    s.parseSmtp        = m_network.parseSmtpCk->isChecked();
    s.parseWebSocket   = m_network.parseWsCk->isChecked();
    s.parseSsh         = m_network.parseSshCk->isChecked();
    s.resolveHostnames = m_network.resolveHostsCk->isChecked();
    s.streamMaxSegments = m_network.streamMaxSegSb->value();

    {
        s.tlsInterceptPorts.clear();
        QString portsStr = m_network.tlsPortsEdit->text().trimmed();
        for (const QString &tok : portsStr.split(',', Qt::SkipEmptyParts)) {
            bool ok = false;
            uint16_t p = tok.trimmed().toUShort(&ok);
            if (ok && p > 0) s.tlsInterceptPorts.append(p);
        }
        if (s.tlsInterceptPorts.isEmpty())
            s.tlsInterceptPorts = AppSettings::defaultTlsPorts();
    }

    {
        s.tlsMitmExclusions.clear();
        QString exStr = m_network.tlsExclusionsEdit->text().trimmed();
        if (!exStr.isEmpty()) {
            for (const QString &tok : exStr.split(',', Qt::SkipEmptyParts))
                s.tlsMitmExclusions.append(tok.trimmed());
        }
    }

    s.highContrast        = m_access.highContrastCk->isChecked();
    s.animationsEnabled   = m_access.animationsCk->isChecked();
    s.animationDurationMs = m_access.animDurationSb->value();
    s.blinkCaret          = m_access.blinkCaretCk->isChecked();
    s.scrollSpeed         = m_access.scrollSpeedSb->value();
    s.focusHighlight      = m_access.focusHighlightCk->isChecked();
    s.tooltipsEnabled     = m_access.tooltipsCk->isChecked();
    s.tooltipDelayMs      = m_access.tooltipDelaySb->value();
    s.confirmOnClear      = m_access.confirmClearCk->isChecked();

    s.hexBytesPerLine = m_hexView.hexBplSb->value();
    s.hexShowAscii    = m_hexView.hexAsciiCk->isChecked();
    s.hexUppercase    = m_hexView.hexUpperCk->isChecked();

    s.defaultExportFormat = static_cast<AppSettings::PcapFormat>(m_export.exportFormatCb->currentIndex());
    s.exportOnlyFiltered  = m_export.exportFilteredCk->isChecked();

    s.apply();
}

void SettingsDialog::onRevertToDefaults() {
    auto reply = QMessageBox::question(this, "Revert to Defaults",
        "Reset all settings to their default values?\n\n"
        "This will update the dialog fields but will not take effect until you click Apply.",
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);

    if (reply != QMessageBox::Yes) return;

    AppSettings::instance().revertToDefaults();
    loadFromSettings();
}
