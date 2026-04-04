#include "AppSettings.h"
#include <QSet>
#include <QStringList>

QVector<uint16_t> AppSettings::defaultTlsPorts() {
    return {
        443, 465, 587, 636, 853, 989, 990, 993, 995,
        1443, 2083, 2087, 2096, 2222, 3389,
        5223, 5228, 5671, 6697,
        8080, 8443, 8843, 8883, 9443,
    };
}

AppSettings &AppSettings::instance() {
    static AppSettings s;
    return s;
}

AppSettings::AppSettings()
    : QObject(nullptr)
    , m_qs(QSettings::IniFormat, QSettings::UserScope,
           "StrikeWire", "StrikeWire")
{
    load();
}

void AppSettings::load() {
    {
        int themeIdx = m_qs.value("appearance/theme", static_cast<int>(Theme::CatppuccinMocha)).toInt();
        if (themeIdx < 0 || themeIdx > 4) themeIdx = 0;
        theme = static_cast<Theme>(themeIdx);
    }
    accentColor        = m_qs.value("appearance/accentColor", "#89b4fa").toString();
    uiFontSize         = m_qs.value("appearance/uiFontSize", 13).toInt();
    uiFontFamily       = m_qs.value("appearance/uiFontFamily", "").toString();
    monoFontSize       = m_qs.value("appearance/monoFontSize", 12).toInt();
    monoFontFamily     = m_qs.value("appearance/monoFontFamily", "Consolas").toString();
    showToolbarText    = m_qs.value("appearance/showToolbarText", false).toBool();
    toolbarIconSize    = m_qs.value("appearance/toolbarIconSize", 18).toInt();
    showStatusBar      = m_qs.value("appearance/showStatusBar", true).toBool();
    showMenuBar        = m_qs.value("appearance/showMenuBar", true).toBool();
    rowHeight          = m_qs.value("appearance/rowHeight", 26).toInt();

    {
        QString orderStr = m_qs.value("appearance/tabOrder", "").toString().trimmed();
        tabOrder.clear();
        if (!orderStr.isEmpty()) {
            QSet<int> seen;
            for (const QString &tok : orderStr.split(',', Qt::SkipEmptyParts)) {
                bool ok = false;
                int v = tok.trimmed().toInt(&ok);
                if (ok && v >= 0 && v < 6 && !seen.contains(v)) {
                    tabOrder.append(v);
                    seen.insert(v);
                }
            }
        }
        if (tabOrder.size() != 6)
            tabOrder = {0, 1, 2, 3, 4, 5};
    }

    maxPackets           = m_qs.value("performance/maxPackets", Limits::Capture::kMaxPackets).toInt();
    uiRefreshIntervalMs  = m_qs.value("performance/uiRefreshIntervalMs", Limits::Capture::kFlushIntervalMs).toInt();
    reassemblyIntervalMs = m_qs.value("performance/reassemblyIntervalMs", 200).toInt();
    timestampCacheCount  = m_qs.value("performance/timestampCacheCount", Limits::Capture::kTimestampRefreshCount).toInt();
    timestampCacheMs     = m_qs.value("performance/timestampCacheMs", Limits::Capture::kTimestampCacheMs).toInt();
    windivertQueueLen    = m_qs.value("performance/windivertQueueLen", Limits::Capture::kWinDivertQueueLen).toInt();
    windivertQueueSize   = m_qs.value("performance/windivertQueueSize", Limits::Capture::kWinDivertQueueSize).toInt();
    windivertQueueTime   = m_qs.value("performance/windivertQueueTime", Limits::Capture::kWinDivertQueueTime).toInt();
    resolveProcessNames  = m_qs.value("performance/resolveProcessNames", true).toBool();
    processRefreshMs     = m_qs.value("performance/processRefreshMs", Limits::Capture::kProcessRefreshMs).toInt();

    defaultCaptureFilter = m_qs.value("capture/defaultFilter", "").toString();
    autoStartCapture     = m_qs.value("capture/autoStart", false).toBool();
    autoScrollOnCapture  = m_qs.value("capture/autoScroll", false).toBool();
    promiscuousMode      = m_qs.value("capture/promiscuous", false).toBool();
    snapLength           = m_qs.value("capture/snapLength", Limits::Capture::kMaxPacketSize).toInt();

    parseDns          = m_qs.value("network/parseDns", true).toBool();
    parseHttp         = m_qs.value("network/parseHttp", true).toBool();
    parseTls          = m_qs.value("network/parseTls", true).toBool();
    parseDhcp         = m_qs.value("network/parseDhcp", true).toBool();
    parseFtp          = m_qs.value("network/parseFtp", true).toBool();
    parseSmtp         = m_qs.value("network/parseSmtp", true).toBool();
    parseWebSocket    = m_qs.value("network/parseWebSocket", true).toBool();
    parseSsh          = m_qs.value("network/parseSsh", true).toBool();
    resolveHostnames  = m_qs.value("network/resolveHostnames", false).toBool();
    streamMaxSegments = m_qs.value("network/streamMaxSegments", Limits::Stream::kMaxTcpStreams).toInt();

    {
        QString portsStr = m_qs.value("network/tlsInterceptPorts", "").toString().trimmed();
        tlsInterceptPorts.clear();
        if (!portsStr.isEmpty()) {
            for (const QString &tok : portsStr.split(',', Qt::SkipEmptyParts)) {
                bool ok = false;
                uint16_t p = tok.trimmed().toUShort(&ok);
                if (ok && p > 0) tlsInterceptPorts.append(p);
            }
        }
        if (tlsInterceptPorts.isEmpty())
            tlsInterceptPorts = defaultTlsPorts();
    }

    {
        QString exStr = m_qs.value("network/tlsMitmExclusions", "").toString().trimmed();
        tlsMitmExclusions.clear();
        if (!exStr.isEmpty()) {
            for (const QString &tok : exStr.split(',', Qt::SkipEmptyParts))
                tlsMitmExclusions.append(tok.trimmed());
        }
    }

    highContrast        = m_qs.value("accessibility/highContrast", false).toBool();
    animationsEnabled   = m_qs.value("accessibility/animations", true).toBool();
    animationDurationMs = m_qs.value("accessibility/animationDurationMs", 150).toInt();
    blinkCaret          = m_qs.value("accessibility/blinkCaret", true).toBool();
    scrollSpeed         = m_qs.value("accessibility/scrollSpeed", 1.0).toDouble();
    focusHighlight      = m_qs.value("accessibility/focusHighlight", true).toBool();
    tooltipsEnabled     = m_qs.value("accessibility/tooltips", true).toBool();
    tooltipDelayMs      = m_qs.value("accessibility/tooltipDelayMs", 700).toInt();
    confirmOnClear      = m_qs.value("accessibility/confirmOnClear", false).toBool();

    hexBytesPerLine = m_qs.value("hexview/bytesPerLine", 16).toInt();
    hexShowAscii    = m_qs.value("hexview/showAscii", true).toBool();
    hexUppercase    = m_qs.value("hexview/uppercase", true).toBool();

    defaultExportFormat = static_cast<PcapFormat>(m_qs.value("export/format", static_cast<int>(PcapFormat::ClassicPcap)).toInt());
    exportOnlyFiltered  = m_qs.value("export/onlyFiltered", false).toBool();

    uiFontSize           = qBound(8, uiFontSize, 72);
    monoFontSize         = qBound(6, monoFontSize, 72);
    toolbarIconSize      = qBound(12, toolbarIconSize, 48);
    rowHeight            = qBound(16, rowHeight, 80);
    maxPackets           = qBound(1000, maxPackets, 10000000);
    uiRefreshIntervalMs  = qBound(16, uiRefreshIntervalMs, 5000);
    reassemblyIntervalMs = qBound(50, reassemblyIntervalMs, 10000);
    timestampCacheCount  = qBound(1, timestampCacheCount, 10000);
    timestampCacheMs     = qBound(1, timestampCacheMs, 1000);
    windivertQueueLen    = qBound(64, windivertQueueLen, 65535);
    windivertQueueSize   = qBound(65536, windivertQueueSize, 67108864);
    windivertQueueTime   = qBound(100, windivertQueueTime, 30000);
    processRefreshMs     = qBound(100, processRefreshMs, 10000);
    snapLength           = qBound(64, snapLength, 65535);
    streamMaxSegments    = qBound(100, streamMaxSegments, 1000000);
    animationDurationMs  = qBound(0, animationDurationMs, 2000);
    scrollSpeed          = qBound(0.1, scrollSpeed, 10.0);
    tooltipDelayMs       = qBound(0, tooltipDelayMs, 5000);
    hexBytesPerLine      = qBound(8, hexBytesPerLine, 64);
}

void AppSettings::apply() {
    m_qs.setValue("appearance/theme",           static_cast<int>(theme));
    m_qs.setValue("appearance/accentColor",     accentColor);
    m_qs.setValue("appearance/uiFontSize",      uiFontSize);
    m_qs.setValue("appearance/uiFontFamily",    uiFontFamily);
    m_qs.setValue("appearance/monoFontSize",    monoFontSize);
    m_qs.setValue("appearance/monoFontFamily",  monoFontFamily);
    m_qs.setValue("appearance/showToolbarText", showToolbarText);
    m_qs.setValue("appearance/toolbarIconSize", toolbarIconSize);
    m_qs.setValue("appearance/showStatusBar",   showStatusBar);
    m_qs.setValue("appearance/showMenuBar",     showMenuBar);
    m_qs.setValue("appearance/rowHeight",       rowHeight);

    {
        QStringList orderStrs;
        for (int v : tabOrder) orderStrs << QString::number(v);
        m_qs.setValue("appearance/tabOrder", orderStrs.join(","));
    }

    m_qs.setValue("performance/maxPackets",          maxPackets);
    m_qs.setValue("performance/uiRefreshIntervalMs", uiRefreshIntervalMs);
    m_qs.setValue("performance/reassemblyIntervalMs",reassemblyIntervalMs);
    m_qs.setValue("performance/timestampCacheCount", timestampCacheCount);
    m_qs.setValue("performance/timestampCacheMs",    timestampCacheMs);
    m_qs.setValue("performance/windivertQueueLen",   windivertQueueLen);
    m_qs.setValue("performance/windivertQueueSize",  windivertQueueSize);
    m_qs.setValue("performance/windivertQueueTime",  windivertQueueTime);
    m_qs.setValue("performance/resolveProcessNames", resolveProcessNames);
    m_qs.setValue("performance/processRefreshMs",    processRefreshMs);

    m_qs.setValue("capture/defaultFilter", defaultCaptureFilter);
    m_qs.setValue("capture/autoStart",     autoStartCapture);
    m_qs.setValue("capture/autoScroll",    autoScrollOnCapture);
    m_qs.setValue("capture/promiscuous",   promiscuousMode);
    m_qs.setValue("capture/snapLength",    snapLength);

    m_qs.setValue("network/parseDns",          parseDns);
    m_qs.setValue("network/parseHttp",         parseHttp);
    m_qs.setValue("network/parseTls",          parseTls);
    m_qs.setValue("network/parseDhcp",         parseDhcp);
    m_qs.setValue("network/parseFtp",          parseFtp);
    m_qs.setValue("network/parseSmtp",         parseSmtp);
    m_qs.setValue("network/parseWebSocket",    parseWebSocket);
    m_qs.setValue("network/parseSsh",          parseSsh);
    m_qs.setValue("network/resolveHostnames",  resolveHostnames);
    m_qs.setValue("network/streamMaxSegments", streamMaxSegments);

    {
        QStringList portStrs;
        for (uint16_t p : tlsInterceptPorts)
            portStrs << QString::number(p);
        m_qs.setValue("network/tlsInterceptPorts", portStrs.join(", "));
    }

    m_qs.setValue("network/tlsMitmExclusions", tlsMitmExclusions.join(", "));

    m_qs.setValue("accessibility/highContrast",       highContrast);
    m_qs.setValue("accessibility/animations",         animationsEnabled);
    m_qs.setValue("accessibility/animationDurationMs", animationDurationMs);
    m_qs.setValue("accessibility/blinkCaret",         blinkCaret);
    m_qs.setValue("accessibility/scrollSpeed",        scrollSpeed);
    m_qs.setValue("accessibility/focusHighlight",     focusHighlight);
    m_qs.setValue("accessibility/tooltips",           tooltipsEnabled);
    m_qs.setValue("accessibility/tooltipDelayMs",     tooltipDelayMs);
    m_qs.setValue("accessibility/confirmOnClear",     confirmOnClear);

    m_qs.setValue("hexview/bytesPerLine", hexBytesPerLine);
    m_qs.setValue("hexview/showAscii",    hexShowAscii);
    m_qs.setValue("hexview/uppercase",    hexUppercase);

    m_qs.setValue("export/format",       static_cast<int>(defaultExportFormat));
    m_qs.setValue("export/onlyFiltered", exportOnlyFiltered);

    m_qs.sync();
    emit settingsChanged();
}

void AppSettings::revertToDefaults() {
    m_qs.clear();
    m_qs.sync();

    theme              = Theme::CatppuccinMocha;
    accentColor        = "#89b4fa";
    uiFontSize         = 13;
    uiFontFamily       = QString();
    monoFontSize       = 12;
    monoFontFamily     = "Consolas";
    showToolbarText    = false;
    toolbarIconSize    = 18;
    showStatusBar      = true;
    showMenuBar        = true;
    rowHeight          = 26;
    tabOrder           = {0, 1, 2, 3, 4, 5};

    maxPackets           = Limits::Capture::kMaxPackets;
    uiRefreshIntervalMs  = Limits::Capture::kFlushIntervalMs;
    reassemblyIntervalMs = 200;
    timestampCacheCount  = Limits::Capture::kTimestampRefreshCount;
    timestampCacheMs     = Limits::Capture::kTimestampCacheMs;
    windivertQueueLen    = Limits::Capture::kWinDivertQueueLen;
    windivertQueueSize   = Limits::Capture::kWinDivertQueueSize;
    windivertQueueTime   = Limits::Capture::kWinDivertQueueTime;
    resolveProcessNames  = true;
    processRefreshMs     = Limits::Capture::kProcessRefreshMs;

    defaultCaptureFilter.clear();
    autoStartCapture    = false;
    autoScrollOnCapture = false;
    promiscuousMode     = false;
    snapLength          = Limits::Capture::kMaxPacketSize;

    parseDns         = true;
    parseHttp        = true;
    parseTls         = true;
    parseDhcp        = true;
    parseFtp         = true;
    parseSmtp        = true;
    parseWebSocket   = true;
    parseSsh         = true;
    resolveHostnames = false;
    streamMaxSegments = Limits::Stream::kMaxTcpStreams;
    tlsInterceptPorts = defaultTlsPorts();
    tlsMitmExclusions.clear();

    highContrast        = false;
    animationsEnabled   = true;
    animationDurationMs = 150;
    blinkCaret          = true;
    scrollSpeed         = 1.0;
    focusHighlight      = true;
    tooltipsEnabled     = true;
    tooltipDelayMs      = 700;
    confirmOnClear      = false;

    hexBytesPerLine = 16;
    hexShowAscii    = true;
    hexUppercase    = true;

    defaultExportFormat = PcapFormat::ClassicPcap;
    exportOnlyFiltered  = false;
}

struct Palette {
    const char *base;
    const char *mantle;
    const char *surface0;
    const char *surface1;
    const char *surface2;
    const char *text;
    const char *subtext;
    const char *overlay;
    const char *accent;
    const char *red;
    const char *yellow;
    const char *green;
    const char *mauve;
    const char *peach;
    const char *teal;
    const char *pink;
    const char *flamingo;
    const char *sky;
    const char *lavender;
};

static const Palette kPalettes[] = {
    { "#1e1e2e", "#181825", "#313244", "#45475a", "#585b70",
      "#cdd6f4", "#bac2de", "#6c7086", "#89b4fa", "#f38ba8", "#f9e2af", "#a6e3a1",
      "#cba6f7", "#fab387", "#94e2d5", "#f5c2e7", "#f2cdcd", "#89dceb", "#b4befe" },
    { "#eff1f5", "#e6e9ef", "#ccd0da", "#bcc0cc", "#acb0be",
      "#4c4f69", "#5c5f77", "#7c7f93", "#1e66f5", "#d20f39", "#df8e1d", "#40a02b",
      "#8839ef", "#fe640b", "#179299", "#ea76cb", "#dd7878", "#04a5e5", "#7287fd" },
    { "#2e3440", "#242933", "#3b4252", "#434c5e", "#4c566a",
      "#eceff4", "#d8dee9", "#7b88a1", "#88c0d0", "#bf616a", "#ebcb8b", "#a3be8c",
      "#b48ead", "#d08770", "#8fbcbb", "#b48ead", "#d08770", "#88c0d0", "#81a1c1" },
    { "#282a36", "#21222c", "#44475a", "#4d5066", "#565972",
      "#f8f8f2", "#cdd0e4", "#6272a4", "#bd93f9", "#ff5555", "#f1fa8c", "#50fa7b",
      "#bd93f9", "#ffb86c", "#8be9fd", "#ff79c6", "#ffb86c", "#8be9fd", "#bd93f9" },
    { "#002b36", "#001f27", "#073642", "#0d4555", "#1a5568",
      "#839496", "#657b83", "#586e75", "#268bd2", "#dc322f", "#b58900", "#859900",
      "#6c71c4", "#cb4b16", "#2aa198", "#d33682", "#cb4b16", "#268bd2", "#6c71c4" },
};

AppSettings::ThemeColors AppSettings::currentColors() {
    auto &s = instance();
    int idx = static_cast<int>(s.theme);
    if (idx < 0 || idx > 4) idx = 0;
    const auto &p = kPalettes[idx];

    ThemeColors tc;
    tc.base = p.base;
    tc.mantle = p.mantle;
    tc.surface0 = p.surface0;
    tc.surface1 = p.surface1;
    tc.surface2 = p.surface2;
    tc.text = p.text;
    tc.subtext = p.subtext;
    tc.overlay = p.overlay;
    tc.accent = s.accentColor.isEmpty() ? QString(p.accent) : s.accentColor;
    tc.red = p.red;
    tc.yellow = p.yellow;
    tc.green = p.green;
    tc.mauve = p.mauve;
    tc.peach = p.peach;
    tc.teal = p.teal;
    tc.pink = p.pink;
    tc.flamingo = p.flamingo;
    tc.sky = p.sky;
    tc.lavender = p.lavender;
    return tc;
}

QString AppSettings::generateStylesheet(int themeIdx, const QString &accentOverride) {
    static int s_lastTheme = -1;
    static QString s_lastAccent;
    static QString s_cached;

    if (themeIdx == s_lastTheme && accentOverride == s_lastAccent && !s_cached.isEmpty())
        return s_cached;

    if (themeIdx < 0 || themeIdx > 4) themeIdx = 0;
    const auto &p = kPalettes[themeIdx];

    QString accent = accentOverride.isEmpty() ? QString(p.accent) : accentOverride;

    QString result = QStringLiteral(
        "QWidget {\n"
        "    background-color: %1;\n"
        "    color: %2;\n"
        "    font-size: 10pt;\n"
        "}\n"
        "\n"
        "QMenuBar {\n"
        "    background-color: %3;\n"
        "    color: %2;\n"
        "    border-bottom: 1px solid %5;\n"
        "    padding: 2px 0px;\n"
        "}\n"
        "QMenuBar::item {\n"
        "    background: transparent;\n"
        "    padding: 4px 10px;\n"
        "    border-radius: 4px;\n"
        "}\n"
        "QMenuBar::item:selected {\n"
        "    background-color: %4;\n"
        "}\n"
        "QMenuBar::item:pressed {\n"
        "    background-color: %5;\n"
        "}\n"
        "QMenu {\n"
        "    background-color: %1;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    padding: 4px 0px;\n"
        "}\n"
        "QMenu::item {\n"
        "    padding: 6px 24px;\n"
        "}\n"
        "QMenu::item:selected {\n"
        "    background-color: %4;\n"
        "}\n"
        "QMenu::separator {\n"
        "    height: 1px;\n"
        "    background: %4;\n"
        "    margin: 4px 8px;\n"
        "}\n"
        "\n"
        "QToolBar {\n"
        "    background-color: %3;\n"
        "    border-bottom: 1px solid %4;\n"
        "    spacing: 4px;\n"
        "    padding: 2px;\n"
        "}\n"
        "\n"
        "QToolButton {\n"
        "    background: transparent;\n"
        "    border: 1px solid transparent;\n"
        "    border-radius: 4px;\n"
        "    padding: 4px;\n"
        "}\n"
        "QToolButton:hover {\n"
        "    background-color: %5;\n"
        "    border-color: %5;\n"
        "}\n"
        "QToolButton:pressed {\n"
        "    background-color: %6;\n"
        "}\n"
        "QToolButton:disabled {\n"
        "    opacity: 0.4;\n"
        "}\n"
        "QToolButton:checked {\n"
        "    background-color: %5;\n"
        "    border-color: %7;\n"
        "}\n"
        "\n"
        "QLineEdit {\n"
        "    background-color: %4;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 4px;\n"
        "    padding: 3px 6px;\n"
        "    selection-background-color: %7;\n"
        "    selection-color: %1;\n"
        "}\n"
        "QLineEdit:focus {\n"
        "    border-color: %7;\n"
        "}\n"
        "QLineEdit:disabled {\n"
        "    background-color: %3;\n"
        "    color: %8;\n"
        "}\n"
        "\n"
        "QTableView {\n"
        "    background-color: %1;\n"
        "    alternate-background-color: %1;\n"
        "    gridline-color: transparent;\n"
        "    border: none;\n"
        "    outline: none;\n"
        "}\n"
        "QTableView::item:selected {\n"
        "    background-color: %7;\n"
        "    color: %1;\n"
        "}\n"
        "\n"
        "QHeaderView::section {\n"
        "    background-color: %3;\n"
        "    color: %9;\n"
        "    border: none;\n"
        "    border-right: 1px solid %4;\n"
        "    border-bottom: 1px solid %4;\n"
        "    padding: 4px 8px;\n"
        "    font-weight: bold;\n"
        "}\n"
        "\n"
        "QTreeWidget {\n"
        "    background-color: %1;\n"
        "    color: %2;\n"
        "    border: none;\n"
        "    outline: none;\n"
        "}\n"
        "QTreeWidget::item:selected {\n"
        "    background-color: %7;\n"
        "    color: %1;\n"
        "}\n"
        "QTreeWidget::item:hover {\n"
        "    background-color: %4;\n"
        "}\n"
        "QTreeWidget::branch {\n"
        "    background-color: %1;\n"
        "}\n"
        "\n"
        "QTextEdit {\n"
        "    background-color: %1;\n"
        "    color: %2;\n"
        "    border: none;\n"
        "    selection-background-color: %7;\n"
        "    selection-color: %1;\n"
        "}\n"
        "\n"
        "QScrollBar:vertical {\n"
        "    background: %1;\n"
        "    width: 10px;\n"
        "    margin: 0;\n"
        "}\n"
        "QScrollBar::handle:vertical {\n"
        "    background: %6;\n"
        "    min-height: 20px;\n"
        "    border-radius: 5px;\n"
        "}\n"
        "QScrollBar::handle:vertical:hover {\n"
        "    background: %8;\n"
        "}\n"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {\n"
        "    height: 0;\n"
        "}\n"
        "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {\n"
        "    background: none;\n"
        "}\n"
        "\n"
        "QScrollBar:horizontal {\n"
        "    background: %1;\n"
        "    height: 10px;\n"
        "    margin: 0;\n"
        "}\n"
        "QScrollBar::handle:horizontal {\n"
        "    background: %6;\n"
        "    min-width: 20px;\n"
        "    border-radius: 5px;\n"
        "}\n"
        "QScrollBar::handle:horizontal:hover {\n"
        "    background: %8;\n"
        "}\n"
        "QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {\n"
        "    width: 0;\n"
        "}\n"
        "QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {\n"
        "    background: none;\n"
        "}\n"
        "\n"
        "QSplitter::handle {\n"
        "    background-color: %4;\n"
        "}\n"
        "QSplitter::handle:horizontal {\n"
        "    width: 2px;\n"
        "}\n"
        "QSplitter::handle:vertical {\n"
        "    height: 2px;\n"
        "}\n"
        "\n"
        "QLabel {\n"
        "    background: transparent;\n"
        "    color: %9;\n"
        "}\n"
        "\n"
        "QToolTip {\n"
        "    background-color: %4;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    padding: 4px;\n"
        "}\n"
        "\n"
        "QPushButton {\n"
        "    background-color: %4;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 4px;\n"
        "    padding: 4px 12px;\n"
        "}\n"
        "QPushButton:hover {\n"
        "    background-color: %5;\n"
        "}\n"
        "QPushButton:pressed {\n"
        "    background-color: %6;\n"
        "}\n"
        "\n"
        "QTabWidget::pane {\n"
        "    border: 1px solid %4;\n"
        "    border-top: none;\n"
        "    background: %1;\n"
        "}\n"
        "QTabBar::tab {\n"
        "    background: %4;\n"
        "    color: %9;\n"
        "    min-width: 18px;\n"
        "    max-width: 18px;\n"
        "    min-height: 18px;\n"
        "    max-height: 18px;\n"
        "    padding: 6px;\n"
        "    border: 1px solid %5;\n"
        "    border-bottom: 1px solid %5;\n"
        "    margin-right: 1px;\n"
        "}\n"
        "QTabBar::tab:selected {\n"
        "    background: %1;\n"
        "    color: %7;\n"
        "    border-bottom: 1px solid %1;\n"
        "}\n"
        "QTabBar::tab:hover:!selected {\n"
        "    background: %5;\n"
        "}\n"
        "\n"
        "QComboBox {\n"
        "    background-color: %4;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 4px;\n"
        "    padding: 3px 6px;\n"
        "}\n"
        "QComboBox:hover {\n"
        "    border-color: %7;\n"
        "}\n"
        "QComboBox::drop-down {\n"
        "    border: none;\n"
        "    width: 20px;\n"
        "}\n"
        "QComboBox QAbstractItemView {\n"
        "    background-color: %1;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    selection-background-color: %7;\n"
        "    selection-color: %1;\n"
        "}\n"
        "\n"
        "QSpinBox, QDoubleSpinBox {\n"
        "    background-color: %4;\n"
        "    color: %2;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 4px;\n"
        "    padding: 2px 4px;\n"
        "}\n"
        "QSpinBox:focus, QDoubleSpinBox:focus {\n"
        "    border-color: %7;\n"
        "}\n"
        "\n"
        "QCheckBox {\n"
        "    background: transparent;\n"
        "    color: %2;\n"
        "    spacing: 6px;\n"
        "}\n"
        "QCheckBox::indicator {\n"
        "    width: 16px;\n"
        "    height: 16px;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 3px;\n"
        "    background-color: %4;\n"
        "}\n"
        "QCheckBox::indicator:checked {\n"
        "    background-color: %7;\n"
        "    border-color: %7;\n"
        "}\n"
        "\n"
        "QGroupBox {\n"
        "    background: transparent;\n"
        "    border: 1px solid %5;\n"
        "    border-radius: 6px;\n"
        "    margin-top: 8px;\n"
        "    padding-top: 12px;\n"
        "    font-weight: bold;\n"
        "    color: %9;\n"
        "}\n"
        "QGroupBox::title {\n"
        "    subcontrol-origin: margin;\n"
        "    left: 10px;\n"
        "    padding: 0 4px;\n"
        "    color: %7;\n"
        "}\n"
        "\n"
        "QMessageBox {\n"
        "    background-color: %1;\n"
        "}\n"
        "\n"
        "QStatusBar {\n"
        "    background-color: %3;\n"
        "    color: %9;\n"
        "    border-top: 1px solid %4;\n"
        "    font-size: 8pt;\n"
        "    padding: 0px;\n"
        "    min-height: 16px;\n"
        "    max-height: 20px;\n"
        "}\n"
        "QStatusBar::item { border: none; }\n"
    ).arg(
        p.base,
        p.text,
        p.mantle,
        p.surface0,
        p.surface1,
        p.surface2,
        accent,
        p.overlay,
        p.subtext
    );

    s_lastTheme = themeIdx;
    s_lastAccent = accentOverride;
    s_cached = result;
    return s_cached;
}
