#pragma once

#include <QObject>
#include <QSettings>
#include <QFont>
#include <QString>
#include <QVector>
#include "utils/Limits.h"

class AppSettings : public QObject {
    Q_OBJECT
public:
    static AppSettings &instance();

    void load();
    void apply();
    void revertToDefaults();

    static QString generateStylesheet(int theme, const QString &accent);

    struct ThemeColors {
        QString base, mantle, surface0, surface1, surface2;
        QString text, subtext, overlay, accent, red, yellow, green;
        QString mauve, peach, teal, pink, flamingo, sky, lavender;
    };
    static ThemeColors currentColors();

    enum class Theme { CatppuccinMocha, CatppuccinLatte, Nord, Dracula, Solarized };
    Q_ENUM(Theme)

    Theme   theme                  = Theme::CatppuccinMocha;
    QString accentColor            = "#89b4fa";
    int     uiFontSize             = 13;
    QString uiFontFamily           = QString();
    int     monoFontSize           = 12;
    QString monoFontFamily         = "Consolas";
    bool    showToolbarText        = false;
    int     toolbarIconSize        = 18;
    bool    showStatusBar          = true;
    bool    showMenuBar            = true;
    int     rowHeight              = 26;
    QList<int> tabOrder;

    int     maxPackets             = Limits::Capture::kMaxPackets;
    int     uiRefreshIntervalMs    = Limits::Capture::kFlushIntervalMs;
    int     reassemblyIntervalMs   = 200;
    int     timestampCacheCount    = Limits::Capture::kTimestampRefreshCount;
    int     timestampCacheMs       = Limits::Capture::kTimestampCacheMs;
    int     windivertQueueLen      = Limits::Capture::kWinDivertQueueLen;
    int     windivertQueueSize     = Limits::Capture::kWinDivertQueueSize;
    int     windivertQueueTime     = Limits::Capture::kWinDivertQueueTime;
    bool    resolveProcessNames    = true;
    int     processRefreshMs       = Limits::Capture::kProcessRefreshMs;

    QString defaultCaptureFilter;
    bool    autoStartCapture       = false;
    bool    autoScrollOnCapture    = false;
    bool    promiscuousMode        = false;
    int     snapLength             = Limits::Capture::kMaxPacketSize;

    bool    parseDns               = true;
    bool    parseHttp              = true;
    bool    parseTls               = true;
    bool    parseDhcp              = true;
    bool    parseFtp               = true;
    bool    parseSmtp              = true;
    bool    parseWebSocket         = true;
    bool    parseSsh               = true;
    bool    resolveHostnames       = false;
    int     streamMaxSegments      = Limits::Stream::kMaxTcpStreams;

    QVector<uint16_t> tlsInterceptPorts;
    QStringList       tlsMitmExclusions;
    static QVector<uint16_t> defaultTlsPorts();

    bool    highContrast           = false;
    bool    animationsEnabled      = true;
    int     animationDurationMs    = 150;
    bool    blinkCaret             = true;
    double  scrollSpeed            = 1.0;
    bool    focusHighlight         = true;
    bool    tooltipsEnabled        = true;
    int     tooltipDelayMs         = 700;
    bool    confirmOnClear         = false;

    int     hexBytesPerLine        = 16;
    bool    hexShowAscii           = true;
    bool    hexUppercase           = true;

    enum class PcapFormat { ClassicPcap, Pcapng };
    Q_ENUM(PcapFormat)
    PcapFormat defaultExportFormat  = PcapFormat::ClassicPcap;
    bool       exportOnlyFiltered   = false;

signals:
    void settingsChanged();

private:
    AppSettings();
    QSettings m_qs;
};
