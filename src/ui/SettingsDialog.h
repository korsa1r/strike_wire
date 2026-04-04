#pragma once

#include <QDialog>
#include <QListWidget>
#include <QStackedWidget>
#include <QComboBox>
#include <QSpinBox>
#include <QCheckBox>
#include <QDoubleSpinBox>
#include <QLineEdit>
#include <QPushButton>
#include <QFontComboBox>

class SettingsDialog : public QDialog {
    Q_OBJECT
public:
    explicit SettingsDialog(QWidget *parent = nullptr);

private slots:
    void onApply();
    void onRevertToDefaults();

private:
    void buildAppearanceTab(QWidget *tab);
    void buildPerformanceTab(QWidget *tab);
    void buildCaptureTab(QWidget *tab);
    void buildNetworkTab(QWidget *tab);
    void buildAccessibilityTab(QWidget *tab);
    void buildHexViewTab(QWidget *tab);
    void buildExportTab(QWidget *tab);

    void loadFromSettings();

    QListWidget    *m_sidebar = nullptr;
    QStackedWidget *m_stack   = nullptr;
    QPushButton *m_applyBtn  = nullptr;
    QPushButton *m_closeBtn  = nullptr;
    QPushButton *m_defaultsBtn = nullptr;

    struct AppearanceWidgets {
        QComboBox     *themeCb        = nullptr;
        QLineEdit     *accentEdit     = nullptr;
        QSpinBox      *uiFontSizeSb   = nullptr;
        QFontComboBox *uiFontCb       = nullptr;
        QSpinBox      *monoFontSizeSb = nullptr;
        QFontComboBox *monoFontCb     = nullptr;
        QCheckBox     *toolbarTextCk  = nullptr;
        QSpinBox      *iconSizeSb     = nullptr;
        QCheckBox     *statusBarCk    = nullptr;
        QCheckBox     *menuBarCk      = nullptr;
        QSpinBox      *rowHeightSb    = nullptr;
    } m_appearance;

    struct PerformanceWidgets {
        QSpinBox  *maxPacketsSb       = nullptr;
        QSpinBox  *refreshMsSb        = nullptr;
        QSpinBox  *reassemblyMsSb     = nullptr;
        QSpinBox  *tsCacheCountSb     = nullptr;
        QSpinBox  *tsCacheMsSb        = nullptr;
        QSpinBox  *wdQueueLenSb       = nullptr;
        QSpinBox  *wdQueueSizeSb      = nullptr;
        QSpinBox  *wdQueueTimeSb      = nullptr;
        QCheckBox *resolveProcessCk   = nullptr;
        QSpinBox  *processRefreshSb   = nullptr;
    } m_perf;

    struct CaptureWidgets {
        QLineEdit *defaultFilterEdit  = nullptr;
        QCheckBox *autoStartCk        = nullptr;
        QCheckBox *autoScrollCk       = nullptr;
        QCheckBox *promiscuousCk      = nullptr;
        QSpinBox  *snapLenSb          = nullptr;
    } m_capture;

    struct NetworkWidgets {
        QCheckBox *parseDnsCk         = nullptr;
        QCheckBox *parseHttpCk        = nullptr;
        QCheckBox *parseTlsCk         = nullptr;
        QCheckBox *parseDhcpCk        = nullptr;
        QCheckBox *parseFtpCk         = nullptr;
        QCheckBox *parseSmtpCk        = nullptr;
        QCheckBox *parseWsCk          = nullptr;
        QCheckBox *parseSshCk         = nullptr;
        QCheckBox *resolveHostsCk     = nullptr;
        QSpinBox  *streamMaxSegSb     = nullptr;
        QLineEdit *tlsPortsEdit       = nullptr;
        QLineEdit *tlsExclusionsEdit  = nullptr;
    } m_network;

    struct AccessibilityWidgets {
        QCheckBox      *highContrastCk  = nullptr;
        QCheckBox      *animationsCk    = nullptr;
        QSpinBox       *animDurationSb  = nullptr;
        QCheckBox      *blinkCaretCk    = nullptr;
        QDoubleSpinBox *scrollSpeedSb   = nullptr;
        QCheckBox      *focusHighlightCk = nullptr;
        QCheckBox      *tooltipsCk      = nullptr;
        QSpinBox       *tooltipDelaySb  = nullptr;
        QCheckBox      *confirmClearCk  = nullptr;
    } m_access;

    struct HexViewWidgets {
        QSpinBox  *hexBplSb        = nullptr;
        QCheckBox *hexAsciiCk      = nullptr;
        QCheckBox *hexUpperCk      = nullptr;
    } m_hexView;

    struct ExportWidgets {
        QComboBox *exportFormatCb  = nullptr;
        QCheckBox *exportFilteredCk = nullptr;
    } m_export;
};
