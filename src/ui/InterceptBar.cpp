#include "InterceptBar.h"
#include "ToolbarHelper.h"
#include "FilterChipEdit.h"
#include "filter/CaptureFilter.h"
#include "settings/AppSettings.h"
#include <QHBoxLayout>
#include <QIcon>

InterceptBar::InterceptBar(QWidget *parent) : QWidget(parent) {
    auto tc = AppSettings::currentColors();

    setStyleSheet(QString(
        "InterceptBar {"
        "  background: %1;"
        "  border-top: 2px solid %2;"
        "  border-bottom: 2px solid %2;"
        "}").arg(tc.mantle, tc.red));

    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(8, 4, 8, 4);
    layout->setSpacing(6);

    auto *modeLabel = new QLabel("INTERCEPTING");
    modeLabel->setStyleSheet(QString("color: %1; font-weight: bold; font-size: 11px;").arg(tc.red));
    layout->addWidget(modeLabel);

    m_infoLabel = new QLabel;
    m_infoLabel->setStyleSheet(QString("color: %1; font-size: 10px;").arg(tc.text));
    m_infoLabel->setMaximumWidth(300);
    layout->addWidget(m_infoLabel);

    m_forwardBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/forward.svg"),     "Forward (F)");
    m_fwdAllBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/forward-all.svg"), "Forward All (Shift+F)");
    m_dropBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/drop.svg"),         "Drop (D)");
    m_dropAllBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/drop-all.svg"),     "Drop All (Shift+D)");

    m_forwardBtn->setEnabled(false);
    m_dropBtn->setEnabled(false);

    layout->addWidget(m_forwardBtn);
    layout->addWidget(m_fwdAllBtn);
    layout->addWidget(m_dropBtn);
    layout->addWidget(m_dropAllBtn);

    auto *sep = new QWidget;
    sep->setFixedWidth(8);
    layout->addWidget(sep);

    auto *filterLabel = new QLabel("Filter:");
    filterLabel->setStyleSheet(QString("color: %1; font-weight: bold; font-size: 11px;").arg(tc.red));
    layout->addWidget(filterLabel);

    QStringList keywords = {
        "tcp", "udp", "dns", "http", "https", "icmp", "icmpv6", "ipv4", "ipv6",
        "dhcp", "ftp", "smtp", "websocket", "tls",
        "ip.src", "ip.dst",
        "tcp.port", "tcp.srcport", "tcp.dstport",
        "udp.port", "udp.srcport", "udp.dstport",
        "process", "contains",
        "=="
    };
    m_interceptChipEdit = new FilterChipEdit(keywords,
        [](const QString &filter, QString &errorMsg) -> bool {
            CaptureFilter cf;
            if (!cf.compile(filter)) {
                errorMsg = cf.errorString().isEmpty()
                    ? "Invalid intercept filter expression" : cf.errorString();
                return false;
            }
            return true;
        });
    m_interceptChipEdit->setPlaceholderText("Intercept filter (empty = ALL traffic)");
    m_interceptChipEdit->setMinimumWidth(200);
    layout->addWidget(m_interceptChipEdit, 1);

    connect(m_forwardBtn, &QToolButton::clicked, this, &InterceptBar::forwardClicked);
    connect(m_dropBtn, &QToolButton::clicked, this, &InterceptBar::dropClicked);
    connect(m_fwdAllBtn, &QToolButton::clicked, this, &InterceptBar::forwardAllClicked);
    connect(m_dropAllBtn, &QToolButton::clicked, this, &InterceptBar::dropAllClicked);
    connect(m_interceptChipEdit, &FilterChipEdit::filterCommitted, this, [this](const QString &text) {
        emit filterChanged(text);
    });
}

void InterceptBar::setPacketInfo(const QString &info) {
    m_infoLabel->setText(info);
}

void InterceptBar::setSelectionEnabled(bool hasSelection) {
    m_forwardBtn->setEnabled(hasSelection);
    m_dropBtn->setEnabled(hasSelection);
}
