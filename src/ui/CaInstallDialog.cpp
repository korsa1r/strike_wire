#include "CaInstallDialog.h"
#include "tls/CertificateAuthority.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QFileDialog>
#include <QMessageBox>

CaInstallDialog::CaInstallDialog(CertificateAuthority *ca, QWidget *parent)
    : QDialog(parent), m_ca(ca)
{
    setWindowTitle("StrikeWire CA Certificate");
    setMinimumWidth(480);

    auto *mainLayout = new QVBoxLayout(this);

    auto *warningLabel = new QLabel(
        "<b>Warning:</b> Installing a root CA certificate allows StrikeWire to "
        "intercept and decrypt HTTPS traffic on this machine. Only install if "
        "you understand the security implications.");
    warningLabel->setWordWrap(true);
    warningLabel->setStyleSheet("color: #f38ba8; padding: 8px; "
                                "background: #31324422; border-radius: 4px;");
    mainLayout->addWidget(warningLabel);

    auto *infoGroup = new QGroupBox("Certificate Info");
    auto *infoLayout = new QVBoxLayout(infoGroup);

    m_fingerprintLabel = new QLabel;
    m_fingerprintLabel->setWordWrap(true);
    m_fingerprintLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_fingerprintLabel->setStyleSheet("font-family: monospace; font-size: 11px;");
    infoLayout->addWidget(new QLabel("SHA-256 Fingerprint:"));
    infoLayout->addWidget(m_fingerprintLabel);

    m_statusLabel = new QLabel;
    m_statusLabel->setStyleSheet("font-weight: bold; padding: 4px;");
    infoLayout->addWidget(m_statusLabel);

    mainLayout->addWidget(infoGroup);

    auto *btnLayout = new QHBoxLayout;

    m_installBtn = new QPushButton("Install to Windows");
    m_installBtn->setStyleSheet(
        "QPushButton { background: #a6e3a1; color: #1e1e2e; padding: 6px 16px; "
        "border-radius: 4px; font-weight: bold; }"
        "QPushButton:hover { background: #94e2a5; }");
    connect(m_installBtn, &QPushButton::clicked, this, &CaInstallDialog::onInstall);

    m_removeBtn = new QPushButton("Remove from Windows");
    m_removeBtn->setStyleSheet(
        "QPushButton { background: #f38ba8; color: #1e1e2e; padding: 6px 16px; "
        "border-radius: 4px; font-weight: bold; }"
        "QPushButton:hover { background: #f17497; }");
    connect(m_removeBtn, &QPushButton::clicked, this, &CaInstallDialog::onRemove);

    m_exportBtn = new QPushButton("Export PEM...");
    m_exportBtn->setStyleSheet(
        "QPushButton { background: #89b4fa; color: #1e1e2e; padding: 6px 16px; "
        "border-radius: 4px; font-weight: bold; }"
        "QPushButton:hover { background: #74a8fc; }");
    connect(m_exportBtn, &QPushButton::clicked, this, &CaInstallDialog::onExport);

    btnLayout->addWidget(m_installBtn);
    btnLayout->addWidget(m_removeBtn);
    btnLayout->addWidget(m_exportBtn);
    btnLayout->addStretch();

    mainLayout->addLayout(btnLayout);

    auto *closeBtn = new QPushButton("Close");
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    mainLayout->addWidget(closeBtn, 0, Qt::AlignRight);

    refreshStatus();
}

void CaInstallDialog::refreshStatus()
{
    if (!m_ca || !m_ca->isInitialized()) {
        m_fingerprintLabel->setText("(CA not initialized)");
        m_statusLabel->setText("Not initialized");
        m_statusLabel->setStyleSheet("color: #f38ba8; font-weight: bold;");
        m_installBtn->setEnabled(false);
        m_removeBtn->setEnabled(false);
        m_exportBtn->setEnabled(false);
        return;
    }

    m_fingerprintLabel->setText(m_ca->fingerprint());
    m_exportBtn->setEnabled(true);

    bool installed = m_ca->isInstalledInWindows();
    if (installed) {
        m_statusLabel->setText("Installed in Windows ROOT trust store");
        m_statusLabel->setStyleSheet("color: #a6e3a1; font-weight: bold;");
        m_installBtn->setEnabled(false);
        m_removeBtn->setEnabled(true);
    } else {
        m_statusLabel->setText("Not installed");
        m_statusLabel->setStyleSheet("color: #fab387; font-weight: bold;");
        m_installBtn->setEnabled(true);
        m_removeBtn->setEnabled(false);
    }
}

void CaInstallDialog::onInstall()
{
    if (m_ca->installToWindows()) {
        refreshStatus();
    } else {
        QMessageBox::warning(this, "Install Failed", m_ca->errorString());
    }
}

void CaInstallDialog::onRemove()
{
    auto answer = QMessageBox::question(this, "Remove CA",
        "Remove the StrikeWire CA from the Windows trust store?\n\n"
        "TLS interception will stop working until reinstalled.",
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);

    if (answer == QMessageBox::Yes) {
        if (m_ca->removeFromWindows()) {
            refreshStatus();
        } else {
            QMessageBox::warning(this, "Remove Failed", m_ca->errorString());
        }
    }
}

void CaInstallDialog::onExport()
{
    QString path = QFileDialog::getSaveFileName(
        this, "Export CA Certificate", "strikewire-ca.crt",
        "PEM Certificate (*.crt *.pem)");
    if (path.isEmpty()) return;

    if (m_ca->exportCert(path)) {
        QMessageBox::information(this, "Exported",
            "CA certificate exported to:\n" + path);
    } else {
        QMessageBox::warning(this, "Export Failed", "Could not write certificate.");
    }
}
