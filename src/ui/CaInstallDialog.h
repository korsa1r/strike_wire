#pragma once

#include <QDialog>
#include <QLabel>
#include <QPushButton>

class CertificateAuthority;

class CaInstallDialog : public QDialog {
    Q_OBJECT
public:
    explicit CaInstallDialog(CertificateAuthority *ca, QWidget *parent = nullptr);

private slots:
    void onInstall();
    void onRemove();
    void onExport();
    void refreshStatus();

private:
    CertificateAuthority *m_ca;
    QLabel      *m_statusLabel      = nullptr;
    QLabel      *m_fingerprintLabel = nullptr;
    QPushButton *m_installBtn       = nullptr;
    QPushButton *m_removeBtn        = nullptr;
    QPushButton *m_exportBtn        = nullptr;
};
