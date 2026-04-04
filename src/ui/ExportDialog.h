#pragma once

#include <QDialog>
#include <QComboBox>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>

class ExportDialog : public QDialog {
    Q_OBJECT
public:
    enum class ExportType {
        Packets,
        Rules,
        PacketFile,
        Statistics,
        Stream,
        Session,
        CaCertificate,
        Filters
    };

    explicit ExportDialog(QWidget *parent = nullptr);

    ExportType selectedType() const;
    QString filePath() const;

    void setPacketFileName(const QString &name);
    void setStreamName(const QString &name);

private slots:
    void onTypeChanged(int index);
    void onBrowseFolder();
    void onAccept();

private:
    QString extensionForCurrentType() const;
    QString defaultNameForCurrentType() const;

    QComboBox   *m_typeCombo      = nullptr;
    QLineEdit   *m_nameEdit       = nullptr;
    QLabel      *m_extensionLabel = nullptr;
    QLineEdit   *m_folderEdit     = nullptr;
    QPushButton *m_browseBtn      = nullptr;
    QPushButton *m_okBtn          = nullptr;

    QString m_packetFileName;
    QString m_streamName;
};
