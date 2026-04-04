#include "ExportDialog.h"
#include "settings/AppSettings.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QMessageBox>
#include <QSettings>
#include <QDir>
#include <QDateTime>

ExportDialog::ExportDialog(QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle("Export");
    setMinimumWidth(420);

    auto tc = AppSettings::currentColors();

    auto *layout = new QVBoxLayout(this);

    auto *typeLabel = new QLabel("Type:");
    layout->addWidget(typeLabel);

    m_typeCombo = new QComboBox;
    m_typeCombo->addItems({
        "Packets (PCAP)",
        "Rules (JSON)",
        "Packet File (.packet)",
        "Statistics (CSV)",
        "Stream (.bin)",
        "Session (folder)",
        "CA Certificate (.crt)",
        "Filters (JSON)"
    });
    layout->addWidget(m_typeCombo);

    layout->addSpacing(6);

    auto *nameLabel = new QLabel("Name:");
    layout->addWidget(nameLabel);

    auto *nameRow = new QHBoxLayout;
    m_nameEdit = new QLineEdit;
    m_nameEdit->setMaxLength(100);
    m_extensionLabel = new QLabel;
    m_extensionLabel->setStyleSheet(QString("color: %1;").arg(tc.subtext));
    nameRow->addWidget(m_nameEdit, 1);
    nameRow->addWidget(m_extensionLabel);
    layout->addLayout(nameRow);

    layout->addSpacing(6);

    auto *folderLabel = new QLabel("Folder:");
    layout->addWidget(folderLabel);

    auto *folderRow = new QHBoxLayout;
    m_folderEdit = new QLineEdit;
    m_browseBtn = new QPushButton("Browse");
    folderRow->addWidget(m_folderEdit, 1);
    folderRow->addWidget(m_browseBtn);
    layout->addLayout(folderRow);

    layout->addSpacing(8);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    m_okBtn = buttons->button(QDialogButtonBox::Ok);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, this, &ExportDialog::onAccept);
    layout->addWidget(buttons);

    QSettings qs;
    m_folderEdit->setText(qs.value("export/lastFolder", QDir::homePath()).toString());

    connect(m_typeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &ExportDialog::onTypeChanged);
    connect(m_browseBtn, &QPushButton::clicked, this, &ExportDialog::onBrowseFolder);
    connect(m_nameEdit, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_okBtn->setEnabled(!text.trimmed().isEmpty());
    });

    onTypeChanged(0);
}

ExportDialog::ExportType ExportDialog::selectedType() const {
    return static_cast<ExportType>(m_typeCombo->currentIndex());
}

QString ExportDialog::filePath() const {
    QString folder = m_folderEdit->text().trimmed();
    QString name = m_nameEdit->text().trimmed();
    QString ext = extensionForCurrentType();
    if (folder.isEmpty() || name.isEmpty()) return {};
    return folder + "/" + name + ext;
}

void ExportDialog::setPacketFileName(const QString &name) {
    m_packetFileName = name;
    if (selectedType() == ExportType::PacketFile)
        m_nameEdit->setText(name);
}

void ExportDialog::setStreamName(const QString &name) {
    m_streamName = name;
    if (selectedType() == ExportType::Stream)
        m_nameEdit->setText(name);
}

void ExportDialog::onTypeChanged(int) {
    m_nameEdit->setText(defaultNameForCurrentType());
    QString ext = extensionForCurrentType();
    m_extensionLabel->setText(ext);
    m_extensionLabel->setVisible(!ext.isEmpty());
}

void ExportDialog::onBrowseFolder() {
    QString dir = QFileDialog::getExistingDirectory(this, "Select Folder", m_folderEdit->text());
    if (!dir.isEmpty())
        m_folderEdit->setText(dir);
}

void ExportDialog::onAccept() {
    QString folder = m_folderEdit->text().trimmed();
    QString name = m_nameEdit->text().trimmed();

    if (name.isEmpty()) {
        QMessageBox::warning(this, "Export", "Please enter a file name.");
        return;
    }

    QDir dir(folder);
    if (!dir.exists()) {
        QMessageBox::warning(this, "Export", "The specified folder does not exist.");
        return;
    }

    auto type = selectedType();

    QString full = filePath();
    bool isFolder = (type == ExportType::Session);

    if (isFolder) {
        if (QDir(full).exists()) {
            auto answer = QMessageBox::question(this, "Export",
                "A folder with this name already exists.\nOverwrite it?",
                QMessageBox::Yes | QMessageBox::Cancel);
            if (answer != QMessageBox::Yes) return;
        }
    } else {
        if (QFileInfo::exists(full)) {
            auto answer = QMessageBox::question(this, "Export",
                "A file with this name already exists.\nOverwrite it?",
                QMessageBox::Yes | QMessageBox::Cancel);
            if (answer != QMessageBox::Yes) return;
        }
    }

    QSettings qs;
    qs.setValue("export/lastFolder", folder);

    accept();
}

QString ExportDialog::extensionForCurrentType() const {
    switch (selectedType()) {
    case ExportType::Packets:
        return AppSettings::instance().defaultExportFormat == AppSettings::PcapFormat::Pcapng
            ? ".pcapng" : ".pcap";
    case ExportType::Rules:         return ".json";
    case ExportType::PacketFile:    return ".packet";
    case ExportType::Statistics:    return ".csv";
    case ExportType::Stream:        return ".bin";
    case ExportType::Session:       return {};
    case ExportType::CaCertificate: return ".crt";
    case ExportType::Filters:       return ".json";
    }
    return {};
}

QString ExportDialog::defaultNameForCurrentType() const {
    switch (selectedType()) {
    case ExportType::Packets:       return "capture";
    case ExportType::Rules:         return "rules";
    case ExportType::PacketFile:
        return m_packetFileName.isEmpty() ? "packet" : m_packetFileName;
    case ExportType::Statistics:    return "stats";
    case ExportType::Stream:
        return m_streamName.isEmpty() ? "stream" : m_streamName;
    case ExportType::Session:
        return "session_" + QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss");
    case ExportType::CaCertificate: return "strikewire-ca";
    case ExportType::Filters:       return "filters";
    }
    return "export";
}
