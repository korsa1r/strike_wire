#include "ImportDialog.h"
#include "session/SessionManager.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QMessageBox>
#include <QSettings>
#include <QDir>

ImportDialog::ImportDialog(QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle("Import");
    setMinimumWidth(420);

    auto *layout = new QVBoxLayout(this);

    auto *typeLabel = new QLabel("Type:");
    layout->addWidget(typeLabel);

    m_typeCombo = new QComboBox;
    m_typeCombo->addItems({
        "Packets (PCAP)",
        "Rules (JSON)",
        "Packet File (.packet)",
        "Session (folder)",
        "Filters (JSON)"
    });
    layout->addWidget(m_typeCombo);

    layout->addSpacing(6);

    auto *pathLabel = new QLabel("File:");
    layout->addWidget(pathLabel);

    auto *pathRow = new QHBoxLayout;
    m_pathEdit = new QLineEdit;
    m_browseBtn = new QPushButton("Browse");
    pathRow->addWidget(m_pathEdit, 1);
    pathRow->addWidget(m_browseBtn);
    layout->addLayout(pathRow);

    layout->addSpacing(8);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    m_okBtn = buttons->button(QDialogButtonBox::Ok);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, this, &ImportDialog::onAccept);
    layout->addWidget(buttons);

    connect(m_typeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &ImportDialog::onTypeChanged);
    connect(m_browseBtn, &QPushButton::clicked, this, &ImportDialog::onBrowse);
    connect(m_pathEdit, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_okBtn->setEnabled(!text.trimmed().isEmpty());
    });

    m_okBtn->setEnabled(false);
}

ImportDialog::ImportType ImportDialog::selectedType() const {
    return static_cast<ImportType>(m_typeCombo->currentIndex());
}

QString ImportDialog::filePath() const {
    return m_pathEdit->text().trimmed();
}

void ImportDialog::onTypeChanged(int) {
    m_pathEdit->clear();
}

void ImportDialog::onBrowse() {
    QSettings qs;
    QString lastDir = qs.value("import/lastFolder", QDir::homePath()).toString();

    if (selectedType() == ImportType::Session) {
        QString sessionsDir = SessionManager::sessionsBaseDir();
        QDir().mkpath(sessionsDir);
        QString dir = QFileDialog::getExistingDirectory(this, "Select Session Folder", sessionsDir);
        if (!dir.isEmpty()) {
            m_pathEdit->setText(dir);
            qs.setValue("import/lastFolder", QFileInfo(dir).absolutePath());
        }
    } else {
        QString path = QFileDialog::getOpenFileName(this, "Select File", lastDir,
                                                     filterForCurrentType());
        if (!path.isEmpty()) {
            m_pathEdit->setText(path);
            qs.setValue("import/lastFolder", QFileInfo(path).absolutePath());
        }
    }
}

void ImportDialog::onAccept() {
    QString path = filePath();
    if (path.isEmpty()) {
        QMessageBox::warning(this, "Import", "Please specify a file path.");
        return;
    }

    if (selectedType() == ImportType::Session) {
        QDir dir(path);
        if (!dir.exists()) {
            QMessageBox::warning(this, "Import", "The specified folder does not exist.");
            return;
        }
        if (!QFileInfo::exists(path + "/session.json")) {
            QMessageBox::warning(this, "Import", "The folder does not contain a valid session.");
            return;
        }
    } else {
        if (!QFileInfo::exists(path)) {
            QMessageBox::warning(this, "Import", "The specified file does not exist.");
            return;
        }
    }

    accept();
}

QString ImportDialog::filterForCurrentType() const {
    switch (selectedType()) {
    case ImportType::Packets:    return "Capture files (*.pcap *.pcapng *.cap);;All files (*)";
    case ImportType::Rules:      return "JSON files (*.json);;All files (*)";
    case ImportType::PacketFile: return "Packet Files (*.packet);;All files (*)";
    case ImportType::Session:    return {};
    case ImportType::Filters:    return "JSON files (*.json);;All files (*)";
    }
    return {};
}
