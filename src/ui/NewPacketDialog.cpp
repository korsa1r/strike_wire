#include "NewPacketDialog.h"
#include "utils/PacketNameUtils.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QDialogButtonBox>

NewPacketDialog::NewPacketDialog(int untitledIndex, QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle("New Packet");
    setMinimumWidth(360);

    auto *layout = new QVBoxLayout(this);

    auto *nameLabel = new QLabel("Name:");
    layout->addWidget(nameLabel);

    auto *nameRow = new QHBoxLayout;
    m_nameEdit = new QLineEdit;
    m_nameEdit->setText(QString("untitled-%1").arg(untitledIndex));
    m_nameEdit->setMaxLength(50);
    m_nameEdit->selectAll();

    m_extensionLabel = new QLabel(".packet");
    m_extensionLabel->setStyleSheet("color: #6c7086;");

    nameRow->addWidget(m_nameEdit, 1);
    nameRow->addWidget(m_extensionLabel);
    layout->addLayout(nameRow);

    auto *templateLabel = new QLabel("Template:");
    m_templateCombo = new QComboBox;
    m_templateCombo->addItems({
        "Empty",
        "IPv4 / TCP",
        "IPv4 / UDP",
        "IPv4 / ICMP",
        "IPv6 / TCP"
    });
    m_templateCombo->setCurrentIndex(1);

    layout->addWidget(templateLabel);
    layout->addWidget(m_templateCombo);

    layout->addSpacing(8);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}

QString NewPacketDialog::packetName() const {
    return PacketNameUtils::withExtension(m_nameEdit->text());
}

QString NewPacketDialog::templateChoice() const {
    return m_templateCombo->currentText();
}
