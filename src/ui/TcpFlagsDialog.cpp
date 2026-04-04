#include "TcpFlagsDialog.h"
#include <QVBoxLayout>
#include <QDialogButtonBox>
#include <QLabel>

TcpFlagsDialog::TcpFlagsDialog(uint8_t currentFlags, QWidget *parent)
    : QDialog(parent) {
    setWindowTitle("Edit TCP Flags");
    setMinimumWidth(200);

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(new QLabel("Select TCP flags:"));

    m_urg = new QCheckBox("URG (Urgent)");
    m_ack = new QCheckBox("ACK (Acknowledgment)");
    m_psh = new QCheckBox("PSH (Push)");
    m_rst = new QCheckBox("RST (Reset)");
    m_syn = new QCheckBox("SYN (Synchronize)");
    m_fin = new QCheckBox("FIN (Finish)");

    m_fin->setChecked(currentFlags & 0x01);
    m_syn->setChecked(currentFlags & 0x02);
    m_rst->setChecked(currentFlags & 0x04);
    m_psh->setChecked(currentFlags & 0x08);
    m_ack->setChecked(currentFlags & 0x10);
    m_urg->setChecked(currentFlags & 0x20);

    layout->addWidget(m_urg);
    layout->addWidget(m_ack);
    layout->addWidget(m_psh);
    layout->addWidget(m_rst);
    layout->addWidget(m_syn);
    layout->addWidget(m_fin);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}

uint8_t TcpFlagsDialog::flagsByte() const {
    uint8_t flags = 0;
    if (m_fin->isChecked()) flags |= 0x01;
    if (m_syn->isChecked()) flags |= 0x02;
    if (m_rst->isChecked()) flags |= 0x04;
    if (m_psh->isChecked()) flags |= 0x08;
    if (m_ack->isChecked()) flags |= 0x10;
    if (m_urg->isChecked()) flags |= 0x20;
    return flags;
}
