#pragma once

#include <QDialog>
#include <QCheckBox>
#include <cstdint>

class TcpFlagsDialog : public QDialog {
    Q_OBJECT
public:
    explicit TcpFlagsDialog(uint8_t currentFlags, QWidget *parent = nullptr);

    uint8_t flagsByte() const;

private:
    QCheckBox *m_fin = nullptr;
    QCheckBox *m_syn = nullptr;
    QCheckBox *m_rst = nullptr;
    QCheckBox *m_psh = nullptr;
    QCheckBox *m_ack = nullptr;
    QCheckBox *m_urg = nullptr;
};
