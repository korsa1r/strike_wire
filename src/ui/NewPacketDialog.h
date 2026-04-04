#pragma once

#include <QDialog>
#include <QLineEdit>
#include <QComboBox>
#include <QLabel>

class NewPacketDialog : public QDialog {
    Q_OBJECT
public:
    explicit NewPacketDialog(int untitledIndex, QWidget *parent = nullptr);

    QString packetName() const;

    QString templateChoice() const;

private:
    QLineEdit *m_nameEdit = nullptr;
    QLabel    *m_extensionLabel = nullptr;
    QComboBox *m_templateCombo = nullptr;
};
