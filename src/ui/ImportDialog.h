#pragma once

#include <QDialog>
#include <QComboBox>
#include <QLineEdit>
#include <QPushButton>

class ImportDialog : public QDialog {
    Q_OBJECT
public:
    enum class ImportType {
        Packets,
        Rules,
        PacketFile,
        Session,
        Filters
    };

    explicit ImportDialog(QWidget *parent = nullptr);

    ImportType selectedType() const;
    QString filePath() const;

private slots:
    void onTypeChanged(int index);
    void onBrowse();
    void onAccept();

private:
    QString filterForCurrentType() const;

    QComboBox   *m_typeCombo = nullptr;
    QLineEdit   *m_pathEdit  = nullptr;
    QPushButton *m_browseBtn = nullptr;
    QPushButton *m_okBtn     = nullptr;
};
