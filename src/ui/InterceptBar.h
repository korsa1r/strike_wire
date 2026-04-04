#pragma once

#include <QWidget>
#include <QLabel>
#include <QToolButton>

class FilterChipEdit;

class InterceptBar : public QWidget {
    Q_OBJECT
public:
    explicit InterceptBar(QWidget *parent = nullptr);

    void setPacketInfo(const QString &info);
    void setSelectionEnabled(bool hasSelection);
    FilterChipEdit *interceptFilter() const { return m_interceptChipEdit; }

signals:
    void forwardClicked();
    void dropClicked();
    void forwardAllClicked();
    void dropAllClicked();
    void filterChanged(const QString &expr);

private:
    FilterChipEdit *m_interceptChipEdit = nullptr;
    QLabel      *m_infoLabel   = nullptr;
    QToolButton *m_forwardBtn  = nullptr;
    QToolButton *m_dropBtn     = nullptr;
    QToolButton *m_fwdAllBtn   = nullptr;
    QToolButton *m_dropAllBtn  = nullptr;
};
