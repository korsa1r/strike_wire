#pragma once

#include <QLabel>

class QPropertyAnimation;

class ShortcutToast : public QLabel {
    Q_OBJECT
    Q_PROPERTY(qreal opacity READ opacity WRITE setOpacity)
public:
    explicit ShortcutToast(QWidget *parent);
    void show(const QString &text);
    qreal opacity() const;
    void setOpacity(qreal o);

protected:
    void paintEvent(QPaintEvent *) override;

private:
    qreal m_opacity = 0.0;
    QPropertyAnimation *m_anim = nullptr;
};
