#include "ShortcutToast.h"
#include <QPainter>
#include <QPropertyAnimation>
#include <QEasingCurve>

ShortcutToast::ShortcutToast(QWidget *parent) : QLabel(parent) {
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setAttribute(Qt::WA_TranslucentBackground);
    setAlignment(Qt::AlignCenter);
    setVisible(false);

    QFont f = font();
    f.setPointSize(14);
    f.setBold(true);
    setFont(f);

    m_anim = new QPropertyAnimation(this, "opacity", this);
    m_anim->setDuration(1500);
    m_anim->setStartValue(1.0);
    m_anim->setEndValue(0.0);
    m_anim->setEasingCurve(QEasingCurve::OutCubic);

    connect(m_anim, &QPropertyAnimation::finished, this, [this] {
        setVisible(false);
    });
}

void ShortcutToast::show(const QString &text) {
    setText(text);

    QFontMetrics fm(font());
    int w = fm.horizontalAdvance(text) + 32;
    int h = fm.height() + 20;
    resize(w, h);

    if (parentWidget()) {
        QWidget *p = parentWidget();
        move((p->width() - w) / 2, (p->height() - h) / 2);
    }

    m_opacity = 1.0;
    setVisible(true);
    raise();
    m_anim->stop();
    m_anim->start();
}

qreal ShortcutToast::opacity() const {
    return m_opacity;
}

void ShortcutToast::setOpacity(qreal o) {
    m_opacity = o;
    update();
}

void ShortcutToast::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    QColor bg(0x31, 0x32, 0x44);
    bg.setAlphaF(m_opacity * 0.92);
    p.setBrush(bg);
    p.setPen(Qt::NoPen);
    p.drawRoundedRect(rect(), 8, 8);

    QColor fg(0xcd, 0xd6, 0xf4);
    fg.setAlphaF(m_opacity);
    p.setPen(fg);
    p.setFont(font());
    p.drawText(rect(), Qt::AlignCenter, text());
}
