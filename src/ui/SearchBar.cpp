#include "SearchBar.h"
#include <QHBoxLayout>

SearchBar::SearchBar(QWidget *parent) : QWidget(parent) {
    setVisible(false);

    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(4, 2, 4, 2);
    layout->setSpacing(4);

    auto *searchLabel = new QLabel("Search:");
    searchLabel->setStyleSheet("font-weight: bold;");
    layout->addWidget(searchLabel);

    m_searchEdit = new QLineEdit;
    m_searchEdit->setPlaceholderText("IP, port, protocol, or text...");
    m_searchEdit->setMinimumWidth(200);
    m_searchEdit->setMaximumWidth(400);
    layout->addWidget(m_searchEdit);

    auto *prevBtn = new QToolButton;
    prevBtn->setText(QStringLiteral("\u25B2"));
    prevBtn->setToolTip("Previous match");
    layout->addWidget(prevBtn);

    auto *nextBtn = new QToolButton;
    nextBtn->setText(QStringLiteral("\u25BC"));
    nextBtn->setToolTip("Next match");
    layout->addWidget(nextBtn);

    m_searchCountLabel = new QLabel;
    layout->addWidget(m_searchCountLabel);

    layout->addStretch();

    auto *closeBtn = new QToolButton;
    closeBtn->setText(QStringLiteral("\u2715"));
    closeBtn->setToolTip("Close search");
    layout->addWidget(closeBtn);

    m_debounce = new QTimer(this);
    m_debounce->setSingleShot(true);
    m_debounce->setInterval(200);

    connect(m_searchEdit, &QLineEdit::textChanged, this, [this] {
        m_debounce->start();
    });
    connect(m_debounce, &QTimer::timeout, this, [this] {
        emit searchTextChanged(m_searchEdit->text());
    });
    connect(m_searchEdit, &QLineEdit::returnPressed, this, &SearchBar::searchNext);
    connect(prevBtn, &QToolButton::clicked, this, &SearchBar::searchPrev);
    connect(nextBtn, &QToolButton::clicked, this, &SearchBar::searchNext);
    connect(closeBtn, &QToolButton::clicked, this, [this] {
        setVisible(false);
        m_searchEdit->clear();
        m_searchCountLabel->clear();
        emit closed();
    });
}

void SearchBar::setResultCount(int current, int total) {
    if (total == 0)
        m_searchCountLabel->setText("0 matches");
    else
        m_searchCountLabel->setText(QString("%1 of %2").arg(current + 1).arg(total));
}

void SearchBar::clearResults() {
    m_searchCountLabel->clear();
}
