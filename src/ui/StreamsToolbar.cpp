#include "StreamsToolbar.h"
#include "ToolbarHelper.h"

StreamsToolbar::StreamsToolbar(QWidget *parent) : QToolBar("Streams", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_searchBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/search.svg"), "Search in Stream (Ctrl+F)");

    addWidget(m_searchBtn);

    connect(m_searchBtn, &QToolButton::clicked, this, &StreamsToolbar::searchClicked);
}
