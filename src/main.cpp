#include "startup/StartupChecker.h"

#include <QApplication>
#include <memory>
#include <vector>
#include <cstdio>
#include "model/Packet.h"
#include "ui/MainWindow.h"
#include "settings/AppSettings.h"
#include "log/Logger.h"
#include <QIcon>

extern "C" {
#include <openssl/applink.c>
}

Q_DECLARE_METATYPE(std::vector<std::shared_ptr<Packet>>)

int main(int argc, char *argv[]) {
    if (!StartupChecker::runPreflightChecks())
        return 1;

    QApplication app(argc, argv);
    app.setOrganizationName(QStringLiteral("StrikeWire"));
    app.setApplicationName(QStringLiteral("StrikeWire"));
    app.setApplicationVersion(QStringLiteral(APP_VERSION_STR));
    qRegisterMetaType<std::shared_ptr<Packet>>("std::shared_ptr<Packet>");
    qRegisterMetaType<std::vector<std::shared_ptr<Packet>>>("std::vector<std::shared_ptr<Packet>>");
    qRegisterMetaType<LogEntry>("LogEntry");

    app.setWindowIcon(QIcon(QStringLiteral(":/icons/app-icon.svg")));

    auto &settings = AppSettings::instance();
    app.setStyleSheet(AppSettings::generateStylesheet(
        static_cast<int>(settings.theme), settings.accentColor));

    Logger::instance().info("StrikeWire started");

    MainWindow window;
    window.showMaximized();

    return app.exec();
}
