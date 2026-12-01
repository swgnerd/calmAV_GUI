#include "scan/ScanController.h"
#include "updates/DatabaseManager.h"

#include <QCommandLineParser>
#include <QFileInfo>
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTimer>
#include <QUrl>

int main(int argc, char *argv[])
{
    QGuiApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("FileInspector"));
    QCoreApplication::setApplicationName(QStringLiteral("FileInspector"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));
    QGuiApplication::setApplicationDisplayName(QStringLiteral("Инспектор файлов"));
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Локальная проверка файла с помощью ClamAV"));
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument(QStringLiteral("file"), QStringLiteral("Файл для проверки"),
                                 QStringLiteral("[file]"));
    parser.process(app);
    const auto paths = parser.positionalArguments();
    if (paths.size() > 1)
        parser.showHelp(2);

    ScanController scanner;
    DatabaseManager database(scanner.enginePath());
    scanner.setDatabaseManager(&database);
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("scanner"), &scanner);
    engine.rootContext()->setContextProperty(QStringLiteral("database"), &database);
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/FileInspector/Main.qml")));
    if (engine.rootObjects().isEmpty())
        return 1;

    QTimer::singleShot(0, &app, [&] {
        database.start();
        if (!paths.isEmpty())
            scanner.scanFile(QUrl::fromLocalFile(QFileInfo(paths.first()).absoluteFilePath()));
    });
    return app.exec();
}
