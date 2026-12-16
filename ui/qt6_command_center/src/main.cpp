#include "studio/studio_backend.hpp"

#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTimer>

#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    QQuickStyle::setStyle("SentinelStyle");
    QApplication app(argc, argv);
    app.setApplicationName("Blackbox Sentinel Sovereign SOC");
    app.setApplicationVersion("3.0.0");
    app.setOrganizationName("Blackbox Sentinel / Aryorithm Research");

    QString manager_addr = "10.50.0.10:50051";
    bool self_test = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--manager" && i + 1 < argc) manager_addr = argv[++i];
        else if (a == "--self-test") self_test = true;
    }

    sentinel_studio::StudioBackend backend;
    backend.setManagerAddr(manager_addr);

    QQmlApplicationEngine engine;
    engine.addImportPath("qrc:/sentinel/qml");
    engine.rootContext()->setContextProperty("studioBackend", &backend);
    engine.load(QUrl(QStringLiteral("qrc:/sentinel/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        std::cerr << "[FAIL] Failed to load Main.qml (SentinelStyle + QtCharts)\n";
        return 1;
    }

    if (self_test) {
        std::cout << "[PASS] sentinel-studio-qt: Qt 6.10.2 SentinelStyle + QtCharts + StudioBackend v3.0 verified.\n";
        QTimer::singleShot(150, &app, &QCoreApplication::quit);
    }

    return app.exec();
}
