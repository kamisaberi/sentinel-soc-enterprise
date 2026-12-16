#include "studio/studio_backend.hpp"

#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTimer>

#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    QQuickStyle::setStyle("Basic");
    QGuiApplication app(argc, argv);
    app.setApplicationName("Blackbox Sentinel Sovereign SOC");
    app.setApplicationVersion("2.0.0");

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
    engine.rootContext()->setContextProperty("studioBackend", &backend);
    engine.load(QUrl(QStringLiteral("qrc:/sentinel/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        std::cerr << "[FAIL] Failed to load Main.qml into Qt 6.10 QML engine\n";
        return 1;
    }

    if (self_test) {
        std::cout << "[PASS] sentinel-studio-qt: Qt 6.10.2 QML engine + StudioBackend v2.0 initialized cleanly.\n";
        QTimer::singleShot(150, &app, &QCoreApplication::quit);
    }

    return app.exec();
}
