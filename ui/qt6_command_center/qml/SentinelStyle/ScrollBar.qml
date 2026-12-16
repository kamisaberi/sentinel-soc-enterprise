import QtQuick
import QtQuick.Templates as T

T.ScrollBar {
    id: control
    implicitWidth: 8; implicitHeight: 8
    padding: 1
    contentItem: Rectangle {
        implicitWidth: 6; implicitHeight: 6; radius: 3
        color: control.pressed ? "#38bdf8" : "#283c63"
        opacity: control.active ? 1.0 : 0.45
    }
    background: Rectangle { color: "transparent" }
}
