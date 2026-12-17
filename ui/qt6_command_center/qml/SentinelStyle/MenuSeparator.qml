import QtQuick
import QtQuick.Templates as T

T.MenuSeparator {
    id: control
    implicitWidth: 200
    implicitHeight: 9
    padding: 4
    contentItem: Rectangle {
        implicitWidth: 180
        implicitHeight: 1
        color: "#1e2c4a"
    }
    background: Rectangle { color: "transparent" }
}
