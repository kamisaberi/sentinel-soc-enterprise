import QtQuick
import QtQuick.Templates as T

T.Dialog {
    id: control
    padding: 18
    modal: true
    anchors.centerIn: parent
    header: Rectangle {
        height: 44; color: "#0d1528"; radius: 8
        Text { anchors.verticalCenter: parent.verticalCenter; anchors.left: parent.left; anchors.leftMargin: 16; text: control.title; color: "#f8fafc"; font.bold: true; font.pixelSize: 14 }
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: "#1d2c4a" }
    }
    background: Rectangle { color: "#090f1d"; border.color: "#2b426b"; border.width: 1; radius: 10 }
}
