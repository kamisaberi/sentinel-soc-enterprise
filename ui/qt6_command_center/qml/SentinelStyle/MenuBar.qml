import QtQuick
import QtQuick.Templates as T

T.MenuBar {
    id: control
    implicitWidth: Math.max(implicitBackgroundWidth, contentWidth + leftPadding + rightPadding)
    implicitHeight: 32
    leftPadding: 6; rightPadding: 6

    delegate: MenuBarItem {}
    contentItem: Row { spacing: 2; Repeater { model: control.contentModel } }
    background: Rectangle {
        color: "#070b14"
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: "#19243b" }
    }
}
