import QtQuick
import QtQuick.Templates as T

T.MenuBarItem {
    id: control
    implicitWidth: contentItem.implicitWidth + 20
    implicitHeight: 30
    leftPadding: 10; rightPadding: 10

    contentItem: Text {
        text: control.text
        font.pixelSize: 12
        font.weight: control.highlighted ? Font.DemiBold : Font.Normal
        color: control.highlighted ? "#38bdf8" : "#cbd5e1"
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
    }
    background: Rectangle {
        radius: 5
        color: control.highlighted ? "#13203b" : (control.hovered ? "#0e172a" : "transparent")
    }
}
