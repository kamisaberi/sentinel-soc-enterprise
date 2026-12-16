import QtQuick
import QtQuick.Templates as T

T.MenuItem {
    id: control
    implicitWidth: 230
    implicitHeight: 32
    leftPadding: 12; rightPadding: 12

    contentItem: Text {
        text: control.text
        font.pixelSize: 12
        color: control.enabled ? (control.highlighted ? "#38bdf8" : "#e2e8f0") : "#64748b"
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
    background: Rectangle {
        radius: 5
        color: control.highlighted ? "#152544" : "transparent"
    }
}
