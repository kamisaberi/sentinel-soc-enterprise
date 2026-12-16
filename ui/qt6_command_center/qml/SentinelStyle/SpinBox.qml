import QtQuick
import QtQuick.Templates as T

T.SpinBox {
    id: control
    implicitWidth: 130; implicitHeight: 34
    leftPadding: 34; rightPadding: 34

    contentItem: TextInput {
        text: control.textFromValue(control.value, control.locale)
        font.family: "Monospace"; font.pixelSize: 12; font.bold: true
        color: "#f8fafc"
        horizontalAlignment: Qt.AlignHCenter
        verticalAlignment: Qt.AlignVCenter
        readOnly: !control.editable
        validator: control.validator
    }
    up.indicator: Rectangle {
        x: control.width - width; height: control.height; width: 32
        radius: 6; color: control.up.pressed ? "#1e3a5f" : "#111a2e"; border.color: "#223454"
        Text { anchors.centerIn: parent; text: "+"; color: "#38bdf8"; font.bold: true }
    }
    down.indicator: Rectangle {
        x: 0; height: control.height; width: 32
        radius: 6; color: control.down.pressed ? "#1e3a5f" : "#111a2e"; border.color: "#223454"
        Text { anchors.centerIn: parent; text: "-"; color: "#38bdf8"; font.bold: true }
    }
    background: Rectangle { radius: 7; color: "#070b14"; border.color: "#223454" }
}
