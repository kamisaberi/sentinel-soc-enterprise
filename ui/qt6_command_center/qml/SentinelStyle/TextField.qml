import QtQuick
import QtQuick.Templates as T

T.TextField {
    id: control
    implicitWidth: 220; implicitHeight: 34
    leftPadding: 12; rightPadding: 12
    color: "#f8fafc"
    selectionColor: "#0284c7"
    selectedTextColor: "#ffffff"
    placeholderTextColor: "#64748b"
    font.pixelSize: 12
    verticalAlignment: TextInput.AlignVCenter

    background: Rectangle {
        radius: 7
        color: "#070b14"
        border.color: control.activeFocus ? "#38bdf8" : "#223454"
        border.width: 1
    }
}
