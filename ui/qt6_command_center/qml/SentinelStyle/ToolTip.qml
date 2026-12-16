import QtQuick
import QtQuick.Templates as T

T.ToolTip {
    id: control
    padding: 8
    contentItem: Text { text: control.text; font.pixelSize: 11; color: "#f8fafc" }
    background: Rectangle { color: "#0f172a"; border.color: "#38bdf8"; radius: 6 }
}
