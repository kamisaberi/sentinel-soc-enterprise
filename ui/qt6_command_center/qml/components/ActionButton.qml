import QtQuick

Rectangle {
    id: btn
    property string text: ""
    property color fillColor: "#14223b"
    property color hoverColor: "#1d3154"
    property color borderColor: "#263b63"
    property color textColor: "#f8fafc"
    signal clicked()

    implicitWidth: labelItem.implicitWidth + 28
    implicitHeight: 34
    radius: 7
    color: ma.pressed ? Qt.darker(hoverColor, 1.1) : (ma.containsMouse ? hoverColor : fillColor)
    border.color: ma.containsMouse ? "#38bdf8" : borderColor
    border.width: 1
    Behavior on color { ColorAnimation { duration: 120 } }

    Text {
        id: labelItem
        anchors.centerIn: parent
        text: btn.text
        color: btn.textColor
        font.pixelSize: 12
        font.weight: Font.DemiBold
    }
    MouseArea {
        id: ma
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: btn.clicked()
    }
}
