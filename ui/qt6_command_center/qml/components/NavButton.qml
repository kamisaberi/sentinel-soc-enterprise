import QtQuick
import QtQuick.Layouts

Rectangle {
    id: nav
    property string code: "01"
    property string label: ""
    property string badgeText: ""
    property color badgeColor: "#38bdf8"
    property bool active: false
    signal clicked()

    height: 44
    radius: 8
    color: active ? "#13203b" : (ma.containsMouse ? "#0f182c" : "transparent")
    border.color: active ? "#28457a" : "transparent"
    border.width: 1
    Behavior on color { ColorAnimation { duration: 120 } }

    Rectangle {
        visible: nav.active
        width: 3
        height: 22
        radius: 2
        color: "#38bdf8"
        anchors.left: parent.left
        anchors.leftMargin: 4
        anchors.verticalCenter: parent.verticalCenter
    }

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: 14
        anchors.rightMargin: 10
        spacing: 8
        Text {
            text: nav.code
            color: nav.active ? "#38bdf8" : "#64748b"
            font.family: "Monospace"
            font.pixelSize: 11
            font.bold: true
        }
        Text {
            text: nav.label
            color: nav.active ? "#f8fafc" : "#94a3b8"
            font.pixelSize: 13
            font.weight: nav.active ? Font.DemiBold : Font.Normal
            Layout.fillWidth: true
            elide: Text.ElideRight
        }
        Rectangle {
            visible: nav.badgeText !== ""
            radius: 10
            color: "#172542"
            border.color: nav.badgeColor
            border.width: 1
            implicitWidth: bTxt.implicitWidth + 12
            implicitHeight: 20
            Text {
                id: bTxt
                anchors.centerIn: parent
                text: nav.badgeText
                color: nav.badgeColor
                font.family: "Monospace"
                font.pixelSize: 10
                font.bold: true
            }
        }
    }

    MouseArea {
        id: ma
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: nav.clicked()
    }
}
