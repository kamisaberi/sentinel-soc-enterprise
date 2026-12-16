import QtQuick
import QtQuick.Layouts

Rectangle {
    id: nav
    property string iconSource: ""
    property string label: ""
    property string badgeText: ""
    property color badgeColor: "#38bdf8"
    property bool active: false
    signal clicked()

    height: 44
    radius: 8
    color: active ? "#12203b" : (ma.containsMouse ? "#0f192e" : "transparent")
    border.color: active ? "#27477d" : "transparent"
    border.width: 1
    Behavior on color { ColorAnimation { duration: 120 } }

    Rectangle {
        visible: nav.active
        width: 3; height: 22; radius: 2; color: "#38bdf8"
        anchors.left: parent.left; anchors.leftMargin: 4; anchors.verticalCenter: parent.verticalCenter
    }

    RowLayout {
        anchors.fill: parent; anchors.leftMargin: 14; anchors.rightMargin: 10; spacing: 10
        Image {
            source: nav.iconSource
            sourceSize.width: 16; sourceSize.height: 16
            opacity: nav.active ? 1.0 : 0.65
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
            radius: 10; color: "#152340"; border.color: nav.badgeColor; border.width: 1
            implicitWidth: bTxt.implicitWidth + 12; implicitHeight: 20
            Text { id: bTxt; anchors.centerIn: parent; text: nav.badgeText; color: nav.badgeColor; font.family: "Monospace"; font.pixelSize: 10; font.bold: true }
        }
    }

    MouseArea {
        id: ma; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
        onClicked: nav.clicked()
    }
}
