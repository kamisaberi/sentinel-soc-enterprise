import QtQuick
import QtQuick.Templates as T

T.Menu {
    id: control
    implicitWidth: Math.max(220, contentItem.implicitWidth)
    implicitHeight: contentItem.implicitHeight + topPadding + bottomPadding
    topPadding: 6; bottomPadding: 6; leftPadding: 4; rightPadding: 4

    delegate: MenuItem {}
    contentItem: ListView {
        implicitHeight: contentHeight
        model: control.contentModel
        interactive: Window.window ? contentHeight > Window.window.height : false
        clip: true
    }
    background: Rectangle {
        color: "#0b1222"
        border.color: "#25385c"
        border.width: 1
        radius: 8
    }
}
