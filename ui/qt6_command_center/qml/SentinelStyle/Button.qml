import QtQuick
import QtQuick.Templates as T

T.Button {
    id: control
    implicitWidth: Math.max(implicitBackgroundWidth + leftInset + rightInset,
                            contentItem.implicitWidth + leftPadding + rightPadding)
    implicitHeight: Math.max(implicitBackgroundHeight + topInset + bottomInset,
                             contentItem.implicitHeight + topPadding + bottomPadding)
    leftPadding: 14; rightPadding: 14; topPadding: 7; bottomPadding: 7

    contentItem: Text {
        text: control.text
        font.pixelSize: 12
        font.weight: Font.DemiBold
        color: control.enabled ? (control.highlighted ? "#ffffff" : "#e2e8f0") : "#64748b"
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }

    background: Rectangle {
        implicitWidth: 96; implicitHeight: 34; radius: 7
        color: {
            if (control.highlighted) return control.down ? "#0369a1" : (control.hovered ? "#0284c7" : "#075985");
            return control.down ? "#1e293b" : (control.hovered ? "#1b2942" : "#111a2e");
        }
        border.color: control.highlighted ? "#38bdf8" : (control.hovered ? "#38bdf8" : "#243452")
        border.width: 1
        Behavior on color { ColorAnimation { duration: 110 } }
    }
}
