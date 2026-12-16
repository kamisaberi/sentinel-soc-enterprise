import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ColumnLayout {
    spacing: 12

    GlassCard {
        Layout.fillWidth: true; implicitHeight: 72
        accentBorder: studioBackend.slabIntact ? "#0f4c3a" : "#9f1239"
        RowLayout {
            anchors.fill: parent; anchors.margins: 14; spacing: 14
            ColumnLayout {
                Layout.fillWidth: true; spacing: 3
                Text { text: "IMMUTABLE .SLAB CRYPTOGRAPHIC FORENSIC VAULT (1-BYTE TAMPER PROOF)"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true }
                Text { text: "Head SHA-256: " + studioBackend.slabHead; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11; elide: Text.ElideMiddle; Layout.fillWidth: true }
            }
            Rectangle {
                radius: 6; color: studioBackend.slabIntact ? "#052e22" : "#3b0a18"; implicitWidth: 195; implicitHeight: 34
                Text {
                    anchors.centerIn: parent
                    text: (studioBackend.slabIntact ? "CHAIN INTACT // " : "TAMPERED // ") + studioBackend.slabRecords + " REC"
                    color: studioBackend.slabIntact ? "#6ee7b7" : "#fda4af"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11
                }
            }
        }
    }

    GlassCard {
        Layout.fillWidth: true; Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 14; spacing: 8
            RowLayout {
                Layout.fillWidth: true
                Text { text: "SEQ"; color: "#64748b"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11; Layout.preferredWidth: 55 }
                Text { text: "ORIGIN NODE"; color: "#64748b"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11; Layout.preferredWidth: 180 }
                Text { text: "EVENT TYPE"; color: "#64748b"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11; Layout.preferredWidth: 175 }
                Text { text: "RECORD SHA-256"; color: "#64748b"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11; Layout.preferredWidth: 165 }
                Text { text: "FORENSIC PAYLOAD"; color: "#64748b"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11; Layout.fillWidth: true }
            }
            ListView {
                Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 5
                ScrollBar.vertical: ScrollBar {}
                model: studioBackend.slabRecordsList
                delegate: Rectangle {
                    width: ListView.view.width; height: 34; radius: 5; color: "#070b14"
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8
                        Text { text: "#" + modelData.seq; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 55 }
                        Text { text: modelData.nodeId; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 180; elide: Text.ElideRight }
                        Text { text: modelData.eventType; color: "#a78bfa"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 175; elide: Text.ElideRight }
                        Text { text: modelData.sha256; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 165 }
                        Text { text: modelData.payload; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 11; Layout.fillWidth: true; elide: Text.ElideRight }
                    }
                }
            }
        }
    }
}
