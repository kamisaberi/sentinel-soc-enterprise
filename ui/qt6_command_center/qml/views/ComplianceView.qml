import QtQuick
import QtQuick.Layouts
import "../components"

ColumnLayout {
    spacing: 14

    GlassCard {
        Layout.fillWidth: true; implicitHeight: 68
        accentBorder: "#0f4c3a"
        RowLayout {
            anchors.fill: parent; anchors.margins: 14
            ColumnLayout {
                spacing: 2
                Text { text: "SIX-FRAMEWORK REGULATORY ASSURANCE & AUDIT CENTER"; color: "#f8fafc"; font.bold: true; font.pixelSize: 14 }
                Text { text: "Live traceability from kernel eBPF/XDP, Nagumo CBF, .slab custody & TRiSM telemetry ($0.00 Cloud Egress)"; color: "#94a3b8"; font.pixelSize: 12 }
            }
            Item { Layout.fillWidth: true }
            Rectangle {
                radius: 6; color: "#052e22"; implicitWidth: 170; implicitHeight: 34
                Text {
                    anchors.centerIn: parent
                    text: "OVERALL: " + studioBackend.complianceOverallPct.toFixed(1) + "%"
                    color: "#6ee7b7"; font.family: "Monospace"; font.bold: true; font.pixelSize: 13
                }
            }
        }
    }

    GridLayout {
        Layout.fillWidth: true
        Layout.fillHeight: true
        columns: 2
        rowSpacing: 12
        columnSpacing: 12
        Repeater {
            model: studioBackend.complianceFrameworks
            delegate: GlassCard {
                Layout.fillWidth: true
                Layout.fillHeight: true
                accentBorder: modelData.status === "COMPLIANT" ? "#0f4c3a" : "#9f1239"
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 16; spacing: 8
                    RowLayout {
                        Layout.fillWidth: true
                        Text { text: modelData.framework; color: "#f8fafc"; font.bold: true; font.pixelSize: 14; Layout.fillWidth: true; elide: Text.ElideRight }
                        Rectangle {
                            radius: 4; color: "#052e22"; implicitWidth: 96; implicitHeight: 22
                            Text { anchors.centerIn: parent; text: modelData.status + " " + modelData.readinessPct.toFixed(0) + "%"; color: "#6ee7b7"; font.family: "Monospace"; font.bold: true; font.pixelSize: 10 }
                        }
                    }
                    Rectangle {
                        Layout.fillWidth: true; height: 6; radius: 3; color: "#0a101e"
                        Rectangle { width: parent.width * (modelData.readinessPct / 100.0); height: parent.height; radius: 3; color: "#10b981" }
                    }
                    Text { text: modelData.evidence; color: "#94a3b8"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true; Layout.fillHeight: true }
                }
            }
        }
    }
}
