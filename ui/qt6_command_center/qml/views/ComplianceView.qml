import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtCharts
import "../components"

ColumnLayout {
    spacing: 12
    signal requestExport()

    RowLayout {
        Layout.fillWidth: true; Layout.preferredHeight: 205; spacing: 12

        GlassCard {
            Layout.preferredWidth: 320; Layout.fillHeight: true; accentBorder: "#0f4c3a"
            ChartView {
                anchors.fill: parent
                title: "Overall Readiness: " + studioBackend.complianceOverallPct.toFixed(1) + "%"
                titleColor: "#6ee7b7"; titleFont.pixelSize: 13; titleFont.bold: true
                backgroundColor: "transparent"; legend.visible: false; antialiasing: true
                PieSeries {
                    holeSize: 0.62
                    PieSlice { label: "Compliant"; value: studioBackend.complianceOverallPct; color: "#10b981" }
                    PieSlice { label: "Gap"; value: Math.max(0.0, 100.0 - studioBackend.complianceOverallPct); color: "#1e293b" }
                }
            }
        }

        GlassCard {
            Layout.fillWidth: true; Layout.fillHeight: true; accentBorder: "#0f4c3a"
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 18; spacing: 10
                Text { text: "SIX-FRAMEWORK REGULATORY ASSURANCE & AUDIT CENTER"; color: "#f8fafc"; font.bold: true; font.pixelSize: 15 }
                Text {
                    text: "Continuous runtime verification across IEC 62443 / NIST SP 800-82, EU NIS2 / CRA, ISO/TS 15066 / IEC 61508, ECSS / CCSDS 132 & 133, EU AI Act / OWASP LLM Top 10 v2.0, and HIPAA / GDPR Art. 25 — anchored in volatile ShmRing isolation and $0.00 cloud egress."
                    color: "#94a3b8"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true
                }
                Item { Layout.fillHeight: true }
                RowLayout {
                    Button { text: "Export Signed JSON Dossier"; highlighted: true; onClicked: requestExport() }
                    Text { text: "Zero Cloud Egress: $0.00"; color: "#10b981"; font.family: "Monospace"; font.bold: true; font.pixelSize: 12 }
                }
            }
        }
    }

    GridLayout {
        Layout.fillWidth: true; Layout.fillHeight: true; columns: 2; rowSpacing: 12; columnSpacing: 12
        Repeater {
            model: studioBackend.complianceFrameworks
            delegate: GlassCard {
                Layout.fillWidth: true; Layout.fillHeight: true
                accentBorder: modelData.status === "COMPLIANT" ? "#0f4c3a" : "#9f1239"
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 14; spacing: 8
                    RowLayout {
                        Layout.fillWidth: true
                        Text { text: modelData.framework; color: "#f8fafc"; font.bold: true; font.pixelSize: 13; Layout.fillWidth: true; elide: Text.ElideRight }
                        Rectangle {
                            radius: 4; color: "#052e22"; implicitWidth: 96; implicitHeight: 22
                            Text { anchors.centerIn: parent; text: modelData.status + " " + modelData.readinessPct.toFixed(0) + "%"; color: "#6ee7b7"; font.family: "Monospace"; font.bold: true; font.pixelSize: 10 }
                        }
                    }
                    Rectangle {
                        Layout.fillWidth: true; height: 6; radius: 3; color: "#070b14"
                        Rectangle { width: parent.width * (modelData.readinessPct / 100.0); height: parent.height; radius: 3; color: "#10b981" }
                    }
                    Text { text: modelData.evidence; color: "#94a3b8"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true; Layout.fillHeight: true }
                }
            }
        }
    }
}
