import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

RowLayout {
    spacing: 14
    property int selectedIndex: 0

    // Left: Correlated Multi-Host Incidents
    GlassCard {
        Layout.preferredWidth: 440
        Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 14
            spacing: 10
            Text { text: "CORRELATED KILL-CHAIN INCIDENTS"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 8
                model: studioBackend.incidents
                delegate: Rectangle {
                    width: ListView.view.width
                    height: 82
                    radius: 8
                    color: selectedIndex === index ? "#16233d" : "#0a101e"
                    border.color: selectedIndex === index ? "#38bdf8" : "#1b2842"
                    ColumnLayout {
                        anchors.fill: parent
                        anchors.margins: 12
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            Text { text: modelData.incidentId; color: "#f43f5e"; font.family: "Monospace"; font.bold: true; font.pixelSize: 13 }
                            Text { text: modelData.attackerIp; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 13 }
                            Item { Layout.fillWidth: true }
                            Rectangle {
                                radius: 4; color: "#052e22"; implicitWidth: sTxt.implicitWidth + 12; implicitHeight: 20
                                Text { id: sTxt; anchors.centerIn: parent; text: modelData.status; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                            }
                        }
                        RowLayout {
                            spacing: 12
                            Text { text: "Raw Alerts Fused: " + modelData.rawAlerts; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                            Text { text: "MITRE Stages: " + modelData.stages; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 11 }
                        }
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: selectedIndex = index
                    }
                }
            }
        }
    }

    // Right: Live Neural Shapley XAI Waterfall + Counterfactual CBF Recovery
    ColumnLayout {
        Layout.fillWidth: true
        Layout.fillHeight: true
        spacing: 14

        property var activeInc: (studioBackend.incidents.length > selectedIndex) ? studioBackend.incidents[selectedIndex] : null

        GlassCard {
            Layout.fillWidth: true
            Layout.fillHeight: true
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 12
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "AMORTIZED NEURAL SHAPLEY XAI ATTRIBUTION (TOP-5 DRIVERS)"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
                    Item { Layout.fillWidth: true }
                    Text {
                        text: activeInc ? (activeInc.incidentId + " // " + activeInc.attackerIp) : "No incident selected"
                        color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11
                    }
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Repeater {
                        model: activeInc ? activeInc.xaiDrivers : []
                        delegate: ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 4
                            RowLayout {
                                Layout.fillWidth: true
                                Text { text: modelData.feature; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 12; Layout.preferredWidth: 220 }
                                Text { text: "obs=" + modelData.observed; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 11 }
                                Item { Layout.fillWidth: true }
                                Text { text: modelData.pct.toFixed(2) + "%"; color: "#a78bfa"; font.family: "Monospace"; font.bold: true; font.pixelSize: 12 }
                            }
                            Rectangle {
                                Layout.fillWidth: true
                                height: 10
                                radius: 5
                                color: "#0a101e"
                                Rectangle {
                                    width: Math.max(8, parent.width * Math.min(1.0, modelData.pct / 35.0))
                                    height: parent.height
                                    radius: 5
                                    color: index === 0 ? "#f43f5e" : (index === 1 ? "#a78bfa" : "#38bdf8")
                                }
                            }
                        }
                    }
                }
                Item { Layout.fillHeight: true }
            }
        }

        GlassCard {
            Layout.fillWidth: true
            implicitHeight: 190
            accentBorder: "#0f4c3a"
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 10
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "COUNTERFACTUAL CBF SAFE RECOVERY PLAN"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
                    Item { Layout.fillWidth: true }
                    Rectangle {
                        radius: 4; color: "#052e22"; implicitWidth: 135; implicitHeight: 22
                        Text { anchors.centerIn: parent; text: "100% CBF FEASIBLE"; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 16
                    Rectangle {
                        Layout.preferredWidth: 240; height: 105; radius: 8; color: "#0a101e"; border.color: "#1b2842"
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 12
                            Text { text: "SAFETY MARGIN RECOVERY h(x)"; color: "#64748b"; font.pixelSize: 10; font.bold: true }
                            Text {
                                text: activeInc && activeInc.counterfactual && activeInc.counterfactual.postMargin !== undefined
                                    ? (activeInc.counterfactual.preMargin.toFixed(3) + " -> +" + activeInc.counterfactual.postMargin.toFixed(3))
                                    : "Awaiting telemetry"
                                color: "#10b981"; font.family: "Monospace"; font.pixelSize: 18; font.bold: true
                            }
                            Text { text: "Nagumo forward invariance restored"; color: "#94a3b8"; font.pixelSize: 11 }
                        }
                    }
                    Rectangle {
                        Layout.fillWidth: true; height: 105; radius: 8; color: "#0a101e"; border.color: "#1b2842"
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 12
                            Text { text: "RECOMMENDED SAFE ACTUATOR SETPOINTS (OPENVINO)"; color: "#64748b"; font.pixelSize: 10; font.bold: true }
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                Repeater {
                                    model: (activeInc && activeInc.counterfactual && activeInc.counterfactual.setpoints) ? activeInc.counterfactual.setpoints : []
                                    delegate: Rectangle {
                                        Layout.fillWidth: true; height: 54; radius: 6; color: "#111b30"; border.color: "#22365c"
                                        ColumnLayout {
                                            anchors.centerIn: parent
                                            Text { text: "u[" + index + "]"; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 10; anchors.horizontalCenter: parent.horizontalCenter }
                                            Text { text: modelData.toFixed(4); color: "#38bdf8"; font.family: "Monospace"; font.bold: true; font.pixelSize: 14; anchors.horizontalCenter: parent.horizontalCenter }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
