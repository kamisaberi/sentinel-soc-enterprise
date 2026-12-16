import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "components"
import "views"

ApplicationWindow {
    id: root
    width: 1480
    height: 920
    visible: true
    title: "Blackbox Sentinel — Sovereign Cyber-Physical SOC (v2.0 Commercial)"
    color: "#060911"

    property int activeTab: 0

    header: Rectangle {
        height: 58
        color: "#0a0f1c"
        border.color: "#1b2842"
        border.width: 1

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 12

            Rectangle {
                width: 10; height: 10; radius: 5
                color: studioBackend.connected ? "#10b981" : "#f59e0b"
            }
            Text {
                text: "BLACKBOX SENTINEL"
                color: "#f8fafc"
                font.pixelSize: 15
                font.bold: true
                font.letterSpacing: 1.0
            }
            Text {
                text: "// SOVEREIGN CPS-SOC"
                color: "#38bdf8"
                font.family: "Monospace"
                font.pixelSize: 12
                font.bold: true
            }
            Text {
                text: studioBackend.statusBanner
                color: "#64748b"
                font.pixelSize: 11
                Layout.fillWidth: true
                elide: Text.ElideRight
            }

            Rectangle {
                radius: 5; color: "#052e22"; border.color: "#0f4c3a"; implicitWidth: 168; implicitHeight: 28
                Text {
                    anchors.centerIn: parent
                    text: "UPAR: " + studioBackend.trismUparPct.toFixed(2) + "% | $0 EGRESS"
                    color: "#6ee7b7"; font.family: "Monospace"; font.pixelSize: 10; font.bold: true
                }
            }

            Rectangle {
                width: 175; height: 32; radius: 6; color: "#060911"; border.color: "#263b63"
                TextInput {
                    id: mgrInput
                    anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                    verticalAlignment: TextInput.AlignVCenter
                    text: studioBackend.managerAddr
                    color: "#e2e8f0"; font.family: "Monospace"; font.pixelSize: 12
                    onAccepted: studioBackend.managerAddr = text
                }
            }
            ActionButton {
                text: "Connect"
                fillColor: "#0c4a6e"
                hoverColor: "#0284c7"
                onClicked: studioBackend.managerAddr = mgrInput.text
            }
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        // Obsidian Left Navigation Rail
        Rectangle {
            Layout.preferredWidth: 252
            Layout.fillHeight: true
            color: "#0a0f1c"
            border.color: "#1b2842"

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 12
                spacing: 6

                Text {
                    text: "MISSION CONTROL"
                    color: "#475569"
                    font.pixelSize: 10
                    font.bold: true
                    font.letterSpacing: 1.2
                    Layout.leftMargin: 8
                    Layout.bottomMargin: 4
                }

                NavButton {
                    Layout.fillWidth: true
                    code: "01"
                    label: "Mission Overview"
                    badgeText: studioBackend.activeSeats + " VM"
                    badgeColor: "#10b981"
                    active: root.activeTab === 0
                    onClicked: root.activeTab = 0
                }
                NavButton {
                    Layout.fillWidth: true
                    code: "02"
                    label: "Kill-Chain / XAI"
                    badgeText: "" + studioBackend.totalIncidents
                    badgeColor: studioBackend.totalIncidents > 0 ? "#f43f5e" : "#64748b"
                    active: root.activeTab === 1
                    onClicked: root.activeTab = 1
                }
                NavButton {
                    Layout.fillWidth: true
                    code: "03"
                    label: "xinfer-forge / OTA"
                    badgeText: studioBackend.otaStatus.active_fleet_version ? "OV" : ""
                    badgeColor: "#38bdf8"
                    active: root.activeTab === 2
                    onClicked: root.activeTab = 2
                }
                NavButton {
                    Layout.fillWidth: true
                    code: "04"
                    label: "TRiSM GenAI Copilot"
                    badgeText: "" + studioBackend.trismBlocked
                    badgeColor: "#a78bfa"
                    active: root.activeTab === 3
                    onClicked: root.activeTab = 3
                }
                NavButton {
                    Layout.fillWidth: true
                    code: "05"
                    label: ".slab Forensic Vault"
                    badgeText: "" + studioBackend.slabRecords
                    badgeColor: "#10b981"
                    active: root.activeTab === 4
                    onClicked: root.activeTab = 4
                }
                NavButton {
                    Layout.fillWidth: true
                    code: "06"
                    label: "Compliance (6 Std)"
                    badgeText: "100%"
                    badgeColor: "#10b981"
                    active: root.activeTab === 5
                    onClicked: root.activeTab = 5
                }

                Item { Layout.fillHeight: true }

                GlassCard {
                    Layout.fillWidth: true
                    implicitHeight: 74
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 10; spacing: 3
                        Text { text: "SOVEREIGN ENGINE STACK"; color: "#38bdf8"; font.pixelSize: 10; font.bold: true }
                        Text { text: "OpenVINO C++20 + eBPF/XDP\n5 Deterministic CPS Guards\nQt 6.10.2 RHI 60 FPS"; color: "#64748b"; font.pixelSize: 10 }
                    }
                }
            }
        }

        // Active Workspace Canvas
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            StackLayout {
                anchors.fill: parent
                anchors.margins: 16
                currentIndex: root.activeTab

                MissionOverviewView {}
                KillChainXaiView {}
                ForgeOtaView {}
                CopilotTrismView {}
                SlabVaultView {}
                ComplianceView {}
            }
        }
    }
}
