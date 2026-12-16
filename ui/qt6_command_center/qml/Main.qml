import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import "components"
import "views"

ApplicationWindow {
    id: root
    width: 1520
    height: 940
    visible: true
    title: "Blackbox Sentinel — Sovereign Cyber-Physical SOC (v3.0 Commercial)"
    color: "#060911"

    property int activeTab: 0
    property string exportFeedback: ""

    Shortcut { sequence: "Ctrl+1"; onActivated: root.activeTab = 0 }
    Shortcut { sequence: "Ctrl+2"; onActivated: root.activeTab = 1 }
    Shortcut { sequence: "Ctrl+3"; onActivated: root.activeTab = 2 }
    Shortcut { sequence: "Ctrl+4"; onActivated: root.activeTab = 3 }
    Shortcut { sequence: "Ctrl+5"; onActivated: root.activeTab = 4 }
    Shortcut { sequence: "Ctrl+6"; onActivated: root.activeTab = 5 }
    Shortcut { sequence: "F5"; onActivated: studioBackend.pollManagerNow() }
    Shortcut { sequence: "F11"; onActivated: root.visibility = (root.visibility === Window.FullScreen ? Window.Windowed : Window.FullScreen) }

    menuBar: MenuBar {
        Menu {
            title: "File"
            Action { text: "Connect to Manager... (Ctrl+K)"; shortcut: "Ctrl+K"; onTriggered: connectDialog.open() }
            Action { text: "Refresh Telemetry (F5)"; onTriggered: studioBackend.pollManagerNow() }
            Action { text: "Export Forensic Dossier... (Ctrl+E)"; shortcut: "Ctrl+E"; onTriggered: exportFileDialog.open() }
            MenuSeparator {}
            Action { text: "Exit"; shortcut: "Ctrl+Q"; onTriggered: Qt.quit() }
        }
        Menu {
            title: "Fleet"
            Action { text: "Mission Overview && Topology (Ctrl+1)"; onTriggered: root.activeTab = 0 }
            Action { text: "Refresh Enrolled Seats"; onTriggered: studioBackend.pollManagerNow() }
        }
        Menu {
            title: "Defense && XAI"
            Action { text: "Kill-Chain && Shapley XAI (Ctrl+2)"; onTriggered: root.activeTab = 1 }
            Action { text: ".slab Cryptographic Vault (Ctrl+5)"; onTriggered: root.activeTab = 4 }
            Action { text: "Regulatory Compliance Center (Ctrl+6)"; onTriggered: root.activeTab = 5 }
        }
        Menu {
            title: "Forge && AI"
            Action { text: "xinfer-forge && Canary OTA Studio (Ctrl+3)"; onTriggered: root.activeTab = 2 }
            Action { text: "Launch Demo Fine-Tune (25 Epochs)"; onTriggered: { root.activeTab = 2; studioBackend.launchForgeFinetune("accelerated_demo", 25); } }
            Action { text: "Launch Endurance Fine-Tune (500 Epochs)"; onTriggered: { root.activeTab = 2; studioBackend.launchForgeFinetune("endurance_long", 500); } }
            Action { text: "TRiSM GenAI SOC Copilot (Ctrl+4)"; onTriggered: root.activeTab = 3 }
        }
        Menu {
            title: "View"
            Action { text: "Toggle Fullscreen (F11)"; onTriggered: root.visibility = (root.visibility === Window.FullScreen ? Window.Windowed : Window.FullScreen) }
        }
        Menu {
            title: "Help"
            Action { text: "About Blackbox Sentinel v3.0"; onTriggered: aboutDialog.open() }
        }
    }

    header: Rectangle {
        height: 52
        color: "#090f1d"
        border.color: "#1a2640"
        border.width: 1

        RowLayout {
            anchors.fill: parent; anchors.leftMargin: 16; anchors.rightMargin: 16; spacing: 12
            Image { source: "qrc:/sentinel/icons/shield.svg"; sourceSize.width: 22; sourceSize.height: 22 }
            Text { text: "BLACKBOX SENTINEL"; color: "#f8fafc"; font.pixelSize: 15; font.bold: true; font.letterSpacing: 1.0 }
            Text { text: "SOVEREIGN CPS-SOC v3.0"; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11; font.bold: true }
            Rectangle { width: 1; height: 22; color: "#1d2c4a" }
            Rectangle { width: 9; height: 9; radius: 5; color: studioBackend.connected ? "#10b981" : "#f59e0b" }
            Text { text: studioBackend.statusBanner; color: "#94a3b8"; font.pixelSize: 11; Layout.fillWidth: true; elide: Text.ElideRight }

            Rectangle {
                radius: 5; color: "#052e22"; border.color: "#0f4c3a"; implicitWidth: 168; implicitHeight: 28
                Text { anchors.centerIn: parent; text: "UPAR: " + studioBackend.trismUparPct.toFixed(2) + "% | $0 EGRESS"; color: "#6ee7b7"; font.family: "Monospace"; font.pixelSize: 10; font.bold: true }
            }

            TextField {
                id: quickMgrField
                implicitWidth: 168
                text: studioBackend.managerAddr
                onAccepted: studioBackend.managerAddr = text
            }
            Button { text: "Connect"; highlighted: true; onClicked: studioBackend.managerAddr = quickMgrField.text }
            Button { text: "Export"; onClicked: exportFileDialog.open() }
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        Rectangle {
            Layout.preferredWidth: 248; Layout.fillHeight: true; color: "#090f1d"; border.color: "#1a2640"
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 12; spacing: 6

                Text { text: "WORKSPACES"; color: "#475569"; font.pixelSize: 10; font.bold: true; font.letterSpacing: 1.2; Layout.leftMargin: 8; Layout.bottomMargin: 4 }

                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/cpu.svg"; label: "Mission Control"; badgeText: studioBackend.activeSeats + " VM"; badgeColor: "#10b981"; active: root.activeTab === 0; onClicked: root.activeTab = 0 }
                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/radar.svg"; label: "Kill-Chain & XAI"; badgeText: "" + studioBackend.totalIncidents; badgeColor: studioBackend.totalIncidents > 0 ? "#f43f5e" : "#64748b"; active: root.activeTab === 1; onClicked: root.activeTab = 1 }
                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/shield.svg"; label: "xinfer-forge & OTA"; badgeText: "INT8"; badgeColor: "#38bdf8"; active: root.activeTab === 2; onClicked: root.activeTab = 2 }
                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/bot.svg"; label: "TRiSM GenAI Copilot"; badgeText: "" + studioBackend.trismBlocked; badgeColor: "#a78bfa"; active: root.activeTab === 3; onClicked: root.activeTab = 3 }
                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/vault.svg"; label: ".slab Forensic Vault"; badgeText: "" + studioBackend.slabRecords; badgeColor: "#10b981"; active: root.activeTab === 4; onClicked: root.activeTab = 4 }
                NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/check.svg"; label: "Compliance Center"; badgeText: "100%"; badgeColor: "#10b981"; active: root.activeTab === 5; onClicked: root.activeTab = 5 }

                Item { Layout.fillHeight: true }

                GlassCard {
                    Layout.fillWidth: true; implicitHeight: 82
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 10; spacing: 3
                        Text { text: "OPENVINO + EBPF ENGINE"; color: "#38bdf8"; font.pixelSize: 10; font.bold: true }
                        Text { text: "Qt 6.10.2 Charts + SentinelStyle\n5 Native C++20 Guards Linked\nShortcuts: Ctrl+1..6 | F5 | F11"; color: "#64748b"; font.pixelSize: 10 }
                    }
                }
            }
        }

        StackLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; Layout.margins: 14
            currentIndex: root.activeTab

            MissionOverviewView {}
            KillChainXaiView {}
            ForgeOtaView {}
            CopilotTrismView {}
            SlabVaultView {}
            ComplianceView { onRequestExport: exportFileDialog.open() }
        }
    }

    footer: Rectangle {
        height: 28; color: "#070b14"; border.color: "#19243b"
        RowLayout {
            anchors.fill: parent; anchors.leftMargin: 14; anchors.rightMargin: 14; spacing: 16
            Text { text: "ACTIVE MODEL: " + (studioBackend.otaStatus.active_fleet_version || "v1.0.0-baseline"); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 10 }
            Text { text: ".SLAB HEAD: " + studioBackend.slabHead; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 10; elide: Text.ElideMiddle; Layout.fillWidth: true }
            Text { text: root.exportFeedback; color: "#cbd5e1"; font.pixelSize: 10 }
        }
    }

    Dialog {
        id: connectDialog
        title: "Connect to Sentinel Sovereign Manager"
        width: 420
        ColumnLayout {
            spacing: 12; width: 380
            Text { text: "Enter VM-1 Manager gRPC endpoint (default 10.50.0.10:50051):"; color: "#94a3b8"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true }
            TextField { id: dlgAddr; Layout.fillWidth: true; text: studioBackend.managerAddr }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Button { text: "Cancel"; onClicked: connectDialog.close() }
                Button { text: "Connect"; highlighted: true; onClicked: { studioBackend.managerAddr = dlgAddr.text; quickMgrField.text = dlgAddr.text; connectDialog.close(); } }
            }
        }
    }

    Dialog {
        id: aboutDialog
        title: "About Blackbox Sentinel Sovereign SOC v3.0"
        width: 480
        ColumnLayout {
            spacing: 10; width: 440
            Text { text: "Blackbox Sentinel / Aryorithm Research Ecosystem"; color: "#38bdf8"; font.bold: true; font.pixelSize: 14 }
            Text { text: "Chief Systems Architect: Kamran Saberifard (Mehr Astan University)\nRuntime: Intel OpenVINO C++20 + Linux CO-RE eBPF/XDP + 5 Deterministic CPS Guards + xinfer-forge NNCF INT8 + Qt 6.10.2 Charts."; color: "#cbd5e1"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true }
            Button { text: "Close"; highlighted: true; Layout.alignment: Qt.AlignRight; onClicked: aboutDialog.close() }
        }
    }

    FileDialog {
        id: exportFileDialog
        title: "Export Sovereign Compliance & Forensic Dossier"
        fileMode: FileDialog.SaveFile
        nameFilters: ["JSON Dossier (*.json)"]
        currentFile: "file:///tmp/sentinel_sovereign_dossier.json"
        onAccepted: root.exportFeedback = studioBackend.exportForensicDossier(selectedFile)
    }
}
