import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import QtWebChannel
import QtWebEngine
import "components"

ApplicationWindow {
    id: root
    width: 1360
    height: 860
    visible: true
    title: "Blackbox Sentinel — Sovereign Cyber-Physical SOC (v4.0 Commercial ECharts)"
    color: "#050810"

    property int activeTab: 0
    property string exportFeedback: ""

    function switchTab(idx) {
        root.activeTab = idx;
        socWebView.runJavaScript("if (window.setActiveTab) window.setActiveTab(" + idx + ");");
    }

    function parsedReplayMarkers() {
        try {
            return JSON.parse(studioBackend.replayMarkersJson || "[]");
        } catch (e) {
            return [];
        }
    }

    Shortcut { sequence: "Ctrl+1"; onActivated: switchTab(0) }
    Shortcut { sequence: "Ctrl+2"; onActivated: switchTab(1) }
    Shortcut { sequence: "Ctrl+3"; onActivated: switchTab(2) }
    Shortcut { sequence: "Ctrl+4"; onActivated: switchTab(3) }
    Shortcut { sequence: "Ctrl+5"; onActivated: switchTab(4) }
    Shortcut { sequence: "Ctrl+6"; onActivated: switchTab(5) }
    Shortcut { sequence: "Ctrl+7"; onActivated: switchTab(6) }
    Shortcut { sequence: "Ctrl+P"; onActivated: exportPdfDialog.open() }
    Shortcut { sequence: "Ctrl+R"; onActivated: studioBackend.replayMode ? studioBackend.exitReplayMode() : studioBackend.enterReplayMode() }
    Shortcut { sequence: "Space"; enabled: studioBackend.replayMode; onActivated: studioBackend.toggleReplayPlay() }
    Shortcut { sequence: "F5"; onActivated: studioBackend.pollManagerNow() }
    Shortcut { sequence: "F11"; onActivated: root.visibility = (root.visibility === Window.FullScreen ? Window.Windowed : Window.FullScreen) }

    menuBar: MenuBar {
        Menu {
            title: "File"
            Action { text: "Connect to Manager... (Ctrl+K)"; shortcut: "Ctrl+K"; onTriggered: connectDialog.open() }
            Action { text: "Refresh Telemetry (F5)"; onTriggered: studioBackend.pollManagerNow() }
            Action { text: "Export Signed Regulatory PDF... (Ctrl+P)"; shortcut: "Ctrl+P"; onTriggered: exportPdfDialog.open() }
            Action { text: "Export Forensic JSON Dossier... (Ctrl+E)"; shortcut: "Ctrl+E"; onTriggered: exportFileDialog.open() }
            MenuSeparator {}
            Action { text: "Exit"; shortcut: "Ctrl+Q"; onTriggered: Qt.quit() }
        }
        Menu {
            title: "Fleet"
            Action { text: "Mission Control & Topology (Ctrl+1)"; onTriggered: switchTab(0) }
            Action { text: "Refresh Enrolled Nodes"; onTriggered: studioBackend.pollManagerNow() }
        }
        Menu {
            title: "Defense & XAI"
            Action { text: "Kill-Chain Sankey & Shapley XAI (Ctrl+2)"; onTriggered: switchTab(1) }
            Action { text: ".slab Cryptographic Vault (Ctrl+5)"; onTriggered: switchTab(4) }
            Action { text: "Regulatory Compliance Radar (Ctrl+6)"; onTriggered: switchTab(5) }
            Action { text: "Automation Criteria && SOAR (Ctrl+7)"; onTriggered: switchTab(6) }
        }
        Menu {
            title: "Forge & AI"
            Action { text: "xinfer-forge & Canary OTA Studio (Ctrl+3)"; onTriggered: switchTab(2) }
            Action { text: "Launch Demo Fine-Tune (25 Epochs)"; onTriggered: { switchTab(2); studioBackend.launchForgeFinetune("accelerated_demo", 25); } }
            Action { text: "Launch Endurance Run (500 Epochs)"; onTriggered: { switchTab(2); studioBackend.launchForgeFinetune("endurance_long", 500); } }
            Action { text: "TRiSM GenAI SOC Copilot (Ctrl+4)"; onTriggered: switchTab(3) }
        }
        Menu {
            title: "View"
            Action {
                text: studioBackend.replayMode ? "Exit Time-Travel Replay (Ctrl+R)" : "Time-Travel Incident Replay (Ctrl+R)"
                onTriggered: studioBackend.replayMode ? studioBackend.exitReplayMode() : studioBackend.enterReplayMode()
            }
            Action { text: "Toggle Fullscreen (F11)"; onTriggered: root.visibility = (root.visibility === Window.FullScreen ? Window.Windowed : Window.FullScreen) }
        }
        Menu {
            title: "Help"
            Action { text: "About Blackbox Sentinel v4.0"; onTriggered: aboutDialog.open() }
        }
    }

    header: Rectangle {
        height: 52; color: "#080d1a"; border.color: "#19243b"; border.width: 1
        RowLayout {
            anchors.fill: parent; anchors.leftMargin: 16; anchors.rightMargin: 16; spacing: 12
            Image { source: "qrc:/sentinel/icons/shield.svg"; sourceSize.width: 22; sourceSize.height: 22 }
            Text { text: "BLACKBOX SENTINEL"; color: "#f8fafc"; font.pixelSize: 15; font.bold: true; font.letterSpacing: 1.0 }
            Text { text: "SOVEREIGN CPS-SOC v4.0"; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11; font.bold: true }
            Rectangle { width: 1; height: 22; color: "#1d2c4a" }
            Rectangle {
                width: 9; height: 9; radius: 5
                color: studioBackend.replayMode ? "#38bdf8" : (studioBackend.connected ? "#10b981" : "#f59e0b")
            }
            Text { text: studioBackend.statusBanner; color: "#94a3b8"; font.pixelSize: 11; Layout.fillWidth: true; elide: Text.ElideRight }

            Button {
                text: studioBackend.replayMode ? "Exit Replay" : "Time-Travel (60 FPS)"
                highlighted: studioBackend.replayMode
                onClicked: studioBackend.replayMode ? studioBackend.exitReplayMode() : studioBackend.enterReplayMode()
            }

            Rectangle {
                radius: 5; color: "#052e22"; border.color: "#0f4c3a"; implicitWidth: 168; implicitHeight: 28
                Text { anchors.centerIn: parent; text: "UPAR: " + studioBackend.trismUparPct.toFixed(2) + "% | $0 EGRESS"; color: "#6ee7b7"; font.family: "Monospace"; font.pixelSize: 10; font.bold: true }
            }

            TextField {
                id: quickMgrField
                implicitWidth: 165
                text: studioBackend.managerAddr
                onAccepted: studioBackend.managerAddr = text
            }
            Button { text: "Connect"; highlighted: true; onClicked: studioBackend.managerAddr = quickMgrField.text }
            Button { text: studioBackend.activeRoleLabel; onClicked: loginDialog.open() }
            Button { text: "Export PDF"; highlighted: true; onClicked: exportPdfDialog.open() }
            Button { text: "JSON"; onClicked: exportFileDialog.open() }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            Rectangle {
                Layout.preferredWidth: 246; Layout.fillHeight: true; color: "#080d1a"; border.color: "#19243b"
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 12; spacing: 6
                    Text { text: "WORKSPACES"; color: "#475569"; font.pixelSize: 10; font.bold: true; font.letterSpacing: 1.2; Layout.leftMargin: 8; Layout.bottomMargin: 4 }

                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/cpu.svg"; label: "Mission Control"; badgeText: studioBackend.activeSeats + " VM"; badgeColor: "#10b981"; active: root.activeTab === 0; onClicked: switchTab(0) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/radar.svg"; label: "Kill-Chain & XAI"; badgeText: "" + studioBackend.totalIncidents; badgeColor: studioBackend.totalIncidents > 0 ? "#f43f5e" : "#64748b"; active: root.activeTab === 1; onClicked: switchTab(1) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/shield.svg"; label: "xinfer-forge & OTA"; badgeText: "INT8"; badgeColor: "#38bdf8"; active: root.activeTab === 2; onClicked: switchTab(2) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/bot.svg"; label: "TRiSM GenAI Copilot"; badgeText: "" + studioBackend.trismBlocked; badgeColor: "#a78bfa"; active: root.activeTab === 3; onClicked: switchTab(3) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/vault.svg"; label: ".slab Forensic Vault"; badgeText: "" + studioBackend.slabRecords; badgeColor: "#10b981"; active: root.activeTab === 4; onClicked: switchTab(4) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/check.svg"; label: "Compliance Center"; badgeText: "100%"; badgeColor: "#10b981"; active: root.activeTab === 5; onClicked: switchTab(5) }
                    NavRailItem { Layout.fillWidth: true; iconSource: "qrc:/sentinel/icons/shield.svg"; label: "Automation & SOAR"; badgeText: "AST"; badgeColor: "#38bdf8"; active: root.activeTab === 6; onClicked: switchTab(6) }

                    Item { Layout.fillHeight: true }

                    GlassCard {
                        Layout.fillWidth: true; implicitHeight: 84
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 10; spacing: 3
                            Text { text: "TIER-1 GRAPHICS ENGINE"; color: "#38bdf8"; font.pixelSize: 10; font.bold: true }
                            Text { text: "Qt 6.10.2 SentinelStyle\nApache ECharts 5 (Air-Gapped)\nFormal Regulatory PDF Engine"; color: "#64748b"; font.pixelSize: 10 }
                        }
                    }
                }
            }

            QtObject {
                id: webBridgeProxy
                WebChannel.id: "studioBackend"
                property string snapshotJson: studioBackend.snapshotJson
                signal snapshotUpdated()
                signal telemetrySampled(int tick, double latencyUs, double cbfMarginScaled)
                function sendCopilotPrompt(prompt) { studioBackend.sendCopilotPrompt(prompt); }
                function launchForgeFinetune(profile, epochs) { studioBackend.launchForgeFinetune(profile, epochs); }
                function savePolicyYaml(yaml) { return studioBackend.savePolicyYaml(yaml); }
                function pollManagerNow() { studioBackend.pollManagerNow(); }
                function enterReplayMode() { studioBackend.enterReplayMode(); }
                function exitReplayMode() { studioBackend.exitReplayMode(); }
                function toggleReplayPlay() { studioBackend.toggleReplayPlay(); }
                function seekReplayProgress(p) { studioBackend.seekReplayProgress(p); }
            }

            Connections {
                target: studioBackend
                function onSnapshotUpdated() {
                    webBridgeProxy.snapshotJson = studioBackend.snapshotJson;
                    webBridgeProxy.snapshotUpdated();
                    socWebView.runJavaScript("if (window.applySnapshot) window.applySnapshot(" + studioBackend.snapshotJson + ");");
                }
                function onTelemetrySampled(tick, latUs, cbfPct) {
                    webBridgeProxy.telemetrySampled(tick, latUs, cbfPct);
                    socWebView.runJavaScript("if (window.pushLiveSample) window.pushLiveSample(" + latUs + "," + cbfPct + ");");
                }
            }

            WebEngineView {
                id: socWebView
                Layout.fillWidth: true
                Layout.fillHeight: true
                backgroundColor: "#050810"
                url: "qrc:/sentinel/web/index.html?embedded=qt"
                webChannel: WebChannel {
                    registeredObjects: [webBridgeProxy]
                }
                onLoadingChanged: function(loadRequest) {
                    if (loadRequest.status === WebEngineView.LoadSucceededStatus) {
                        socWebView.runJavaScript(
                            "if (window.setActiveTab) window.setActiveTab(" + root.activeTab + ");" +
                            "if (window.applySnapshot) window.applySnapshot(" + studioBackend.snapshotJson + ");"
                        );
                    }
                }
            }
        }

        // 60 FPS Time-Travel Forensic Replay Transport Bar (SentinelStyle-native pure QtQuick)
        Rectangle {
            id: replayTransportBar
            Layout.fillWidth: true
            Layout.preferredHeight: studioBackend.replayMode ? 56 : 0
            visible: studioBackend.replayMode
            color: "#091122"
            border.color: "#1e3a5f"
            border.width: 1

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 14
                anchors.rightMargin: 14
                spacing: 10

                Rectangle {
                    radius: 5; color: "#0c2c47"; border.color: "#38bdf8"
                    implicitWidth: 112; implicitHeight: 28
                    Text { anchors.centerIn: parent; text: "60 FPS REPLAY"; color: "#7dd3fc"; font.family: "Monospace"; font.pixelSize: 10; font.bold: true }
                }

                Button { text: "Jump Breach"; onClicked: studioBackend.jumpToFirstIncident() }
                Button { text: "|<"; implicitWidth: 34; onClicked: studioBackend.stepReplayEvent(-1) }
                Button {
                    text: studioBackend.replayPlaying ? "Pause" : "Play"
                    highlighted: true
                    implicitWidth: 68
                    onClicked: studioBackend.toggleReplayPlay()
                }
                Button { text: ">|"; implicitWidth: 34; onClicked: studioBackend.stepReplayEvent(1) }

                // Interactive 60 FPS Scrubber Track + Breach Tick Markers
                Item {
                    id: scrubTrackWrap
                    Layout.fillWidth: true
                    height: 30

                    Rectangle {
                        id: scrubTrack
                        anchors.verticalCenter: parent.verticalCenter
                        width: parent.width
                        height: 8
                        radius: 4
                        color: "#0f1a30"
                        border.color: "#223659"

                        Rectangle {
                            width: Math.max(0, Math.min(scrubTrack.width, scrubTrack.width * studioBackend.replayProgress))
                            height: parent.height
                            radius: 4
                            gradient: Gradient {
                                orientation: Gradient.Horizontal
                                GradientStop { position: 0.0; color: "#059669" }
                                GradientStop { position: 1.0; color: "#38bdf8" }
                            }
                        }

                        Repeater {
                            model: root.parsedReplayMarkers()
                            delegate: Rectangle {
                                x: Math.max(0, Math.min(scrubTrack.width - 3, modelData.p * scrubTrack.width - 1.5))
                                anchors.verticalCenter: parent.verticalCenter
                                width: 3
                                height: modelData.sev === "threat" ? 14 : 10
                                radius: 1.5
                                color: modelData.sev === "threat" ? "#f43f5e" : "#a78bfa"
                            }
                        }
                    }

                    Rectangle {
                        id: scrubThumb
                        x: Math.max(0, Math.min(scrubTrackWrap.width - width, studioBackend.replayProgress * scrubTrackWrap.width - width * 0.5))
                        anchors.verticalCenter: parent.verticalCenter
                        width: 14
                        height: 18
                        radius: 7
                        color: "#f8fafc"
                        border.color: "#38bdf8"
                        border.width: 2
                    }

                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        function updateFromMouse(mx) {
                            var ratio = Math.max(0.0, Math.min(1.0, mx / Math.max(1.0, scrubTrackWrap.width)));
                            studioBackend.seekReplayProgress(ratio);
                        }
                        onPressed: function(mouse) { updateFromMouse(mouse.x); }
                        onPositionChanged: function(mouse) { if (pressed) updateFromMouse(mouse.x); }
                    }
                }

                Repeater {
                    model: [0.5, 1.0, 2.0, 5.0, 10.0]
                    delegate: Button {
                        text: modelData + "x"
                        implicitWidth: 44
                        highlighted: Math.abs(studioBackend.replaySpeed - modelData) < 0.05
                        onClicked: studioBackend.setReplaySpeed(modelData)
                    }
                }

                ColumnLayout {
                    spacing: 1
                    Layout.preferredWidth: 230
                    Text { text: studioBackend.replayTimeLabel; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 10; font.bold: true; elide: Text.ElideRight; Layout.fillWidth: true }
                    Text { text: studioBackend.replayEventLabel; color: "#cbd5e1"; font.family: "Monospace"; font.pixelSize: 10; elide: Text.ElideRight; Layout.fillWidth: true }
                }

                Button { text: "Live"; onClicked: studioBackend.exitReplayMode() }
            }
        }
    }

    footer: Rectangle {
        height: 28; color: "#060a14"; border.color: "#19243b"
        RowLayout {
            anchors.fill: parent; anchors.leftMargin: 14; anchors.rightMargin: 14; spacing: 16
            Text { text: "ACTIVE MODEL: " + studioBackend.activeModelVersion; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 10 }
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
        title: "About Blackbox Sentinel Sovereign SOC v4.0"
        width: 480
        ColumnLayout {
            spacing: 10; width: 440
            Text { text: "Blackbox Sentinel / Aryorithm Research Ecosystem"; color: "#38bdf8"; font.bold: true; font.pixelSize: 14 }
            Text { text: "Chief Systems Architect: Kamran Saberifard (Mehr Astan University)\nStack: Intel OpenVINO C++20 + CO-RE eBPF/XDP + BPF-LSM + Provenance + 5 Deterministic CPS Guards + xinfer-forge NNCF INT8 + Qt 6.10.2 WebEngine + Apache ECharts 5 (60 FPS Replay + One-Click Regulatory PDF Export)."; color: "#cbd5e1"; font.pixelSize: 12; wrapMode: Text.WordWrap; Layout.fillWidth: true }
            Button { text: "Close"; highlighted: true; Layout.alignment: Qt.AlignRight; onClicked: aboutDialog.close() }
        }
    }

    Dialog {
        id: loginDialog
        title: "RBAC Operator Authentication"
        width: 400
        property string loginErr: ""
        ColumnLayout {
            spacing: 10; width: 360
            Text { text: "Sign in (admin / analyst / mlops / auditor):"; color: "#94a3b8"; font.pixelSize: 12 }
            TextField { id: rbacUser; Layout.fillWidth: true; placeholderText: "Username" }
            TextField { id: rbacPass; Layout.fillWidth: true; placeholderText: "Password"; echoMode: TextInput.Password }
            Text { text: loginDialog.loginErr; color: "#f43f5e"; font.pixelSize: 11; visible: text !== "" }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Button { text: "Cancel"; onClicked: loginDialog.close() }
                Button {
                    text: "Sign In"; highlighted: true
                    onClicked: {
                        var res = studioBackend.loginOperator(rbacUser.text, rbacPass.text);
                        if (res === "OK") { loginDialog.loginErr = ""; loginDialog.close(); }
                        else { loginDialog.loginErr = res; }
                    }
                }
            }
        }
    }

    FileDialog {
        id: exportPdfDialog
        title: "Export Formal Regulatory PDF Audit Dossier"
        fileMode: FileDialog.SaveFile
        nameFilters: ["PDF Audit Dossier (*.pdf)"]
        currentFile: "file:///tmp/sentinel_sovereign_audit_dossier.pdf"
        onAccepted: root.exportFeedback = studioBackend.exportRegulatoryPdf(selectedFile)
    }

    FileDialog {
        id: exportFileDialog
        title: "Export Sovereign Compliance & Forensic Dossier (JSON)"
        fileMode: FileDialog.SaveFile
        nameFilters: ["JSON Dossier (*.json)"]
        currentFile: "file:///tmp/sentinel_sovereign_dossier.json"
        onAccepted: root.exportFeedback = studioBackend.exportForensicDossier(selectedFile)
    }
}