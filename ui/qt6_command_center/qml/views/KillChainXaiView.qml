import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtCharts
import "../components"

RowLayout {
    spacing: 12
    property int selectedIndex: 0

    // Left Pane: Correlated Incidents Selector
    GlassCard {
        Layout.preferredWidth: 420; Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 14; spacing: 10
            Text { text: "CORRELATED MULTI-HOST INCIDENTS"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
            ListView {
                Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 8
                ScrollBar.vertical: ScrollBar {}
                model: studioBackend.incidents
                delegate: Rectangle {
                    width: ListView.view.width; height: 84; radius: 8
                    color: selectedIndex === index ? "#152340" : "#080e1b"
                    border.color: selectedIndex === index ? "#38bdf8" : "#1b2844"
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 12; spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            Text { text: modelData.incidentId; color: "#f43f5e"; font.family: "Monospace"; font.bold: true; font.pixelSize: 13 }
                            Text { text: modelData.attackerIp; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 13 }
                            Item { Layout.fillWidth: true }
                            Rectangle {
                                radius: 4; color: "#052e22"; implicitWidth: stLbl.implicitWidth + 12; implicitHeight: 20
                                Text { id: stLbl; anchors.centerIn: parent; text: modelData.status; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                            }
                        }
                        RowLayout {
                            spacing: 14
                            Text { text: "Alerts Fused: " + modelData.rawAlerts; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                            Text { text: "Kill-Chain Stages: " + modelData.stages; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 11 }
                        }
                    }
                    MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: selectedIndex = index }
                }
            }
        }
    }

    // Right Pane: Real QtCharts HorizontalBarSeries for Shapley XAI + Counterfactual Recovery
    ColumnLayout {
        Layout.fillWidth: true; Layout.fillHeight: true; spacing: 12
        property var activeInc: (studioBackend.incidents.length > selectedIndex) ? studioBackend.incidents[selectedIndex] : null

        function syncXaiChart() {
            xaiAxisY.categories = [];
            xaiBarSet.values = [];
            if (!activeInc || !activeInc.xaiDrivers || activeInc.xaiDrivers.length === 0) return;
            var cats = [];
            var vals = [];
            for (var i = activeInc.xaiDrivers.length - 1; i >= 0; --i) {
                cats.push(activeInc.xaiDrivers[i].feature);
                vals.push(activeInc.xaiDrivers[i].pct);
            }
            var maxP = 25; for (var k = 0; k < vals.length; ++k) if (vals[k] > maxP) maxP = vals[k]; xaiAxisX.max = Math.ceil((maxP * 1.25) / 5.0) * 5.0;
            xaiAxisY.categories = cats;
            xaiBarSet.values = vals;
        }

        onActiveIncChanged: syncXaiChart()
        Connections { target: studioBackend; function onStateUpdated() { syncXaiChart(); } }

        GlassCard {
            Layout.fillWidth: true; Layout.fillHeight: true
            ChartView {
                id: xaiChart
                anchors.fill: parent
                title: activeInc ? ("Amortized Neural Shapley XAI — " + activeInc.incidentId + " (" + activeInc.attackerIp + ")") : "Amortized Neural Shapley XAI Attribution (%)"
                titleColor: "#cbd5e1"; titleFont.pixelSize: 12; titleFont.bold: true
                backgroundColor: "transparent"
                legend.visible: false
                antialiasing: true

                BarCategoryAxis {
                    id: xaiAxisY
                    labelsColor: "#e2e8f0"
                    labelsFont.family: "Monospace"
                    labelsFont.pixelSize: 11
                    gridLineColor: "#16223a"
                }
                ValueAxis {
                    id: xaiAxisX
                    min: 0; max: 35
                    labelsColor: "#94a3b8"
                    labelsFont.family: "Monospace"
                    gridLineColor: "#16223a"
                    titleText: "<font color='#94a3b8'>Shapley Attribution (%)</font>"
                }
                HorizontalBarSeries {
                    axisX: xaiAxisX
                    axisY: xaiAxisY
                    BarSet {
                        id: xaiBarSet
                        label: "Shapley %"
                        color: "#a78bfa"
                        borderColor: "#c4b5fd"
                    }
                }
            }
        }

        GlassCard {
            Layout.fillWidth: true; implicitHeight: 175; accentBorder: "#0f4c3a"
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 14; spacing: 10
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "COUNTERFACTUAL CBF SAFE RECOVERY SETPOINTS"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true }
                    Item { Layout.fillWidth: true }
                    Rectangle {
                        radius: 4; color: "#052e22"; implicitWidth: 140; implicitHeight: 22
                        Text { anchors.centerIn: parent; text: "100% CBF FEASIBLE"; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 12
                    Rectangle {
                        Layout.preferredWidth: 230; height: 95; radius: 8; color: "#070b14"; border.color: "#1b2844"
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 12
                            Text { text: "MARGIN RECOVERY h(x)"; color: "#64748b"; font.pixelSize: 10; font.bold: true }
                            Text {
                                text: activeInc && activeInc.counterfactual && activeInc.counterfactual.postMargin !== undefined
                                    ? (activeInc.counterfactual.preMargin.toFixed(3) + " -> +" + activeInc.counterfactual.postMargin.toFixed(3))
                                    : "Awaiting data"
                                color: "#10b981"; font.family: "Monospace"; font.pixelSize: 18; font.bold: true
                            }
                            Text { text: "Nagumo forward invariance"; color: "#94a3b8"; font.pixelSize: 11 }
                        }
                    }
                    Repeater {
                        model: (activeInc && activeInc.counterfactual && activeInc.counterfactual.setpoints) ? activeInc.counterfactual.setpoints : []
                        delegate: Rectangle {
                            Layout.fillWidth: true; height: 95; radius: 8; color: "#070b14"; border.color: "#1e3a5f"
                            ColumnLayout {
                                anchors.centerIn: parent; spacing: 4
                                Text { text: "SAFE u[" + index + "]"; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 11; anchors.horizontalCenter: parent.horizontalCenter }
                                Text { text: modelData.toFixed(4); color: "#38bdf8"; font.family: "Monospace"; font.bold: true; font.pixelSize: 18; anchors.horizontalCenter: parent.horizontalCenter }
                            }
                        }
                    }
                }
            }
        }
    }
}
