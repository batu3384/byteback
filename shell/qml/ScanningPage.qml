import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    property bool cancelRequested: false
    property int elapsedTick: 0
    readonly property bool isScanning: page.scan.state === ScanController.Scanning
    readonly property bool isPaused: page.scan.state === ScanController.Paused
    readonly property bool active: page.isScanning || page.isPaused
    readonly property real clampedProgress: Math.max(0, Math.min(1, page.scan.progress))

    Timer {
        interval: 1000
        repeat: true
        running: page.isScanning
        onTriggered: page.elapsedTick += 1
    }

    function titleText(lang) {
        void lang
        if (page.cancelRequested && page.active) return qsTr("Stopping…")
        if (page.isPaused) return qsTr("Search paused")
        if (page.isScanning) return qsTr("Looking for files…")
        if (page.scan.state === ScanController.Completed) return qsTr("Search complete")
        if (page.scan.state === ScanController.Failed) return qsTr("Search failed")
        return qsTr("Search stopped")
    }

    function etaLabel() {
        if (!page.isScanning || page.scan.bytesTotal <= 0 || page.scan.scanRateBytesPerSec <= 1024) {
            return ""
        }
        if (page.scan.bytesScanned >= page.scan.bytesTotal) {
            return ""
        }
        var remainingSecs = Math.round((page.scan.bytesTotal - page.scan.bytesScanned) / page.scan.scanRateBytesPerSec)
        if (!isFinite(remainingSecs) || remainingSecs <= 0) {
            return ""
        }
        return qsTr("~%1 left").arg(Format.formatDuration(remainingSecs))
    }

    function statusColor() {
        if (page.scan.state === ScanController.Completed) return page.tokens.success
        if (page.scan.state === ScanController.Failed) return page.tokens.danger
        if (page.isPaused) return page.tokens.warning
        return page.tokens.accent
    }

    Flickable {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.bottom: scanFooterBar.top
        anchors.topMargin: 24
        anchors.bottomMargin: 8
        clip: true
        contentWidth: width
        contentHeight: headerCol.implicitHeight + 24
        ScrollBar.vertical: ScrollBar {}

        Column {
            id: headerCol
            width: Math.min(parent.width - 56, 860)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: 16

            StepBar {
                width: parent.width
                currentStep: page.scan.state === ScanController.Completed ? 2 : 1
                tokens: page.tokens
            }

            // Authoritative Precision Scan Console (single progress bar + hairline-divided telemetry strip)
            Rectangle {
                width: parent.width
                height: mainCardCol.implicitHeight + 44
                radius: Theme.radius.panel
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: mainCardCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 22
                    spacing: 18

                    // Header Row: Status + Source on left, Crisp Percentage on right
                    Item {
                        width: parent.width
                        implicitHeight: Math.max(statusTitleCol.implicitHeight, pctCol.implicitHeight)

                        Column {
                            id: statusTitleCol
                            anchors.left: parent.left
                            anchors.right: pctCol.left
                            anchors.rightMargin: 16
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: 5

                            Row {
                                spacing: 8

                                Rectangle {
                                    width: 8
                                    height: 8
                                    radius: 4
                                    anchors.verticalCenter: parent.verticalCenter
                                    color: page.statusColor()
                                }

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: 19
                                    font.weight: Font.DemiBold
                                    font.letterSpacing: -0.3
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: page.titleText(page.scan.language)
                                }

                                StatusBadge {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: page.scan.deepScan ? qsTr("Deep") : qsTr("Quick")
                                    bgColor: page.tokens.surfaceElevated
                                    fgColor: page.tokens.textMuted
                                    borderColor: page.tokens.borderSubtle
                                }
                            }

                            Text {
                                width: parent.width
                                visible: page.scan.sourceLabel && page.scan.sourceLabel.length > 0
                                elide: Text.ElideMiddle
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: page.scan.sourceLabel || ""
                            }

                            Text {
                                width: parent.width
                                visible: page.isPaused
                                wrapMode: Text.WordWrap
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.warning
                                textFormat: Text.PlainText
                                text: qsTr("Paused. Resume to pick up where the search stopped.")
                            }

                            Text {
                                width: parent.width
                                visible: page.scan.state === ScanController.Failed && page.scan.errorMessage.length > 0
                                wrapMode: Text.WordWrap
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.danger
                                textFormat: Text.PlainText
                                text: page.scan.errorMessage
                            }
                        }

                        Column {
                            id: pctCol
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: 2

                            Text {
                                anchors.right: parent.right
                                font.pixelSize: 30
                                font.weight: Font.DemiBold
                                font.letterSpacing: -0.8
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: Math.round(page.clampedProgress * 100) + "%"
                            }

                            Text {
                                anchors.right: parent.right
                                visible: page.etaLabel().length > 0
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: page.etaLabel()
                            }
                        }
                    }

                    AppProgress {
                        width: parent.width
                        tokens: page.tokens
                        barHeight: 6
                        value: page.clampedProgress
                        fillColor: page.statusColor()
                        indeterminate: page.isScanning && page.scan.progress <= 0.0
                        Accessible.name: qsTr("Search progress")
                    }

                    Rectangle {
                        width: parent.width
                        height: 1
                        color: page.tokens.borderSubtle
                    }

                    // Unified 4-Column Hairline-Divided Telemetry Strip (zero nested boxes)
                    Grid {
                        id: kpiGrid
                        width: parent.width
                        columns: width >= 540 ? 4 : 2
                        columnSpacing: 0
                        rowSpacing: 14
                        readonly property real cellWidth: width / columns

                        // Metric 1: Files Found
                        Item {
                            width: kpiGrid.cellWidth
                            height: 44

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.rightMargin: 12
                                spacing: 3

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    font.letterSpacing: 0.6
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qsTr("Files found").toUpperCase()
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: String(page.scan.filesFound)
                                }
                            }
                        }

                        // Metric 2: Data Read
                        Item {
                            width: kpiGrid.cellWidth
                            height: 44

                            Rectangle {
                                anchors.left: parent.left
                                anchors.top: parent.top
                                anchors.bottom: parent.bottom
                                anchors.topMargin: 4
                                anchors.bottomMargin: 4
                                width: 1
                                color: page.tokens.borderSubtle
                            }

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.leftMargin: 14
                                anchors.rightMargin: 12
                                spacing: 3

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    font.letterSpacing: 0.6
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qsTr("Data read").toUpperCase()
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: page.scan.bytesTotal > 0
                                          ? Format.formatSize(page.scan.bytesScanned) + " / " + Format.formatSize(page.scan.bytesTotal)
                                          : Format.formatSize(page.scan.bytesScanned)
                                }
                            }
                        }

                        // Metric 3: Speed
                        Item {
                            width: kpiGrid.cellWidth
                            height: 44

                            Rectangle {
                                visible: kpiGrid.columns === 4
                                anchors.left: parent.left
                                anchors.top: parent.top
                                anchors.bottom: parent.bottom
                                anchors.topMargin: 4
                                anchors.bottomMargin: 4
                                width: 1
                                color: page.tokens.borderSubtle
                            }

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.leftMargin: kpiGrid.columns === 4 ? 14 : 0
                                anchors.rightMargin: 12
                                spacing: 3

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    font.letterSpacing: 0.6
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qsTr("Speed").toUpperCase()
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: Format.formatSpeed(page.scan.scanRateBytesPerSec)
                                }
                            }
                        }

                        // Metric 4: Elapsed
                        Item {
                            width: kpiGrid.cellWidth
                            height: 44

                            Rectangle {
                                anchors.left: parent.left
                                anchors.top: parent.top
                                anchors.bottom: parent.bottom
                                anchors.topMargin: 4
                                anchors.bottomMargin: 4
                                width: 1
                                color: page.tokens.borderSubtle
                            }

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.leftMargin: 14
                                spacing: 3

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    font.letterSpacing: 0.6
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qsTr("Elapsed").toUpperCase()
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: Format.formatDuration((page.elapsedTick * 0) + page.scan.scanElapsedSeconds)
                                }
                            }
                        }
                    }
                }
            }

            AppNotice {
                width: parent.width
                visible: page.scan.scanDbOnEvidence
                tokens: page.tokens
                tone: "warning"
                text: qsTr("Scan data is being saved on the drive being scanned, because no other drive is available. Saving can overwrite deleted files on that drive. Connect a second drive to avoid this.")
            }

            Text {
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                visible: page.scan.filesFound === 0 && page.scan.state === ScanController.Completed
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("No recoverable files were found on this drive.")
            }
        }
    }

    // Bottom Action Bar
    Rectangle {
        id: scanFooterBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        height: 56
        color: page.tokens.headerBg

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            height: 1
            color: page.tokens.borderSubtle
        }

        Row {
            anchors.left: parent.left
            anchors.leftMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space.sm

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: qsTr("Back")
                visible: page.scan.state === ScanController.Failed
                onClicked: page.StackView.view.pop()
            }

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: qsTr("Back to start")
                visible: !page.active
                onClicked: page.StackView.view.pop(null)
            }
        }

        Row {
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space.sm

            AppButton {
                tokens: page.tokens
                variant: "secondary"
                iconName: "pause"
                text: qsTr("Pause")
                visible: page.isScanning && page.scan.deepScan
                onClicked: page.scan.pause()
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                iconName: "play"
                text: qsTr("Resume")
                visible: page.isPaused && page.scan.deepScan
                onClicked: page.scan.resume()
            }

            AppButton {
                tokens: page.tokens
                variant: "danger"
                iconName: "stop"
                text: page.cancelRequested ? qsTr("Stopping…") : qsTr("Cancel")
                visible: page.active
                enabled: !page.cancelRequested
                onClicked: {
                    page.cancelRequested = true
                    page.scan.cancel()
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                highlighted: true
                text: page.active ? qsTr("Browse found files") : qsTr("Show files")
                trailingIcon: "arrowRight"
                visible: page.scan.filesFound > 0 && page.scan.state !== ScanController.Failed
                onClicked: page.StackView.view.push(Qt.resolvedUrl("ResultsPage.qml"), {scan: page.scan})
            }
        }
    }
}
