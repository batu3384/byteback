import QtQuick
import QtQuick.Controls
import QtQuick.Shapes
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
            spacing: 18

            StepBar {
                width: parent.width
                currentStep: page.scan.state === ScanController.Completed ? 2 : 1
                tokens: page.tokens
            }

            // Hero Progress Ring Card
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

                    // Precision Circular Gauge
                    Item {
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: 156
                        height: 156

                        Shape {
                            anchors.fill: parent
                            vendorExtensionsEnabled: false
                            layer.enabled: true
                            layer.samples: 4

                            ShapePath {
                                strokeColor: page.tokens.border
                                strokeWidth: 7
                                fillColor: "transparent"
                                capStyle: ShapePath.RoundCap

                                PathAngleArc {
                                    centerX: 78; centerY: 78
                                    radiusX: 68; radiusY: 68
                                    startAngle: 0; sweepAngle: 360
                                }
                            }

                            ShapePath {
                                strokeColor: page.statusColor()
                                strokeWidth: 7
                                fillColor: "transparent"
                                capStyle: ShapePath.RoundCap

                                PathAngleArc {
                                    id: progressArc
                                    centerX: 78; centerY: 78
                                    radiusX: 68; radiusY: 68
                                    startAngle: -90
                                    sweepAngle: Math.max(page.isScanning ? 8 : 0, page.clampedProgress * 360)

                                    Behavior on sweepAngle {
                                        NumberAnimation { duration: Theme.anim.normal; easing.type: Easing.OutCubic }
                                    }
                                }
                            }
                        }

                        Column {
                            anchors.centerIn: parent
                            spacing: 4

                            Text {
                                anchors.horizontalCenter: parent.horizontalCenter
                                font.pixelSize: 28
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: Math.round(page.clampedProgress * 100) + "%"
                            }

                            StatusBadge {
                                anchors.horizontalCenter: parent.horizontalCenter
                                text: page.scan.deepScan ? qsTr("Deep") : qsTr("Quick")
                                bgColor: page.tokens.surfaceElevated
                                fgColor: page.tokens.textMuted
                                borderColor: page.tokens.borderSubtle
                            }
                        }
                    }

                    Column {
                        width: parent.width
                        spacing: 6

                        Text {
                            width: parent.width
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.title
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: page.titleText(page.scan.language)
                        }

                        Text {
                            width: parent.width
                            visible: page.scan.sourceLabel && page.scan.sourceLabel.length > 0
                            horizontalAlignment: Text.AlignHCenter
                            elide: Text.ElideMiddle
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.scan.sourceLabel || ""
                        }

                        Text {
                            width: parent.width
                            visible: page.scan.state === ScanController.Failed && page.scan.errorMessage.length > 0
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.tokens.danger
                            textFormat: Text.PlainText
                            text: page.scan.errorMessage
                        }

                        Text {
                            width: parent.width
                            visible: page.isPaused
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.tokens.warning
                            textFormat: Text.PlainText
                            text: qsTr("Paused. Resume to pick up where the search stopped.")
                        }
                    }

                    AppProgress {
                        width: parent.width
                        tokens: page.tokens
                        value: page.clampedProgress
                        fillColor: page.statusColor()
                        indeterminate: page.isScanning && page.scan.progress <= 0.0
                        Accessible.name: qsTr("Search progress")
                    }

                    // 4 Static KPI Metric Cards (zero delegate churn per progress tick)
                    Grid {
                        id: kpiGrid
                        width: parent.width
                        columns: width >= 560 ? 4 : 2
                        spacing: 10
                        readonly property real cardWidth: (width - spacing * (columns - 1)) / columns

                        Rectangle {
                            width: kpiGrid.cardWidth
                            height: 74
                            radius: Theme.radius.card
                            color: page.tokens.surfaceElevated
                            border.width: 1
                            border.color: page.tokens.borderSubtle

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.margins: 12
                                spacing: 6

                                Row {
                                    width: parent.width
                                    spacing: 6

                                    AppIcon {
                                        anchors.verticalCenter: parent.verticalCenter
                                        name: "file"
                                        size: 13
                                        color: page.tokens.accent
                                    }

                                    Text {
                                        width: parent.width - 20
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: qsTr("Files found")
                                    }
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: String(page.scan.filesFound)
                                }
                            }
                        }

                        Rectangle {
                            width: kpiGrid.cardWidth
                            height: 74
                            radius: Theme.radius.card
                            color: page.tokens.surfaceElevated
                            border.width: 1
                            border.color: page.tokens.borderSubtle

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.margins: 12
                                spacing: 6

                                Row {
                                    width: parent.width
                                    spacing: 6

                                    AppIcon {
                                        anchors.verticalCenter: parent.verticalCenter
                                        name: "drive"
                                        size: 13
                                        color: page.tokens.accent
                                    }

                                    Text {
                                        width: parent.width - 20
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: qsTr("Data read")
                                    }
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: page.scan.bytesTotal > 0
                                          ? Format.formatSize(page.scan.bytesScanned) + " / " + Format.formatSize(page.scan.bytesTotal)
                                          : Format.formatSize(page.scan.bytesScanned)
                                }
                            }
                        }

                        Rectangle {
                            width: kpiGrid.cardWidth
                            height: 74
                            radius: Theme.radius.card
                            color: page.tokens.surfaceElevated
                            border.width: 1
                            border.color: page.tokens.borderSubtle

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.margins: 12
                                spacing: 6

                                Row {
                                    width: parent.width
                                    spacing: 6

                                    AppIcon {
                                        anchors.verticalCenter: parent.verticalCenter
                                        name: "zap"
                                        size: 13
                                        color: page.tokens.accent
                                    }

                                    Text {
                                        width: parent.width - 20
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: qsTr("Speed")
                                    }
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: Format.formatSpeed(page.scan.scanRateBytesPerSec)
                                }
                            }
                        }

                        Rectangle {
                            width: kpiGrid.cardWidth
                            height: 74
                            radius: Theme.radius.card
                            color: page.tokens.surfaceElevated
                            border.width: 1
                            border.color: page.tokens.borderSubtle

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.margins: 12
                                spacing: 6

                                Row {
                                    width: parent.width
                                    spacing: 6

                                    AppIcon {
                                        anchors.verticalCenter: parent.verticalCenter
                                        name: "clock"
                                        size: 13
                                        color: page.tokens.accent
                                    }

                                    Text {
                                        width: parent.width - 20
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: qsTr("Elapsed")
                                    }
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: {
                                        var elapsed = Format.formatDuration((page.elapsedTick * 0) + page.scan.scanElapsedSeconds)
                                        var eta = page.etaLabel()
                                        return eta.length > 0 ? (elapsed + " · " + eta) : elapsed
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Evidence-disk Warning Notice
            Rectangle {
                id: evidenceNotice
                width: parent.width
                visible: page.scan.scanDbOnEvidence
                height: visible ? evRow.implicitHeight + 22 : 0
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.warningBorder

                Row {
                    id: evRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.margins: 14
                    spacing: 10

                    Rectangle {
                        width: 8
                        height: 8
                        radius: 4
                        anchors.verticalCenter: parent.verticalCenter
                        color: page.tokens.warning
                    }

                    Text {
                        width: parent.width - 22
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: qsTr("Scan data is being saved on the drive being scanned, because no other drive is available. Saving can overwrite deleted files on that drive. Connect a second drive to avoid this.")
                    }
                }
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
        height: 64
        color: page.tokens.headerBg

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            height: 1
            color: page.tokens.borderSubtle
        }

        Row {
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space.sm

            AppButton {
                tokens: page.tokens
                variant: "secondary"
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
