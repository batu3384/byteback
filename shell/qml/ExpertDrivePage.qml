import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

// Expert view of the scanned drive. Technical terms are allowed on this page.
Item {
    id: page
    required property var scan
    readonly property string navSection: "driveDetails"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property var parts: page.scan.partitions
    readonly property var health: page.scan.health
    readonly property var healthAttributes: page.health.attributes || []
    readonly property bool healthLoaded: page.health.model !== undefined || page.health.error !== undefined || page.health.valid !== undefined
    readonly property bool healthFailed: page.health.error !== undefined || page.health.valid === false
    readonly property string healthStatus: (page.health.health || "").toString()
    readonly property real totalSectors: {
        var end = 0
        for (var i = 0; i < page.parts.length; ++i)
            end = Math.max(end, page.parts[i].startSector + page.parts[i].sizeSectors)
        return end
    }
    readonly property var healthRows: page.healthLoaded && !page.healthFailed ? [
        [qsTr("Model"), page.health.model || qsTr("Unknown")],
        [qsTr("Health"), page.health.health || qsTr("Unknown")],
        [qsTr("Temperature"), page.health.temperatureC > 0 ? (page.health.temperatureC + " °C") : qsTr("Unknown")],
        [qsTr("Power-on hours"), page.health.powerOnHours],
        [qsTr("Reallocated sectors"), page.health.reallocatedSectors],
        [qsTr("Pending sectors"), page.health.pendingSectors],
        [qsTr("Solid state"), page.health.isSsd === 1 ? qsTr("Yes") : (page.health.isSsd === 0 ? qsTr("No") : qsTr("Unknown"))],
        [qsTr("NVMe endurance used"), page.health.isNvme ? (page.health.percentageUsed >= 0 ? (page.health.percentageUsed + " %") : qsTr("Unknown")) : qsTr("Not an NVMe drive")],
        [qsTr("NVMe critical warning"), page.health.isNvme ? page.formatHex(page.health.criticalWarning, 2) : qsTr("Not an NVMe drive")],
        [qsTr("NVMe available spare"), page.health.isNvme ? (page.health.availableSpare + " % / " + page.health.availableSpareThreshold + " %") : qsTr("Not an NVMe drive")],
        [qsTr("NVMe unsafe shutdowns"), page.health.isNvme ? page.health.unsafeShutdowns : qsTr("Not an NVMe drive")],
        [qsTr("NVMe media errors"), page.health.isNvme ? page.health.mediaErrors : qsTr("Not an NVMe drive")],
        [qsTr("Total bytes written"), Format.formatSize(page.health.totalBytesWritten || 0)]
    ] : []

    function formatHex(value, width) {
        var s = Number(value).toString(16).toUpperCase()
        while (s.length < width) s = "0" + s
        return "0x" + s
    }

    function smartNameWidth(width) {
        return Math.max(70, width - 368)
    }

    function healthBadgeBg() {
        var s = page.healthStatus.toLowerCase()
        if (s.indexOf("good") >= 0 || s.indexOf("ok") >= 0 || s.indexOf("healthy") >= 0) return page.tokens.successSurface
        if (s.indexOf("warn") >= 0 || s.indexOf("caution") >= 0) return page.tokens.warningSurface
        if (s.indexOf("bad") >= 0 || s.indexOf("fail") >= 0 || s.indexOf("critical") >= 0) return page.tokens.dangerSurface
        return page.tokens.surfaceMuted
    }

    function healthBadgeFg() {
        var s = page.healthStatus.toLowerCase()
        if (s.indexOf("good") >= 0 || s.indexOf("ok") >= 0 || s.indexOf("healthy") >= 0) return page.tokens.success
        if (s.indexOf("warn") >= 0 || s.indexOf("caution") >= 0) return page.tokens.warning
        if (s.indexOf("bad") >= 0 || s.indexOf("fail") >= 0 || s.indexOf("critical") >= 0) return page.tokens.danger
        return page.tokens.textMuted
    }

    Component.onCompleted: {
        page.scan.loadDriveInfo()
        if (page.scan.refreshForensicTelemetry) page.scan.refreshForensicTelemetry()
    }

    ScrollView {
        id: scroller
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.bottom: footerBar.top
        anchors.margins: Theme.space.lg
        contentWidth: availableWidth
        clip: true

        Column {
            width: scroller.availableWidth
            spacing: Theme.space.md

            Row {
                width: parent.width
                spacing: 10

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 22
                    font.weight: Font.DemiBold
                    font.letterSpacing: -0.3
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Drive details")
                }

                BusyIndicator {
                    anchors.verticalCenter: parent.verticalCenter
                    width: 22
                    height: 22
                    running: page.scan.driveInfoLoading
                    visible: running
                }
            }

            Text {
                width: parent.width
                visible: page.scan.driveInfoLoading
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("Reading the partition table and SMART health...")
            }

            // Visual Partition Map
            Rectangle {
                id: diskMap
                width: parent.width
                height: 54
                radius: Theme.radius.card
                color: page.tokens.surfaceElevated
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Repeater {
                    model: page.parts
                    delegate: Rectangle {
                        required property var modelData
                        readonly property real unit: diskMap.width / Math.max(1, page.totalSectors)
                        x: modelData.startSector * unit
                        width: Math.max(4, modelData.sizeSectors * unit)
                        y: 5
                        height: diskMap.height - 10
                        radius: 6
                        color: modelData.active ? page.tokens.accent : page.tokens.accentHover
                        opacity: modelData.active ? 1.0 : 0.72
                        border.width: 1
                        border.color: page.tokens.window
                        clip: true

                        Text {
                            anchors.centerIn: parent
                            width: parent.width - 8
                            visible: parent.width >= 44
                            horizontalAlignment: Text.AlignHCenter
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.micro
                            font.bold: true
                            color: page.tokens.onAccent
                            textFormat: Text.PlainText
                            text: "P" + modelData.number + (modelData.type ? " " + modelData.type : "")
                        }
                    }
                }
            }

            Text {
                width: parent.width
                visible: !page.scan.driveInfoLoading
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.scan.partitionError.length > 0 ? page.tokens.danger : page.tokens.text
                textFormat: Text.PlainText
                text: page.scan.partitionError.length > 0 ? page.scan.partitionError :
                      (page.parts.length === 0 ? qsTr("No partition table found on this source") :
                       qsTr("%1 partition(s)").arg(page.parts.length))
            }

            Repeater {
                model: page.parts
                delegate: Rectangle {
                    required property var modelData
                    width: parent.width
                    height: 62
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border

                    Column {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        spacing: 3

                        Row {
                            width: parent.width
                            spacing: 8

                            Text {
                                width: Math.min(implicitWidth, Math.max(80, parent.width - (activeBadge.visible ? activeBadge.implicitWidth + 8 : 0)))
                                anchors.verticalCenter: parent.verticalCenter
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.body
                                font.bold: true
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Partition %1  %2").arg(modelData.number).arg(modelData.type) +
                                      (modelData.label.length > 0 ? "  " + modelData.label : "")
                            }

                            StatusBadge {
                                id: activeBadge
                                anchors.verticalCenter: parent.verticalCenter
                                visible: modelData.active
                                text: qsTr("Active")
                                bgColor: page.tokens.accentSoft
                                fgColor: page.tokens.accent
                            }
                        }

                        Text {
                            width: parent.width
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Starts at sector %1, %2").arg(modelData.startSector).arg(Format.formatSize(modelData.sizeSectors * 512))
                        }
                    }
                }
            }

            // Lost Partitions Card
            Rectangle {
                width: parent.width
                height: lostCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: lostCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 10

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Lost partitions")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Reads the whole source to find partitions the table no longer lists. This can take hours on a large drive.")
                    }

                    Row {
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "search"
                            text: qsTr("Search whole source")
                            Accessible.name: qsTr("Search whole source for lost partitions")
                            enabled: !page.scan.tools.lostSearching
                            onClicked: page.scan.tools.findLostPartitions(page.scan.sourceId)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "danger"
                            iconName: "stop"
                            text: qsTr("Stop search")
                            enabled: page.scan.tools.lostSearching
                            onClicked: page.scan.tools.stopLostSearch()
                        }
                    }

                    AppProgress {
                        width: parent.width
                        visible: page.scan.tools.lostSearching
                        tokens: page.tokens
                        from: 0; to: 100
                        value: page.scan.tools.lostProgress
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostSearching
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Searching %1 %").arg(page.scan.tools.lostProgress)
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.lostError
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostPartitions.length > 0
                        font.pixelSize: Theme.fontSize.body
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("%1 lost partition(s) found").arg(page.scan.tools.lostPartitions.length)
                    }

                    Repeater {
                        model: page.scan.tools.lostPartitions
                        delegate: Text {
                            required property var modelData
                            width: parent.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Lost partition %1  %2  starts at sector %3, %4")
                                  .arg(modelData.number).arg(modelData.type)
                                  .arg(modelData.startSector).arg(Format.formatSize(modelData.sizeSectors * 512))
                        }
                    }
                }
            }

            // SMART Health Card
            Rectangle {
                width: parent.width
                height: healthColumn.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: healthColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("SMART health")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            visible: page.healthLoaded && !page.healthFailed && page.healthStatus.length > 0
                            text: page.healthStatus
                            bgColor: page.healthBadgeBg()
                            fgColor: page.healthBadgeFg()
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.healthFailed
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.healthFailed ? page.health.error : ""
                    }

                    Grid {
                        width: parent.width
                        columns: width >= 540 ? 2 : 1
                        spacing: 6

                        Repeater {
                            model: page.healthRows
                            delegate: Rectangle {
                                required property var modelData
                                width: (parent.width - parent.spacing * (parent.columns - 1)) / parent.columns
                                height: 34
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 10
                                    spacing: 8

                                    Text {
                                        width: parent.width * 0.5
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: modelData[0]
                                    }

                                    Text {
                                        width: parent.width * 0.5 - 8
                                        anchors.verticalCenter: parent.verticalCenter
                                        horizontalAlignment: Text.AlignRight
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        font.weight: Font.DemiBold
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData[1])
                                    }
                                }
                            }
                        }
                    }

                    Column {
                        id: smartAttrTable
                        width: parent.width
                        visible: page.healthAttributes.length > 0
                        height: visible ? implicitHeight : 0
                        spacing: 4

                        Text {
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("SMART attributes")
                        }

                        Row {
                            x: 8
                            width: parent.width - 16
                            spacing: 6

                            Text {
                                width: 34
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("ID")
                            }
                            Text {
                                width: page.smartNameWidth(parent.width)
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Attribute")
                            }
                            Text {
                                width: 100
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Value / worst / threshold")
                            }
                            Text {
                                width: 100
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Raw")
                            }
                            Text {
                                width: 110
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Flags")
                            }
                        }

                        Repeater {
                            model: page.healthAttributes
                            delegate: Rectangle {
                                required property var modelData
                                width: smartAttrTable.width
                                height: 30
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 8
                                    anchors.rightMargin: 8
                                    spacing: 6

                                    Text {
                                        width: 34
                                        anchors.verticalCenter: parent.verticalCenter
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.idHex
                                    }
                                    Text {
                                        width: page.smartNameWidth(parent.width)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.name
                                    }
                                    Text {
                                        width: 100
                                        anchors.verticalCenter: parent.verticalCenter
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.value + " / " + modelData.worst + " / " + modelData.threshold
                                    }
                                    Text {
                                        width: 100
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData.rawValue)
                                    }
                                    Text {
                                        width: 110
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: (modelData.preFailure ? qsTr("Pre-failure") : qsTr("Advisory")) + " · " + page.formatHex(modelData.flags, 4)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Scan Bad-Sector Telemetry Card
            Rectangle {
                width: parent.width
                height: badSecCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.scan.scanBadSectorCount > 0 ? page.tokens.warningBorder : page.tokens.border

                Column {
                    id: badSecCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Scan bad-sector map")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 bad sector(s)").arg(page.scan.scanBadSectorCount)
                            bgColor: page.scan.scanBadSectorCount > 0 ? page.tokens.warningSurface : page.tokens.successSurface
                            fgColor: page.scan.scanBadSectorCount > 0 ? page.tokens.warning : page.tokens.success
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.scan.scanBadSectorLbas.length > 0
                              ? qsTr("Sample unreadable LBAs: %1").arg(page.scan.scanBadSectorLbas.slice(0, 24).join(", "))
                              : qsTr("No unreadable sectors recorded during the active scan.")
                    }
                }
            }

            // NTFS USN Journal Timeline Card
            Rectangle {
                width: parent.width
                height: timelineCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: timelineCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Filesystem journal timeline")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 event(s)").arg(page.scan.timelineEvents.length)
                            bgColor: page.tokens.surfaceMuted
                            fgColor: page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.timelineEvents.length === 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("No NTFS USN journal timeline events were recorded for this session.")
                    }

                    Repeater {
                        model: page.scan.timelineEvents.slice(0, 40)
                        delegate: Text {
                            required property var modelData
                            width: timelineCol.width
                            elide: Text.ElideMiddle
                            font.family: "Consolas"
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: (modelData.timestamp > 0 ? new Date(modelData.timestamp * 1000).toISOString() : "—") +
                                  "  [" + (modelData.action || "event") + "]  " + (modelData.filename || "")
                        }
                    }
                }
            }
        }
    }

    Rectangle {
        id: footerBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        height: 60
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
                onClicked: page.StackView.view.pop()
            }

            AppButton {
                tokens: page.tokens
                variant: "secondary"
                iconName: "refresh"
                text: qsTr("Reload")
                enabled: !page.scan.driveInfoLoading
                onClicked: {
                    page.scan.loadDriveInfo()
                    if (page.scan.refreshForensicTelemetry) page.scan.refreshForensicTelemetry()
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                highlighted: true
                iconName: "copy"
                text: qsTr("Create disk image")
                onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertImagePage.qml"), {scan: page.scan})
            }
        }
    }
}
