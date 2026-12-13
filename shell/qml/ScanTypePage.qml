import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    required property string driveId
    required property string driveLabel
    required property int isSsd
    required property int encryption
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )

    // An SSD, or a drive we cannot confirm is not one, needs an explicit
    // acknowledgement before any search starts.
    readonly property bool needsAcknowledgement: page.isSsd !== 0
    property bool acknowledged: !page.needsAcknowledgement
    property bool showSecret: false
    property int effectiveEncryption: page.encryption
    property var selectedStart: -1
    property var selectedLength: 0
    readonly property bool encryptionProbing: (page.scan && page.scan.encryptionProbing === true)
    readonly property bool needsSecret: page.effectiveEncryption > 0
    readonly property bool canStart: page.acknowledged && !page.encryptionProbing && (!page.needsSecret || secretField.text.length > 0)
    readonly property string driveHealth: (page.scan && page.scan.health && page.scan.health.health) ? page.scan.health.health : ""
    readonly property int driveHealthVerdict: (page.scan && page.scan.health && page.scan.health.verdict) ? page.scan.health.verdict : 0
    readonly property bool healthUnhealthy: page.driveHealthVerdict === 2 || page.driveHealthVerdict === 3 ||
                                            (page.driveHealthVerdict === 0 && (page.driveHealth === "Bad" || page.driveHealth === "Warning"))
    readonly property bool infoLoading: (page.scan && page.scan.driveInfoLoading === true)
    readonly property bool lostSearching: (page.scan && page.scan.tools && page.scan.tools.lostSearching === true)
    readonly property int lostProgress: (page.scan && page.scan.tools && page.scan.tools.lostProgress) ? page.scan.tools.lostProgress : 0
    readonly property var lostList: (page.scan && page.scan.tools && page.scan.tools.lostPartitions) ? page.scan.tools.lostPartitions : []

    readonly property var areaOptions: {
        var list = [{ label: qsTr("Whole drive"), start: -1, length: 0 }]
        var parts = (page.scan && page.scan.partitions) ? page.scan.partitions : []
        for (var i = 0; i < parts.length; ++i) {
            var p = parts[i]
            var title = qsTr("Partition %1 (%2, %3)").arg(p.number).arg(p.type).arg(Format.formatSize(p.sizeBytes))
            if (p.label && p.label.length > 0) title += " · " + p.label
            list.push({ label: title, start: p.offset, length: p.sizeBlocks })
        }
        var lost = page.lostList
        for (var j = 0; j < lost.length; ++j) {
            var lp = lost[j]
            var ltitle = qsTr("Lost partition (%1, %2)").arg(lp.type).arg(Format.formatSize((lp.sizeSectors || 0) * 512))
            list.push({ label: ltitle, start: lp.startSector, length: lp.sizeSectors })
        }
        return list
    }

    Component.onCompleted: {
        if (page.scan && page.scan.tools && page.scan.tools.resetLostPartitions) {
            page.scan.tools.resetLostPartitions()
        }
        if (page.scan && page.scan.loadDriveInfoFor) {
            page.scan.loadDriveInfoFor(page.driveId)
        }
        if (page.encryption <= 0 && page.scan && page.scan.detectEncryptionAsync) {
            page.scan.detectEncryptionAsync(page.driveId, 0)
        }
    }

    Connections {
        target: page.scan && page.scan.detectEncryptionAsync ? page.scan : null
        function onEncryptionProbeChanged() {
            if (!page.scan.encryptionProbing) {
                page.effectiveEncryption = page.scan.probedEncryption
            }
        }
    }

    Component.onDestruction: {
        if (page.scan && page.scan.tools && page.scan.tools.lostSearching) {
            page.scan.tools.stopLostSearch()
        }
    }

    function startSearch(deep) {
        if (page.scan && page.scan.tools && page.scan.tools.lostSearching) {
            page.scan.tools.stopLostSearch()
        }
        page.scan.startScan(page.driveId, deep, secretField.text,
                            page.selectedStart, page.selectedLength, page.driveLabel)
        secretField.text = ""
        page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
    }

    Column {
        id: heading
        width: Math.min(parent.width - 56, 960)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: 24
        spacing: 14

        StepBar {
            width: parent.width
            currentStep: 1
            tokens: page.tokens
        }

        Column {
            width: parent.width
            spacing: 4

            Text {
                width: parent.width
                font.pixelSize: 22
                font.weight: Font.DemiBold
                font.letterSpacing: -0.3
                color: page.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Choose a search")
            }

            Row {
                spacing: 7

                AppIcon {
                    anchors.verticalCenter: parent.verticalCenter
                    name: page.isSsd === 1 ? "ssd" : "drive"
                    size: 14
                    color: page.tokens.textMuted
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: Theme.fontSize.body
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: page.driveLabel
                }
            }
        }
    }

    Flickable {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.topMargin: 16
        anchors.bottomMargin: 8
        clip: true
        contentWidth: width
        contentHeight: cardsColumn.implicitHeight + 24
        ScrollBar.vertical: ScrollBar {}

        Column {
            id: cardsColumn
            width: Math.min(parent.width - 56, 960)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: 14

            // Health Warning Notice
            Rectangle {
                id: healthWarningCard
                width: parent.width
                visible: page.healthUnhealthy
                height: visible ? healthRow.implicitHeight + 24 : 0
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.driveHealthVerdict === 3 ? page.tokens.dangerBorder : page.tokens.warningBorder

                Row {
                    id: healthRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 14
                    spacing: 12

                    Rectangle {
                        width: 8
                        height: 8
                        radius: 4
                        anchors.verticalCenter: parent.verticalCenter
                        color: page.driveHealthVerdict === 3 ? page.tokens.danger : page.tokens.warning
                    }

                    Text {
                        width: Math.max(120, parent.width - imageFirstButton.width - 36)
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: qsTr("This drive reported a health warning (%1). Create a disk backup image first and search the image instead to reduce stress on the drive.").arg(page.driveHealth)
                    }

                    AppButton {
                        id: imageFirstButton
                        tokens: page.tokens
                        variant: "secondary"
                        compact: true
                        iconName: "copy"
                        anchors.verticalCenter: parent.verticalCenter
                        text: qsTr("Create backup image")
                        onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertImagePage.qml"), {
                            scan: page.scan,
                            sourceOverride: page.driveId
                        })
                    }
                }
            }

            // Target Area & Partition Selector Card
            Rectangle {
                id: areaCard
                width: parent.width
                height: areaCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: areaCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.margins: 16
                    spacing: 10

                    Row {
                        width: parent.width
                        spacing: 8

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "layers"
                            size: 16
                            color: page.tokens.accent
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Area to search")
                        }

                        Text {
                            visible: page.infoLoading || page.encryptionProbing
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.accent
                            textFormat: Text.PlainText
                            text: page.infoLoading ? qsTr("Loading partitions…") : qsTr("Checking encryption…")
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: Theme.space.sm

                        AppCombo {
                            id: areaCombo
                            tokens: page.tokens
                            width: Math.min(parent.width, Math.max(260, parent.width - lostButton.implicitWidth - Theme.space.sm))
                            Accessible.name: qsTr("Area to search")
                            model: page.areaOptions
                            textRole: "label"
                            onModelChanged: {
                                var matchIdx = 0
                                for (var i = 0; i < page.areaOptions.length; ++i) {
                                    if (page.areaOptions[i].start === page.selectedStart &&
                                        page.areaOptions[i].length === page.selectedLength) {
                                        matchIdx = i
                                        break
                                    }
                                }
                                currentIndex = matchIdx
                            }
                            onActivated: {
                                var opt = page.areaOptions[currentIndex]
                                page.selectedStart = opt.start
                                page.selectedLength = opt.length
                                if (page.scan && page.scan.detectEncryptionAsync) {
                                    page.scan.detectEncryptionAsync(page.driveId, opt.start > 0 ? opt.start : 0)
                                }
                            }
                        }

                        AppButton {
                            id: lostButton
                            tokens: page.tokens
                            variant: page.lostSearching ? "danger" : "secondary"
                            iconName: page.lostSearching ? "stop" : "search"
                            text: page.lostSearching ? qsTr("Stop search") : qsTr("Find lost partitions")
                            onClicked: {
                                if (!page.scan || !page.scan.tools) return
                                if (page.lostSearching) page.scan.tools.stopLostSearch()
                                else page.scan.tools.findLostPartitions(page.driveId)
                            }
                        }
                    }

                    AppProgress {
                        width: parent.width
                        visible: page.lostSearching
                        tokens: page.tokens
                        from: 0
                        to: 100
                        value: page.lostProgress
                        barHeight: 6
                    }

                    Text {
                        width: parent.width
                        visible: page.lostSearching || page.lostList.length > 0
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.lostSearching
                              ? qsTr("Searching for missing partitions (%1%)…").arg(page.lostProgress)
                              : qsTr("%1 lost partition(s) added to the list above.").arg(page.lostList.length)
                    }
                }
            }

            // Encryption Unlock Card
            Rectangle {
                id: unlockCard
                width: parent.width
                height: visible ? unlockColumn.implicitHeight + 32 : 0
                visible: page.needsSecret
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.accentBorder

                Column {
                    id: unlockColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.margins: 16
                    spacing: 10

                    Row {
                        width: parent.width
                        spacing: 8

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "lock"
                            size: 18
                            color: page.tokens.accent
                        }

                        Text {
                            width: parent.width - 28
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("This drive or partition is encrypted. Enter its password to scan it.")
                        }
                    }

                    Row {
                        width: parent.width
                        spacing: 8

                        AppField {
                            id: secretField
                            objectName: "secretField"
                            tokens: page.tokens
                            iconName: "lock"
                            width: Math.max(120, parent.width - toggleSecretBtn.width - 8)
                            echoMode: page.showSecret ? TextInput.Normal : TextInput.Password
                            placeholderText: qsTr("Password or recovery key")
                            Accessible.name: qsTr("Password or recovery key")
                            onAccepted: {
                                if (page.canStart) page.startSearch(true)
                            }
                        }

                        AppButton {
                            id: toggleSecretBtn
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "eye"
                            text: page.showSecret ? qsTr("Hide") : qsTr("Show")
                            onClicked: page.showSecret = !page.showSecret
                        }
                    }
                }
            }

            // SSD Advisory Notice (preserves ssdNotice / ssdAck objectNames)
            Rectangle {
                id: ssdNoticeCard
                width: parent.width
                height: visible ? noticeRow.implicitHeight + 24 : 0
                visible: page.needsAcknowledgement
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.warningBorder

                Row {
                    id: noticeRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 14
                    spacing: 12

                    Rectangle {
                        width: 8
                        height: 8
                        radius: 4
                        anchors.verticalCenter: parent.verticalCenter
                        color: page.tokens.warning
                    }

                    Text {
                        id: ssdNotice
                        objectName: "ssdNotice"
                        width: Math.max(120, parent.width - 24 - (ssdAck.visible ? ssdAck.width + 14 : 0))
                        visible: page.needsAcknowledgement
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: qsTr("This drive is an SSD, or we could not confirm it is not. On SSDs, deleted files are often erased quickly and may not be recoverable. Recovery is still worth trying.")
                    }

                    AppButton {
                        id: ssdAck
                        objectName: "ssdAck"
                        tokens: page.tokens
                        variant: "primary"
                        compact: true
                        anchors.verticalCenter: parent.verticalCenter
                        visible: page.needsAcknowledgement && !page.acknowledged
                        text: qsTr("I understand, continue")
                        onClicked: page.acknowledged = true
                    }
                }
            }

            // Side-by-Side Mode Comparison Cards
            Grid {
                width: parent.width
                columns: width >= 620 ? 2 : 1
                spacing: 14

                // Quick Search Card
                Rectangle {
                    id: quickCard
                    width: (parent.width - parent.spacing * (parent.columns - 1)) / parent.columns
                    height: Math.max(204, quickContent.implicitHeight + 36)
                    radius: Theme.radius.card
                    color: quickHover.hovered && page.canStart ? page.tokens.surfaceHover : page.tokens.surface
                    border.width: 1
                    border.color: quickHover.hovered && page.canStart ? page.tokens.borderStrong : page.tokens.border

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    HoverHandler {
                        id: quickHover
                    }

                    Column {
                        id: quickContent
                        anchors.fill: parent
                        anchors.margins: 18
                        spacing: 12

                        Row {
                            width: parent.width
                            spacing: 12

                            Rectangle {
                                width: 36
                                height: 36
                                radius: 8
                                color: page.tokens.surfaceElevated
                                border.width: 1
                                border.color: page.tokens.borderSubtle

                                AppIcon {
                                    anchors.centerIn: parent
                                    name: "zap"
                                    size: 18
                                    color: page.tokens.textSecondary
                                }
                            }

                            Row {
                                anchors.verticalCenter: parent.verticalCenter
                                spacing: 8

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: 15
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: qsTr("Quick search")
                                }

                                StatusBadge {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: qsTr("Fast")
                                    bgColor: page.tokens.surfaceElevated
                                    fgColor: page.tokens.textMuted
                                    borderColor: page.tokens.borderSubtle
                                }
                            }
                        }

                        Text {
                            width: parent.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Checks the drive's file list. Fast. Finds recently deleted and existing files.")
                        }

                        Item { width: 1; height: 8 }

                        AppButton {
                            id: quickButton
                            objectName: "quickStart"
                            width: parent.width
                            tokens: page.tokens
                            variant: "secondary"
                            text: qsTr("Start quick search")
                            trailingIcon: "arrowRight"
                            enabled: page.canStart
                            onClicked: page.startSearch(false)
                        }
                    }
                }

                // Deep Search Card (Recommended)
                Rectangle {
                    id: deepCard
                    width: (parent.width - parent.spacing * (parent.columns - 1)) / parent.columns
                    height: Math.max(204, deepContent.implicitHeight + 36)
                    radius: Theme.radius.card
                    color: deepHover.hovered && page.canStart ? page.tokens.surfaceHover : page.tokens.surface
                    border.width: 1
                    border.color: page.canStart ? page.tokens.borderStrong : page.tokens.border

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    HoverHandler {
                        id: deepHover
                    }

                    Column {
                        id: deepContent
                        anchors.fill: parent
                        anchors.margins: 18
                        spacing: 12

                        Row {
                            width: parent.width
                            spacing: 12

                            Rectangle {
                                width: 36
                                height: 36
                                radius: 8
                                color: page.tokens.surfaceElevated
                                border.width: 1
                                border.color: page.tokens.borderSubtle

                                AppIcon {
                                    anchors.centerIn: parent
                                    name: "sparkles"
                                    size: 18
                                    color: page.tokens.accent
                                }
                            }

                            Row {
                                anchors.verticalCenter: parent.verticalCenter
                                spacing: 8

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: 15
                                    font.weight: Font.DemiBold
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: qsTr("Deep search")
                                }

                                StatusBadge {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: qsTr("Recommended")
                                    bgColor: page.tokens.accentSoft
                                    fgColor: page.tokens.accent
                                    borderColor: page.tokens.accentBorder
                                }
                            }
                        }

                        Text {
                            width: parent.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Also inspects free space for formatted or long-deleted files by file type. Can be paused and resumed.")
                        }

                        Item { width: 1; height: 8 }

                        AppButton {
                            id: deepButton
                            objectName: "deepStart"
                            width: parent.width
                            tokens: page.tokens
                            variant: "primary"
                            highlighted: true
                            text: qsTr("Start deep search")
                            trailingIcon: "arrowRight"
                            enabled: page.canStart
                            onClicked: page.startSearch(true)
                        }
                    }
                }
            }
        }
    }

    Row {
        id: footerBar
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        AppButton {
            tokens: page.tokens
            variant: "ghost"
            iconName: "chevronLeft"
            text: qsTr("Back")
            onClicked: page.StackView.view.pop()
        }
    }
}
