import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    required property string driveId
    required property string driveLabel
    required property int isSsd
    required property int encryption
    property var drives: null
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
    property bool manualVeraCrypt: false
    property string veraKeyfilePath: ""
    property string bekKeyfilePath: ""
    property bool clearKeySelected: false
    property int effectiveEncryption: page.encryption
    property var selectedStart: -1
    property var selectedLength: 0
    readonly property bool encryptionProbing: (page.scan && page.scan.encryptionProbing === true)
    readonly property bool needsSecret: page.effectiveEncryption > 0 || page.manualVeraCrypt
    readonly property bool hasUnlockInput: secretField.text.length > 0 ||
                                           page.bekKeyfilePath.length > 0 ||
                                           page.clearKeySelected ||
                                           ((page.manualVeraCrypt || page.effectiveEncryption === 5) && page.veraKeyfilePath.length > 0)
    readonly property bool canStart: page.acknowledged && !page.encryptionProbing && (!page.needsSecret || page.hasUnlockInput)
    readonly property string driveHealth: (page.scan && page.scan.health && page.scan.health.health) ? page.scan.health.health : ""
    readonly property int driveHealthVerdict: (page.scan && page.scan.health && page.scan.health.verdict) ? page.scan.health.verdict : 0
    readonly property bool healthUnhealthy: page.driveHealthVerdict === 2 || page.driveHealthVerdict === 3 ||
                                            (page.driveHealthVerdict === 0 && (page.driveHealth === "Bad" || page.driveHealth === "Warning"))
    readonly property bool infoLoading: (page.scan && page.scan.driveInfoLoading === true)
    readonly property bool lostSearching: (page.scan && page.scan.tools && page.scan.tools.lostSearching === true)
    readonly property int lostProgress: (page.scan && page.scan.tools && page.scan.tools.lostProgress) ? page.scan.tools.lostProgress : 0
    readonly property var lostList: (page.scan && page.scan.tools && page.scan.tools.lostPartitions) ? page.scan.tools.lostPartitions : []
    readonly property bool trimProbing: (page.scan && page.scan.trimProbing === true)
    readonly property var trimInfo: (page.scan && page.scan.trimInfo) ? page.scan.trimInfo : ({})
    readonly property bool hasTrimInfo: page.trimInfo && page.trimInfo.valid === true
    readonly property int trimVerdict: page.hasTrimInfo && page.trimInfo.verdict !== undefined ? Number(page.trimInfo.verdict) : 0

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
        if (page.isSsd !== 0 && page.scan && page.scan.probeTrimStatusAsync) {
            page.scan.probeTrimStatusAsync(page.driveId)
        }
    }

    Connections {
        target: page.scan && page.scan.detectEncryptionAsync ? page.scan : null
        function onEncryptionProbeChanged() {
            if (!page.scan.encryptionProbing) {
                page.effectiveEncryption = page.scan.probedEncryption
                if (page.effectiveEncryption > 0) page.manualVeraCrypt = false
            }
        }
    }

    Component.onDestruction: {
        if (page.scan && page.scan.tools && page.scan.tools.lostSearching) {
            page.scan.tools.stopLostSearch()
        }
    }

    FileDialog {
        id: bekFileDialog
        title: qsTr("Choose a BitLocker startup key file (.BEK)")
        nameFilters: [qsTr("BitLocker key files (*.BEK *.bek)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan && page.scan.localPath) {
                page.bekKeyfilePath = page.scan.localPath(selectedFile)
                page.clearKeySelected = false
                secretField.text = ""
            }
        }
    }

    FileDialog {
        id: veraKeyfileDialog
        title: qsTr("Choose a VeraCrypt keyfile")
        nameFilters: [qsTr("All files (*)")]
        onAccepted: {
            if (page.scan && page.scan.localPath) {
                page.veraKeyfilePath = page.scan.localPath(selectedFile)
            }
        }
    }

    FileDialog {
        id: runtimeImageDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Choose where to save the live backup copy")
        nameFilters: [qsTr("Disk image (*.dd *.img)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan && page.scan.localPath && page.scan.runtimeImagePath !== undefined) {
                page.scan.runtimeImagePath = page.scan.localPath(selectedFile)
            }
        }
    }

    function startSearch(deep) {
        if (page.scan && page.scan.tools && page.scan.tools.lostSearching) {
            page.scan.tools.stopLostSearch()
        }
        var explicitEnc = (page.manualVeraCrypt && page.effectiveEncryption <= 0) ? 5 : 0
        var finalSecret = secretField.text
        if (page.effectiveEncryption === 1) {
            if (page.clearKeySelected) finalSecret = "__CLEARKEY__"
            else if (page.bekKeyfilePath.length > 0) finalSecret = page.bekKeyfilePath
        }
        if (page.manualVeraCrypt || page.effectiveEncryption === 5) {
            var sep = "\u001f"
            var pimText = veraPimField.text.trim()
            if (pimText.length > 0) finalSecret += sep + "pim=" + pimText
            if (page.veraKeyfilePath.length > 0) finalSecret += sep + "keyfile=" + page.veraKeyfilePath
        }
        page.scan.startScan(page.driveId, deep, finalSecret,
                            page.selectedStart, page.selectedLength, page.driveLabel, explicitEnc)
        secretField.text = ""
        veraPimField.text = ""
        page.veraKeyfilePath = ""
        page.bekKeyfilePath = ""
        page.clearKeySelected = false
        page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
    }

    Column {
        id: heading
        width: Math.min(parent.width - 56, 920)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: 24
        spacing: 12

        StepBar {
            width: parent.width
            currentStep: 1
            tokens: page.tokens
        }

        Column {
            width: parent.width
            spacing: 3

            Text {
                width: parent.width
                font.pixelSize: 21
                font.weight: Font.DemiBold
                font.letterSpacing: -0.3
                color: page.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Choose a search")
            }

            Row {
                spacing: 6

                AppIcon {
                    anchors.verticalCenter: parent.verticalCenter
                    name: page.isSsd === 1 ? "ssd" : "drive"
                    size: 13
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
            width: Math.min(parent.width - 56, 920)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: 14

            // Health Advisory Notice (only when drive reports caution/bad health)
            AppNotice {
                width: parent.width
                visible: page.healthUnhealthy
                tokens: page.tokens
                tone: page.driveHealthVerdict === 3 ? "danger" : "warning"
                text: qsTr("This drive reported a health warning (%1). Create a disk backup image first and search the image instead to reduce stress on the drive.").arg(page.driveHealth)
                actionText: qsTr("Create backup image")
                actionIcon: "copy"
                onActionClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertImagePage.qml"), {
                    scan: page.scan,
                    drives: page.drives,
                    sourceOverride: page.driveId
                })
            }

            // Unified SSD Advisory & Live 0.5 s Erasure Diagnostic Panel (preserves ssdNotice / ssdAck)
            Rectangle {
                id: ssdNoticeCard
                width: parent.width
                height: visible ? ssdPanelCol.implicitHeight + 24 : 0
                visible: page.needsAcknowledgement
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Rectangle {
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 3
                    color: page.hasTrimInfo && page.trimVerdict === 3 ? page.tokens.danger
                         : page.hasTrimInfo && page.trimVerdict === 1 ? page.tokens.success
                         : page.tokens.warning
                }

                Column {
                    id: ssdPanelCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 14
                    spacing: 10

                    Item {
                        width: parent.width
                        implicitHeight: Math.max(ssdNotice.implicitHeight, ssdAck.visible ? ssdAck.implicitHeight : 0)

                        Text {
                            id: ssdNotice
                            objectName: "ssdNotice"
                            anchors.left: parent.left
                            anchors.right: ssdAck.visible ? ssdAck.left : parent.right
                            anchors.rightMargin: ssdAck.visible ? 12 : 0
                            anchors.verticalCenter: parent.verticalCenter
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
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            visible: page.needsAcknowledgement && !page.acknowledged
                            text: qsTr("I understand, continue")
                            onClicked: page.acknowledged = true
                        }
                    }

                    Rectangle {
                        visible: page.trimProbing || page.hasTrimInfo
                        width: parent.width
                        height: 1
                        color: page.tokens.borderSubtle
                    }

                    Row {
                        width: parent.width
                        visible: page.trimProbing
                        spacing: 8

                        BusyIndicator {
                            width: 16
                            height: 16
                            anchors.verticalCenter: parent.verticalCenter
                            running: page.trimProbing
                        }

                        Text {
                            width: Math.max(100, parent.width - 24)
                            anchors.verticalCenter: parent.verticalCenter
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Running quick 0.5 s solid-state erasure check…")
                        }
                    }

                    Column {
                        width: parent.width
                        visible: !page.trimProbing && page.hasTrimInfo
                        spacing: 6

                        Flow {
                            width: parent.width
                            spacing: 8

                            StatusBadge {
                                text: page.trimVerdict === 3 ? qsTr("Likely erased")
                                    : page.trimVerdict === 2 ? qsTr("Partially erased")
                                    : page.trimVerdict === 1 ? qsTr("Data still present")
                                    : qsTr("Status unclear")
                                dotColor: page.trimVerdict === 3 ? page.tokens.danger
                                        : page.trimVerdict === 2 ? page.tokens.warning
                                        : page.trimVerdict === 1 ? page.tokens.success
                                        : page.tokens.textMuted
                                bgColor: page.tokens.surfaceElevated
                                fgColor: page.tokens.text
                                borderColor: page.tokens.borderSubtle
                            }

                            Text {
                                height: 20
                                verticalAlignment: Text.AlignVCenter
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Empty space cleared: %1").arg(Math.round((page.trimInfo.zeroBlockRatio || 0) * 100) + "%") +
                                      " · " + qsTr("Checked in %1").arg((page.trimInfo.elapsedMs || 0) + " ms")
                            }
                        }

                        Text {
                            width: parent.width
                            visible: (page.trimInfo.verdictSummary || "").length > 0
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: page.trimInfo.verdictSummary || ""
                        }
                    }
                }
            }

            // Encryption Unlock Card (only when volume is encrypted or VeraCrypt is selected)
            Rectangle {
                id: unlockCard
                width: parent.width
                height: visible ? unlockColumn.implicitHeight + 28 : 0
                visible: page.needsSecret
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Rectangle {
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 3
                    color: page.tokens.accent
                }

                Column {
                    id: unlockColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 10

                    Row {
                        width: parent.width
                        spacing: 8

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "lock"
                            size: 16
                            color: page.tokens.accent
                        }

                        Text {
                            width: parent.width - 26
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            font.weight: Font.DemiBold
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: page.effectiveEncryption === 6
                                  ? qsTr("This phone backup is encrypted. Enter the backup password you set in iTunes or Finder.")
                                  : page.effectiveEncryption === 7
                                    ? qsTr("This ZFS storage pool is encrypted. Enter its passphrase or key to unlock and scan it.")
                                    : page.effectiveEncryption === 8
                                      ? qsTr("This Linux encrypted folder (eCryptFS) is locked. Enter its passphrase to unlock it.")
                                      : page.effectiveEncryption === 9
                                        ? qsTr("This external drive uses hardware encryption. Enter your drive password to unlock it.")
                                        : ((page.manualVeraCrypt && page.effectiveEncryption <= 0)
                                           ? qsTr("Enter your VeraCrypt volume password to unlock and scan it.")
                                           : qsTr("This drive or partition is encrypted. Enter its password to scan it."))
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

                    // BitLocker .BEK & Clear-Key unlock shortcuts
                    Flow {
                        width: parent.width
                        spacing: 8
                        visible: page.effectiveEncryption === 1

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Use startup key file (.BEK)")
                            onClicked: bekFileDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "unlock"
                            text: qsTr("Unlock suspended protection (Clear Key)")
                            onClicked: {
                                page.clearKeySelected = true
                                page.bekKeyfilePath = ""
                                secretField.text = ""
                            }
                        }

                        StatusBadge {
                            visible: page.clearKeySelected || page.bekKeyfilePath.length > 0
                            text: page.clearKeySelected
                                  ? qsTr("Clear Key active")
                                  : qsTr("Key file: %1").arg(page.bekKeyfilePath.split(/[\\/]/).pop())
                            dotColor: page.tokens.success
                            bgColor: page.tokens.surfaceElevated
                            fgColor: page.tokens.text
                            borderColor: page.tokens.borderSubtle
                        }

                        AppButton {
                            visible: page.clearKeySelected || page.bekKeyfilePath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear")
                            onClicked: {
                                page.clearKeySelected = false
                                page.bekKeyfilePath = ""
                            }
                        }
                    }

                    // Optional VeraCrypt PIM and Keyfile inputs
                    Flow {
                        width: parent.width
                        spacing: 8
                        visible: page.manualVeraCrypt || page.effectiveEncryption === 5

                        AppField {
                            id: veraPimField
                            tokens: page.tokens
                            compact: true
                            width: 140
                            placeholderText: qsTr("PIM (optional)")
                            Accessible.name: qsTr("VeraCrypt PIM")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "file"
                            text: page.veraKeyfilePath.length > 0 ? qsTr("Change keyfile") : qsTr("Add keyfile (optional)")
                            onClicked: veraKeyfileDialog.open()
                        }

                        Text {
                            visible: page.veraKeyfilePath.length > 0
                            height: 28
                            verticalAlignment: Text.AlignVCenter
                            elide: Text.ElideMiddle
                            width: Math.min(260, parent.width)
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.veraKeyfilePath
                        }
                    }
                }
            }

            // Primary Decision: Quick Search vs Deep Search
            Grid {
                width: parent.width
                columns: width >= 620 ? 2 : 1
                spacing: 12

                readonly property real cardWidth: (width - spacing * (columns - 1)) / columns
                readonly property real cardHeight: Math.max(176, quickContent.implicitHeight + 36, deepContent.implicitHeight + 36)

                // Quick Search Card
                Rectangle {
                    id: quickCard
                    width: parent.cardWidth
                    height: parent.cardHeight
                    radius: Theme.radius.card
                    color: quickHover.hovered && page.canStart ? page.tokens.surfaceHover : page.tokens.surface
                    border.width: 1
                    border.color: quickHover.hovered && page.canStart ? page.tokens.borderStrong : page.tokens.border

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                    Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }

                    HoverHandler { id: quickHover }

                    Column {
                        id: quickContent
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: 18
                        spacing: 10

                        Row {
                            width: parent.width
                            spacing: 10

                            Rectangle {
                                width: 34
                                height: 34
                                radius: 8
                                color: page.tokens.surfaceElevated
                                border.width: 1
                                border.color: page.tokens.borderSubtle

                                AppIcon {
                                    anchors.centerIn: parent
                                    name: "zap"
                                    size: 16
                                    color: page.tokens.textSecondary
                                }
                            }

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: 15
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Quick search")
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
                    }

                    AppButton {
                        id: quickButton
                        objectName: "quickStart"
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        anchors.margins: 18
                        tokens: page.tokens
                        variant: "secondary"
                        text: qsTr("Start quick search")
                        trailingIcon: "arrowRight"
                        enabled: page.canStart
                        onClicked: page.startSearch(false)
                    }
                }

                // Deep Search Card (Recommended)
                Rectangle {
                    id: deepCard
                    width: parent.cardWidth
                    height: parent.cardHeight
                    radius: Theme.radius.card
                    color: deepHover.hovered && page.canStart ? page.tokens.surfaceHover : page.tokens.surface
                    border.width: 1
                    border.color: page.canStart ? page.tokens.borderStrong : page.tokens.border

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                    Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }

                    HoverHandler { id: deepHover }

                    Column {
                        id: deepContent
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: 18
                        spacing: 10

                        Row {
                            width: parent.width
                            spacing: 10

                            Rectangle {
                                width: 34
                                height: 34
                                radius: 8
                                color: page.tokens.accentSoft
                                border.width: 1
                                border.color: page.tokens.accentBorder

                                AppIcon {
                                    anchors.centerIn: parent
                                    name: "radar"
                                    size: 16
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
                    }

                    AppButton {
                        id: deepButton
                        objectName: "deepStart"
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        anchors.margins: 18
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

            // Unified Grouped Configuration Sheet (Area + Drive Protection + VeraCrypt)
            Rectangle {
                id: optionsSheet
                width: parent.width
                height: optionsCol.implicitHeight + 28
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: optionsCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 12

                    // Row 1: Target Area & Lost Partitions
                    Column {
                        width: parent.width
                        spacing: 8

                        Row {
                            width: parent.width
                            spacing: 8

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Area to search")
                            }

                            Text {
                                visible: page.infoLoading || page.encryptionProbing
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.micro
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
                                width: Math.min(parent.width, Math.max(240, parent.width - lostButton.implicitWidth - Theme.space.sm))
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
                            barHeight: 5
                        }

                        Text {
                            width: parent.width
                            visible: !page.infoLoading && page.scan && page.scan.partitionError && page.scan.partitionError.length > 0
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.warning
                            textFormat: Text.PlainText
                            text: qsTr("Partitions could not be listed (%1). You can still search the whole drive.").arg((page.scan && page.scan.partitionError) ? page.scan.partitionError : "")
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

                    // Row 2: Optional Drive Protection
                    Rectangle {
                        visible: page.scan && page.scan.thermalLimitC !== undefined
                        width: parent.width
                        height: 1
                        color: page.tokens.borderSubtle
                    }

                    Flow {
                        visible: page.scan && page.scan.thermalLimitC !== undefined
                        width: parent.width
                        spacing: 8

                        Text {
                            height: 28
                            verticalAlignment: Text.AlignVCenter
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Pause if drive gets hot:")
                        }

                        AppCombo {
                            id: thermalLimitBox
                            tokens: page.tokens
                            compact: true
                            width: 104
                            model: [qsTr("Off"), "55 °C", "60 °C", "65 °C"]
                            property var values: [0, 55, 60, 65]
                            Accessible.name: qsTr("Overheating temperature limit")
                            onActivated: function(idx) {
                                if (page.scan && page.scan.thermalLimitC !== undefined) {
                                    page.scan.thermalLimitC = thermalLimitBox.values[idx]
                                }
                            }
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "copy"
                            text: (page.scan && page.scan.runtimeImagePath && page.scan.runtimeImagePath.length > 0)
                                  ? qsTr("Live copy: %1").arg(page.scan.runtimeImagePath.split(/[\\/]/).pop())
                                  : qsTr("Save live copy while scanning…")
                            onClicked: runtimeImageDialog.open()
                        }

                        AppButton {
                            visible: page.scan && page.scan.runtimeImagePath && page.scan.runtimeImagePath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear")
                            onClicked: {
                                if (page.scan && page.scan.runtimeImagePath !== undefined) {
                                    page.scan.runtimeImagePath = ""
                                }
                            }
                        }
                    }

                    // Row 3: Manual VeraCrypt Opt-In (preserves veraCryptToggle objectName)
                    Rectangle {
                        visible: page.effectiveEncryption <= 0 && !page.encryptionProbing
                        width: parent.width
                        height: 1
                        color: page.tokens.borderSubtle
                    }

                    Column {
                        width: parent.width
                        visible: page.effectiveEncryption <= 0 && !page.encryptionProbing
                        spacing: 2

                        AppCheck {
                            id: veraCryptToggle
                            objectName: "veraCryptToggle"
                            tokens: page.tokens
                            checked: page.manualVeraCrypt
                            text: qsTr("This drive or file is encrypted with VeraCrypt")
                            onToggled: page.manualVeraCrypt = checked
                        }

                        Text {
                            width: parent.width
                            leftPadding: 27
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("VeraCrypt volumes have no visible header, so select this option manually to enter your password.")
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
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
