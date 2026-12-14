import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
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
    property string customSigError: ""
    property string repairCorruptPath: ""
    property string repairRefPath: ""
    property string repairOutPath: ""
    property string efsPfxPath: ""
    property string pendingRestoreVersionPath: ""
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
        [qsTr("NVMe available spare"), page.health.isNvme ? (page.health.availableSpare >= 0 ? (page.health.availableSpare + " %" + (page.health.availableSpareThreshold >= 0 ? (" / " + page.health.availableSpareThreshold + " %") : "")) : qsTr("Unknown")) : qsTr("Not an NVMe drive")],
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

    FileDialog {
        id: customSigDialog
        title: qsTr("Choose a custom signature JSON file")
        nameFilters: [qsTr("JSON signature files (*.json)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan && page.scan.loadCustomSignatures) {
                page.customSigError = page.scan.loadCustomSignatures(selectedFile)
            }
        }
    }

    FileDialog {
        id: nsrlDialog
        title: qsTr("Choose a NIST NSRL RDS hash database")
        nameFilters: [qsTr("NSRL databases (*.txt *.csv *.sqlite *.db)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) page.scan.tools.loadNsrlDb(p)
        }
    }

    FileDialog {
        id: efsPfxDialog
        title: qsTr("Choose an NTFS EFS certificate (.PFX / .P12)")
        nameFilters: [qsTr("PKCS#12 certificates (*.pfx *.p12)"), qsTr("All files (*)")]
        onAccepted: {
            page.efsPfxPath = page.scan.localPath(selectedFile)
        }
    }

    FileDialog {
        id: repairCorruptDialog
        title: qsTr("Choose a corrupt photo or video file")
        nameFilters: [qsTr("Media files (*.jpg *.jpeg *.png *.tif *.tiff *.dng *.cr2 *.nef *.arw *.mp4 *.mov *.m4v *.braw *.insv)"), qsTr("All files (*)")]
        onAccepted: page.repairCorruptPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: repairRefDialog
        title: qsTr("Choose a healthy reference clip or photo from the same camera (optional)")
        nameFilters: [qsTr("Media files (*.jpg *.jpeg *.mp4 *.mov *.m4v)"), qsTr("All files (*)")]
        onAccepted: page.repairRefPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: repairOutDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save repaired media file as")
        nameFilters: [qsTr("All files (*)")]
        onAccepted: page.repairOutPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: winPeIsoDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save bootable WinPE rescue ISO as")
        nameFilters: [qsTr("ISO disk image (*.iso)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) page.scan.tools.launchWinPeBuilder(p, false)
        }
    }

    FolderDialog {
        id: vaultFolderDialog
        title: qsTr("Choose a folder to protect in Recovery Vault")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && typeof healthVault !== "undefined" && healthVault) {
                healthVault.addVaultFolder(p)
            }
        }
    }

    FolderDialog {
        id: vaultRestoreDialog
        title: qsTr("Choose destination folder to restore Vault version")
        onAccepted: {
            var dest = page.scan.localPath(selectedFolder)
            if (dest.length > 0 && page.pendingRestoreVersionPath.length > 0 &&
                typeof healthVault !== "undefined" && healthVault) {
                healthVault.restoreVaultVersion(page.pendingRestoreVersionPath, dest)
                page.pendingRestoreVersionPath = ""
            }
        }
    }

    FileDialog {
        id: mobileDbDialog
        title: qsTr("Choose a mobile SQLite database (sms.db, AddressBook, WhatsApp)")
        nameFilters: [qsTr("SQLite databases (*.db *.sqlite *.sqlitedb *.storedata)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) page.scan.tools.extractMobileArtifacts(p)
        }
    }

    FolderDialog {
        id: dupFolderDialog
        title: qsTr("Choose a folder to scan for duplicate files")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && page.scan.tools) page.scan.tools.findDuplicates(p)
        }
    }

    FolderDialog {
        id: spaceFolderDialog
        title: qsTr("Choose a folder to analyze disk space usage")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && page.scan.tools) page.scan.tools.analyzeFolderSpace(p)
        }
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
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Value / worst / threshold")
                            }
                            Text {
                                width: 100
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Raw")
                            }
                            Text {
                                width: 110
                                elide: Text.ElideRight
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

            // Custom File Signature Catalog Card
            Rectangle {
                width: parent.width
                height: sigCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: sigCol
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
                            text: qsTr("File signature catalog")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 formats · %2 signatures")
                                  .arg(page.scan.uniqueSignatureFormats || 0)
                                  .arg(page.scan.activeSignatureCount || 0)
                            bgColor: page.tokens.surfaceElevated
                            fgColor: page.tokens.accent
                            borderColor: page.tokens.borderSubtle
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.scan.customSignaturePath && page.scan.customSignaturePath.length > 0
                              ? qsTr("Custom overlay active: %1").arg(page.scan.customSignaturePath)
                              : qsTr("Load an additional JSON signature file to carve proprietary or custom binary formats.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "code"
                            text: qsTr("Load custom signatures (.json)")
                            onClicked: customSigDialog.open()
                        }

                        AppButton {
                            visible: page.scan.customSignaturePath && page.scan.customSignaturePath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear overlay")
                            onClicked: {
                                page.customSigError = ""
                                page.scan.clearCustomSignatures()
                            }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.customSigError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.customSigError
                    }
                }
            }

            // Volume Shadow Copies (Live + Offline Raw VSS) Card
            Rectangle {
                width: parent.width
                height: vssCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: vssCol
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
                            text: qsTr("Volume Shadow Copies (VSS)")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 snapshot(s)").arg(page.scan.tools.vssSnapshots.length)
                            bgColor: page.tokens.surfaceMuted
                            fgColor: page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Enumerates live Windows VSS snapshots and offline raw on-disk VSS shadow stores from disk images.")
                    }

                    AppButton {
                        tokens: page.tokens
                        variant: "secondary"
                        compact: true
                        iconName: "layers"
                        text: page.scan.tools.vssLoading ? qsTr("Scanning VSS…") : qsTr("Discover VSS snapshots")
                        enabled: !page.scan.tools.vssLoading
                        onClicked: page.scan.tools.loadVssSnapshots(page.scan.sourceId)
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.vssError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.vssError
                    }

                    Repeater {
                        model: page.scan.tools.vssSnapshots
                        delegate: Rectangle {
                            required property var modelData
                            width: vssCol.width
                            height: 36
                            radius: 6
                            color: page.tokens.surfaceElevated

                            Row {
                                anchors.fill: parent
                                anchors.leftMargin: 10
                                anchors.rightMargin: 8
                                spacing: 8

                                Text {
                                    width: Math.max(80, parent.width - 130)
                                    anchors.verticalCenter: parent.verticalCenter
                                    elide: Text.ElideMiddle
                                    font.family: "Consolas"
                                    font.pixelSize: Theme.fontSize.micro
                                    color: page.tokens.textSecondary
                                    textFormat: Text.PlainText
                                    text: (modelData.offlineRaw ? "[RAW-VSS] " : "[LIVE-VSS] ") +
                                          "#" + modelData.index + "  " + modelData.id + "  " +
                                          Format.formatSize(modelData.sizeBytes || 0) + "  " + modelData.devicePath
                                }

                                AppButton {
                                    anchors.verticalCenter: parent.verticalCenter
                                    tokens: page.tokens
                                    variant: "secondary"
                                    compact: true
                                    iconName: "play"
                                    text: qsTr("Scan snapshot")
                                    enabled: (modelData.devicePath || "").length > 0
                                    onClicked: {
                                        var lbl = (modelData.offlineRaw ? "RAW-VSS #" : "VSS #") + modelData.index
                                        page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                                            scan: page.scan,
                                            driveId: modelData.devicePath,
                                            driveLabel: lbl,
                                            isSsd: 0,
                                            encryption: 0
                                        })
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // NSRL Hash Filter & NTFS EFS Certificate Card
            Rectangle {
                width: parent.width
                height: forensicAuthCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: forensicAuthCol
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
                        text: qsTr("NSRL hash filter & NTFS EFS decryption")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "shield"
                            text: qsTr("Load NSRL hash set")
                            onClicked: nsrlDialog.open()
                        }

                        AppButton {
                            visible: page.scan.tools.nsrlPath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear NSRL")
                            onClicked: page.scan.tools.clearNsrlDb()
                        }

                        StatusBadge {
                            visible: page.scan.tools.nsrlCount > 0
                            text: qsTr("%1 known-good hashes").arg(page.scan.tools.nsrlCount)
                            bgColor: page.tokens.successSurface
                            fgColor: page.tokens.success
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.nsrlError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.nsrlError
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "lock"
                            text: page.efsPfxPath.length > 0 ? qsTr("Change .PFX") : qsTr("Select EFS .PFX certificate")
                            onClicked: efsPfxDialog.open()
                        }

                        AppField {
                            id: efsPasswordField
                            tokens: page.tokens
                            width: 180
                            echoMode: TextInput.Password
                            placeholderText: qsTr(".PFX password")
                            Accessible.name: qsTr("EFS certificate password")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            text: qsTr("Load EFS key")
                            enabled: page.efsPfxPath.length > 0
                            onClicked: page.scan.tools.loadEfsPfx(page.efsPfxPath, efsPasswordField.text)
                        }

                        AppButton {
                            visible: page.scan.tools.efsLoaded
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Clear EFS")
                            onClicked: {
                                page.efsPfxPath = ""
                                efsPasswordField.text = ""
                                page.scan.tools.clearEfsPfx()
                            }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.efsStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.scan.tools.efsLoaded ? page.tokens.success : page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.efsStatus
                    }
                }
            }

            // Standalone Corrupt Photo / Video Repair Card
            Rectangle {
                width: parent.width
                height: mediaRepairCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: mediaRepairCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Standalone corrupt photo & video repair")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Repairs unplayable MP4/MOV/BRAW/INSV clips and damaged JPEG/PNG/TIFF/RAW images. Optionally provide a healthy sample from the same camera.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairCorruptPath.length > 0 ? qsTr("Corrupt file selected") : qsTr("1. Corrupt file")
                            onClicked: repairCorruptDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairRefPath.length > 0 ? qsTr("Reference selected") : qsTr("2. Healthy sample (optional)")
                            onClicked: repairRefDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairOutPath.length > 0 ? qsTr("Output selected") : qsTr("3. Output path")
                            onClicked: repairOutDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            iconName: "sparkles"
                            text: page.scan.tools.repairRunning ? qsTr("Repairing…") : qsTr("Repair file")
                            enabled: !page.scan.tools.repairRunning && page.repairCorruptPath.length > 0 && page.repairOutPath.length > 0
                            onClicked: page.scan.tools.repairMediaFile(page.repairCorruptPath, page.repairRefPath, page.repairOutPath)
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.repairMessage.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.scan.tools.repairOk ? page.tokens.success : page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.repairMessage
                    }
                }
            }

            // WinPE Bootable Rescue Media & Background SMART / Recovery Vault Protection Card
            Rectangle {
                width: parent.width
                height: protectCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: protectCol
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
                        text: qsTr("WinPE rescue media, SMART monitor & Recovery Vault")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "disc"
                            text: qsTr("Build WinPE rescue ISO")
                            onClicked: winPeIsoDialog.open()
                        }

                        AppField {
                            id: winPeUsbField
                            tokens: page.tokens
                            width: 110
                            placeholderText: qsTr("USB (e.g. E:)")
                            Accessible.name: qsTr("WinPE USB drive letter")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "drive"
                            text: qsTr("Build WinPE USB")
                            enabled: winPeUsbField.text.trim().length > 0
                            onClicked: if (page.scan.tools) page.scan.tools.launchWinPeBuilder(winPeUsbField.text.trim(), true)
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.smartMonitorEnabled : false
                            text: qsTr("Background SMART alerts")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.smartMonitorEnabled = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultEnabled : false
                            text: qsTr("Recovery Vault guard")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.vaultEnabled = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.runAtLogin : false
                            text: qsTr("Start Vault & SMART monitor at Windows login")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.runAtLogin = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.explorerContextMenu : false
                            text: qsTr("Add Explorer folder right-click menu")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.explorerContextMenu = checked
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Protect folder")
                            onClicked: vaultFolderDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Open vault (%1)").arg((typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultFileCount : 0)
                            onClicked: if (typeof healthVault !== "undefined" && healthVault) healthVault.openVaultFolder()
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.winPeStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: page.scan.tools.winPeStatus
                    }

                    Text {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultLastEvent.length > 0)
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultLastEvent : ""
                    }

                    Column {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultFolders.length > 0)
                        spacing: 4

                        Text {
                            width: parent.width
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Protected folders")
                        }

                        Repeater {
                            model: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultFolders : []
                            delegate: Rectangle {
                                required property var modelData
                                width: protectCol.width
                                height: 32
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    spacing: 8

                                    Text {
                                        width: Math.max(80, parent.width - 90)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideMiddle
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData)
                                    }

                                    AppButton {
                                        anchors.verticalCenter: parent.verticalCenter
                                        tokens: page.tokens
                                        variant: "ghost"
                                        compact: true
                                        text: qsTr("Remove")
                                        onClicked: if (typeof healthVault !== "undefined" && healthVault) healthVault.removeVaultFolder(String(modelData))
                                    }
                                }
                            }
                        }
                    }

                    Column {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultVersions.length > 0)
                        spacing: 4

                        Text {
                            width: parent.width
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Recent immutable Vault versions")
                        }

                        Repeater {
                            model: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultVersions.slice(0, 20) : []
                            delegate: Rectangle {
                                required property var modelData
                                width: protectCol.width
                                height: 32
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    spacing: 8

                                    Text {
                                        width: Math.max(80, parent.width - 96)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideMiddle
                                        font.family: "Consolas"
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textSecondary
                                        textFormat: Text.PlainText
                                        text: (modelData.savedAt || "") + "  " + (modelData.fileName || "") +
                                              "  (" + Format.formatSize(modelData.sizeBytes || 0) + ")"
                                    }

                                    AppButton {
                                        anchors.verticalCenter: parent.verticalCenter
                                        tokens: page.tokens
                                        variant: "secondary"
                                        compact: true
                                        text: qsTr("Restore")
                                        enabled: (modelData.versionPath || "").length > 0
                                        onClicked: {
                                            page.pendingRestoreVersionPath = modelData.versionPath
                                            vaultRestoreDialog.open()
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: 8
                        visible: page.scan.tools !== null

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "shield"
                            text: qsTr("Install Windows Service (Session 0)")
                            onClicked: if (page.scan.tools) page.scan.tools.manageWindowsVaultService(true)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Remove Windows Service")
                            onClicked: if (page.scan.tools) page.scan.tools.manageWindowsVaultService(false)
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.vaultServiceStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.accent
                        textFormat: Text.PlainText
                        text: page.scan.tools ? page.scan.tools.vaultServiceStatus : ""
                    }
                }
            }

            // Forensic & Maintenance Utilities (SQLite Mobile Artifacts, Duplicate Finder, Disk Space Analyzer)
            Rectangle {
                width: parent.width
                height: utilCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: utilCol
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
                        text: qsTr("Forensic & disk utilities")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Extract live and deleted records from iOS/Android SQLite databases (SMS, Contacts, Calls, WhatsApp), find exact duplicate files by SHA-256, or inspect folder space usage.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "database"
                            text: qsTr("Mobile SQLite forensics…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: mobileDbDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "copy"
                            text: qsTr("Find duplicate files…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: dupFolderDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Analyze disk space…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: spaceFolderDialog.open()
                        }

                        BusyIndicator {
                            width: 22
                            height: 22
                            running: page.scan.tools && page.scan.tools.utilityBusy
                            visible: running
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.utilityError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools ? page.scan.tools.utilityError : ""
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.mobileArtifactsJson.length > 0
                        wrapMode: Text.WordWrap
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: {
                            if (!page.scan.tools || page.scan.tools.mobileArtifactsJson.length === 0) return ""
                            try {
                                var m = JSON.parse(page.scan.tools.mobileArtifactsJson)
                                return qsTr("SQLite [%1]: %2 live record(s), %3 deleted/WAL record(s) carved.")
                                    .arg(m.kind || "sqlite").arg(m.liveCount || 0).arg(m.deletedCount || 0)
                            } catch (e) { return "" }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.duplicatesJson.length > 0
                        wrapMode: Text.WordWrap
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: {
                            if (!page.scan.tools || page.scan.tools.duplicatesJson.length === 0) return ""
                            try {
                                var d = JSON.parse(page.scan.tools.duplicatesJson)
                                return qsTr("Duplicates: %1 group(s), %2 redundant file(s), %3 reclaimable.")
                                    .arg(d.totalGroups || 0).arg(d.totalDuplicateFiles || 0).arg(Format.formatSize(d.totalWastedBytes || 0))
                            } catch (e) { return "" }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.spaceJson.length > 0
                        wrapMode: Text.WordWrap
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: {
                            if (!page.scan.tools || page.scan.tools.spaceJson.length === 0) return ""
                            try {
                                var sp = JSON.parse(page.scan.tools.spaceJson)
                                var top = (sp.folders && sp.folders.length > 0)
                                    ? (" · " + sp.folders[0].name + " (" + Format.formatSize(sp.folders[0].bytes || 0) + ")")
                                    : ""
                                return qsTr("Space: %1 across %2 file(s)%3")
                                    .arg(Format.formatSize(sp.totalBytes || 0)).arg(sp.fileCount || 0).arg(top)
                            } catch (e) { return "" }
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
