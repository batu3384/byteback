import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme
import "Format.js" as Format

// Disk image of the scanned source. Technical terms are allowed on this page.
Item {
    id: page
    required property var scan
    property string sourceOverride: ""
    readonly property string navSection: "imaging"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property string effectiveSource: page.sourceOverride.length > 0 ? page.sourceOverride : page.scan.sourceId
    readonly property var tools: page.scan.tools
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    property string folder: ""
    property int partialRefreshTick: 0
    readonly property string rawFileName: nameField.text.trim()
    readonly property bool fileNameValid: page.rawFileName.length > 0 &&
                                          page.rawFileName.indexOf("/") < 0 &&
                                          page.rawFileName.indexOf("\\") < 0 &&
                                          page.rawFileName.indexOf("..") < 0
    readonly property string fileName: page.fileNameValid ? page.rawFileName : ""
    readonly property string outputPath: page.folder.length > 0 && page.fileName.length > 0
        ? page.folder + "/" + page.fileName + (page.fileName.indexOf(".") >= 0 ? "" : (formatBox.checked ? ".E01" : ".img"))
        : ""
    readonly property bool partialExists: (page.partialRefreshTick >= 0) && page.outputPath.length > 0 && !formatBox.checked && page.tools.hasPartialImage(page.outputPath)
    readonly property string statusMessage: {
        if (page.tools.imageError.length > 0)
            return page.tools.imageError
        if (page.tools.imageRunning)
            return qsTr("Imaging %1 %").arg(page.tools.imageProgress)
        if (page.tools.imageState === 1)
            return qsTr("Image complete and verified.")
        if (page.tools.imageState === 2)
            return qsTr("Stopped. The image is incomplete and was not saved under its file name. Partial data stays in a .part file next to it.")
        return ""
    }

    Component.onCompleted: {
        if (page.tools && !page.tools.imageRunning) {
            page.tools.resetImageState()
            if (page.tools.resetEwfVerify) page.tools.resetEwfVerify()
        }
    }

    onEffectiveSourceChanged: {
        if (page.tools && !page.tools.imageRunning) {
            page.tools.resetImageState()
            if (page.tools.resetEwfVerify) page.tools.resetEwfVerify()
        }
    }

    Connections {
        target: page.tools
        function onImageChanged() {
            if (!page.tools.imageRunning) {
                page.partialRefreshTick += 1
            }
        }
    }

    FileDialog {
        id: verifyEwfDialog
        title: qsTr("Choose an .E01 image to verify")
        nameFilters: [qsTr("Expert Witness images (*.E01 *.e01)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0) page.tools.verifyEwfImage(p)
        }
    }

    FolderDialog {
        id: folderDialog
        title: qsTr("Choose the folder for the image")
        onAccepted: page.folder = page.scan.localPath(selectedFolder)
    }

    FileDialog {
        id: undoBackupDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save partition table undo backup as")
        nameFilters: [qsTr("Byteback undo backup (*.undo)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.tools) {
                page.tools.applyPartitionRepair(page.effectiveSource, page.tools.partRepairJson, p)
            }
        }
    }

    Popup {
        id: cloneConfirmPopup
        modal: true
        anchors.centerIn: Overlay.overlay
        width: Math.min(460, page.width - 48)
        padding: 20
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

        background: Rectangle {
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.danger
        }

        Column {
            width: parent.width
            spacing: 12

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: qsTr("Confirm destructive disk-to-disk clone")
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Every sector currently on %1 will be permanently overwritten with data from %2. This cannot be undone.")
                      .arg(cloneTargetField.text.trim())
                      .arg(page.effectiveSource)
            }

            Row {
                spacing: 8

                AppButton {
                    tokens: page.tokens
                    variant: "danger"
                    iconName: "copy"
                    text: qsTr("Overwrite target drive")
                    onClicked: {
                        cloneConfirmPopup.close()
                        var timeouts = [0, 200, 500, 1000, 5000]
                        var tMs = timeouts[timeoutCombo.currentIndex] || 0
                        page.tools.startDiskClone(page.effectiveSource, cloneTargetField.text.trim(), tMs)
                    }
                }

                AppButton {
                    tokens: page.tokens
                    variant: "ghost"
                    text: qsTr("Cancel")
                    onClicked: cloneConfirmPopup.close()
                }
            }
        }
    }

    Column {
        id: heading
        width: Math.min(parent.width - 56, 920)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: 24
        spacing: 4

        Text {
            width: parent.width
            font.pixelSize: 22
            font.weight: Font.DemiBold
            font.letterSpacing: -0.3
            color: page.tokens.text
            textFormat: Text.PlainText
            text: qsTr("Disk image")
        }

        Text {
            width: parent.width
            wrapMode: Text.WrapAnywhere
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textSecondary
            textFormat: Text.PlainText
            text: qsTr("Source: %1").arg(page.effectiveSource)
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: qsTr("The source is read-only. Choose a folder on a different drive: an image written onto the source disk is refused.")
        }
    }

    Flickable {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.topMargin: 14
        anchors.bottomMargin: 8
        clip: true
        contentWidth: width
        contentHeight: form.implicitHeight + 24
        ScrollBar.vertical: ScrollBar {}

        Column {
            id: form
            width: Math.min(parent.width - 56, 920)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: 14

            Rectangle {
                width: parent.width
                height: destCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: destCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 12

                    Row {
                        width: parent.width
                        spacing: 12

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "folder"
                            text: qsTr("Choose folder")
                            enabled: !page.tools.imageRunning
                            onClicked: folderDialog.open()
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(80, parent.width - 170)
                            elide: Text.ElideMiddle
                            font.pixelSize: Theme.fontSize.body
                            color: page.folder.length > 0 ? page.tokens.text : page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.folder.length > 0 ? page.folder : qsTr("No folder chosen")
                        }
                    }

                    AppField {
                        id: nameField
                        tokens: page.tokens
                        iconName: "disc"
                        width: parent.width
                        text: qsTr("byteback-image")
                        placeholderText: qsTr("File name")
                        enabled: !page.tools.imageRunning
                        Accessible.name: qsTr("Image file name")
                    }

                    Text {
                        width: parent.width
                        visible: page.rawFileName.length > 0 && !page.fileNameValid
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: qsTr("File name cannot contain path separators or '..'.")
                    }

                    AppCheck {
                        id: formatBox
                        tokens: page.tokens
                        text: qsTr("Expert Witness format (.E01, compressed with MD5 & SHA-256 digests)")
                        enabled: !page.tools.imageRunning
                    }

                    Column {
                        width: parent.width
                        spacing: 8
                        visible: formatBox.checked

                        Flow {
                            width: parent.width
                            spacing: 10

                            Text {
                                height: ewfCompCombo.implicitHeight
                                verticalAlignment: Text.AlignVCenter
                                font.pixelSize: Theme.fontSize.body
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("E01 compression (0–9):")
                            }

                            AppCombo {
                                id: ewfCompCombo
                                tokens: page.tokens
                                width: 110
                                enabled: !page.tools.imageRunning
                                model: ["0 (None)", "1 (Fast)", "2", "3", "4", "5", "6 (Default)", "7", "8", "9 (Max)"]
                                currentIndex: 1
                                Accessible.name: qsTr("E01 compression level")
                            }

                            AppField {
                                id: ewfCaseField
                                tokens: page.tokens
                                width: 180
                                enabled: !page.tools.imageRunning
                                placeholderText: qsTr("Case number (optional)")
                                Accessible.name: qsTr("Forensic case number")
                            }

                            AppField {
                                id: ewfExaminerField
                                tokens: page.tokens
                                width: 180
                                enabled: !page.tools.imageRunning
                                placeholderText: qsTr("Examiner (optional)")
                                Accessible.name: qsTr("Forensic examiner")
                            }
                        }
                    }

                    Column {
                        width: parent.width
                        spacing: 6
                        visible: !formatBox.checked

                        AppCheck {
                            id: splitRawBox
                            tokens: page.tokens
                            text: qsTr("Split raw image into 4 GiB FAT32-safe chunks (.001, .002, …)")
                            enabled: !page.tools.imageRunning
                        }

                        AppCheck {
                            id: reverseBox
                            tokens: page.tokens
                            text: qsTr("Backward sweep (helps on some failing drives)")
                            enabled: !page.tools.imageRunning
                        }

                        Flow {
                            width: parent.width
                            spacing: 10

                            Text {
                                height: retryCombo.implicitHeight
                                verticalAlignment: Text.AlignVCenter
                                font.pixelSize: Theme.fontSize.body
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Bad-sector retry passes:")
                            }

                            AppCombo {
                                id: retryCombo
                                tokens: page.tokens
                                width: 90
                                enabled: !page.tools.imageRunning
                                model: ["0", "1", "2", "3"]
                                currentIndex: 1
                                Accessible.name: qsTr("Bad-sector retry passes")
                            }

                            Text {
                                height: timeoutCombo.implicitHeight
                                verticalAlignment: Text.AlignVCenter
                                font.pixelSize: Theme.fontSize.body
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Read timeout:")
                            }

                            AppCombo {
                                id: timeoutCombo
                                tokens: page.tokens
                                width: 120
                                enabled: !page.tools.imageRunning
                                model: [qsTr("Default"), "200 ms", "500 ms", "1000 ms", "5000 ms"]
                                currentIndex: 0
                                Accessible.name: qsTr("Per-sector read timeout")
                            }

                            Text {
                                width: Math.min(420, parent.width)
                                wrapMode: Text.WordWrap
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Extra passes over unreadable sectors at the end. A ddrescue-compatible .map file is written next to the image.")
                            }
                        }
                    }

                    Rectangle {
                        width: parent.width
                        visible: page.partialExists
                        height: resumeRow.implicitHeight + 20
                        radius: Theme.radius.control
                        color: page.tokens.warningSurface
                        border.width: 1
                        border.color: page.tokens.warningBorder

                        Column {
                            id: resumeRow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: 10
                            spacing: 6

                            Text {
                                width: parent.width
                                wrapMode: Text.WordWrap
                                font.pixelSize: Theme.fontSize.caption
                                font.bold: true
                                color: page.tokens.warning
                                textFormat: Text.PlainText
                                text: qsTr("A partial .part image already exists at this destination.")
                            }

                            AppCheck {
                                id: resumeBox
                                tokens: page.tokens
                                checked: true
                                enabled: !page.tools.imageRunning
                                text: qsTr("Resume from existing .part file (uncheck to start fresh)")
                            }
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            highlighted: true
                            iconName: "play"
                            text: page.partialExists && resumeBox.checked ? qsTr("Resume image") : qsTr("Start image")
                            enabled: !page.tools.imageRunning && page.outputPath.length > 0 && page.effectiveSource.length > 0
                            onClicked: {
                                var timeouts = [0, 200, 500, 1000, 5000]
                                var tMs = timeouts[timeoutCombo.currentIndex] || 0
                                var splitBytes = (!formatBox.checked && splitRawBox.checked) ? 4293918720 : 0
                                var compLevel = formatBox.checked ? ewfCompCombo.currentIndex : 0
                                page.tools.startImage(page.effectiveSource, page.outputPath, formatBox.checked,
                                                      page.partialExists ? resumeBox.checked : true,
                                                      reverseBox.checked, retryCombo.currentIndex, tMs,
                                                      splitBytes, compLevel,
                                                      ewfCaseField.text.trim(), "",
                                                      ewfExaminerField.text.trim(), "")
                            }
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "danger"
                            iconName: "stop"
                            text: qsTr("Stop")
                            enabled: page.tools.imageRunning
                            onClicked: page.tools.stopImage()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "shield"
                            text: page.tools.ewfVerifying ? qsTr("Verifying…") : qsTr("Verify .E01 image")
                            enabled: !page.tools.imageRunning && !page.tools.ewfVerifying
                            onClicked: {
                                if (page.tools.imageState === 1 && page.tools.imageIsEwf && page.outputPath.length > 0) {
                                    page.tools.verifyEwfImage(page.outputPath)
                                } else {
                                    verifyEwfDialog.open()
                                }
                            }
                        }

                        StatusBadge {
                            visible: page.tools.imageRunning || page.tools.imageState >= 0
                            text: qsTr("Bad sectors: %1").arg(page.tools.imageBadSectors)
                            bgColor: page.tools.imageBadSectors > 0 ? page.tokens.warningSurface : page.tokens.surfaceMuted
                            fgColor: page.tools.imageBadSectors > 0 ? page.tokens.warning : page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.tools.ewfVerifyMessage.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        font.bold: true
                        color: page.tools.ewfVerifyOk ? page.tokens.success : page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.tools.ewfVerifyMessage
                    }
                }
            }

            AppProgress {
                width: form.width
                visible: page.tools.imageRunning
                tokens: page.tokens
                from: 0; to: 100
                value: page.tools.imageProgress
            }

            // ddrescue-style sector heatmap: 256 buckets downsampled live
            // from the rescue map. untried/good/working/bad per bucket.
            Rectangle {
                width: form.width
                visible: page.tools.imageRunning && page.tools.imageHeatmap.length > 0
                height: heatCol.implicitHeight + 24
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: heatCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 12
                    spacing: 8

                    Row {
                        spacing: 10

                        Text {
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Rescue map")
                        }

                        Text {
                            visible: page.tools.imagePhase.length > 0
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.accent
                            textFormat: Text.PlainText
                            text: qsTr("phase: %1").arg(page.tools.imagePhase)
                        }

                        Text {
                            visible: page.tools.imageSpeedBps > 0
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: Format.formatSpeed(page.tools.imageSpeedBps)
                        }
                    }

                    Grid {
                        width: parent.width
                        columns: 32
                        spacing: 2

                        Repeater {
                            model: page.tools.imageHeatmap

                            Rectangle {
                                width: Math.max(6, Math.floor((heatCol.width - 31 * 2) / 32) - 2)
                                height: width
                                radius: 1
                                // 0 untried, 1 good, 2 working, 3 bad
                                color: modelData === 1 ? page.tokens.success
                                     : modelData === 2 ? page.tokens.accent
                                     : modelData === 3 ? page.tokens.danger
                                     : page.tokens.surfaceMuted
                            }
                        }
                    }

                    Row {
                        spacing: 14

                        Repeater {
                            model: [
                                { label: qsTr("untried"), color: page.tokens.surfaceMuted },
                                { label: qsTr("good"),    color: page.tokens.success },
                                { label: qsTr("working"), color: page.tokens.accent },
                                { label: qsTr("bad"),     color: page.tokens.danger }
                            ]

                            Row {
                                spacing: 4

                                Rectangle {
                                    anchors.verticalCenter: parent.verticalCenter
                                    width: 8; height: 8
                                    radius: 1
                                    color: modelData.color
                                }

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: Theme.fontSize.micro
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: modelData.label
                                }
                            }
                        }
                    }
                }
            }

            Timer {
                interval: 500
                repeat: true
                running: page.tools.imageRunning
                onTriggered: page.tools.refreshImageHeatmap()
            }

            Text {
                width: form.width
                visible: page.statusMessage.length > 0
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                font.bold: true
                color: page.tools.imageError.length > 0
                       ? page.tokens.danger
                       : (page.tools.imageState === 1 ? page.tokens.success : page.tokens.text)
                textFormat: Text.PlainText
                text: page.statusMessage
            }

            Text {
                width: form.width
                visible: !formatBox.checked && page.tools.imageMapPath.length > 0 &&
                         (page.tools.imageRunning || page.tools.imageState >= 0)
                wrapMode: Text.WrapAnywhere
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("Rescue mapfile: %1").arg(page.tools.imageMapPath)
            }

            // Direct Disk-to-Disk Clone & Partition Repair Preview Card
            Rectangle {
                width: form.width
                height: cloneCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: cloneCol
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
                        text: qsTr("Disk-to-disk clone & partition repair preview")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Clone sector-for-sector to a separate empty physical drive (source disk, Windows system disk, and smaller targets are refused), or inspect a non-destructive partition table repair plan.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppField {
                            id: cloneTargetField
                            tokens: page.tokens
                            iconName: "drive"
                            width: Math.min(280, parent.width)
                            placeholderText: qsTr("Target drive path (e.g. PhysicalDrive2)")
                            enabled: !page.tools.imageRunning
                            Accessible.name: qsTr("Target physical drive for disk clone")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "copy"
                            text: qsTr("Clone to target drive")
                            enabled: !page.tools.imageRunning && cloneTargetField.text.trim().length > 0 && page.effectiveSource.length > 0
                            onClicked: cloneConfirmPopup.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "shield"
                            text: page.tools.partRepairLoading ? qsTr("Analyzing…") : qsTr("Preview partition table repair")
                            enabled: !page.tools.partRepairLoading && page.effectiveSource.length > 0
                            onClicked: page.tools.previewPartitionRepair(page.effectiveSource)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "danger"
                            iconName: "sparkles"
                            text: qsTr("Apply repair (with undo backup)")
                            enabled: !page.tools.partRepairLoading && page.tools.partRepairJson.length > 0 && page.effectiveSource.length > 0
                            onClicked: undoBackupDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "refresh"
                            text: qsTr("Undo last repair")
                            visible: page.tools.lastUndoBackupPath.length > 0
                            enabled: !page.tools.partRepairLoading && page.effectiveSource.length > 0
                            onClicked: page.tools.restorePartitionUndo(page.effectiveSource, page.tools.lastUndoBackupPath)
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.tools.partRepairStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        font.bold: true
                        color: page.tokens.success
                        textFormat: Text.PlainText
                        text: page.tools.partRepairStatus
                    }

                    Text {
                        width: parent.width
                        visible: page.tools.partRepairError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.tools.partRepairError
                    }

                    TextEdit {
                        width: parent.width
                        visible: page.tools.partRepairJson.length > 0
                        readOnly: true
                        selectByMouse: true
                        wrapMode: TextEdit.WrapAnywhere
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textSecondary
                        textFormat: TextEdit.PlainText
                        text: page.tools.partRepairJson
                    }
                }
            }

            // Digest Verification Card (MD5 + SHA-256)
            Rectangle {
                width: form.width
                visible: page.tools.imageState === 1 && (page.tools.imageMd5.length > 0 || page.tools.imageSha256.length > 0)
                height: digestCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.successBorder

                Column {
                    id: digestCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "shield"
                            size: 18
                            color: page.tokens.success
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.success
                            textFormat: Text.PlainText
                            text: qsTr("Cryptographic digests")
                        }
                    }

                    TextEdit {
                        width: parent.width
                        readOnly: true
                        selectByMouse: true
                        wrapMode: TextEdit.WrapAnywhere
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.text
                        textFormat: TextEdit.PlainText
                        text: (page.tools.imageMd5.length > 0 ? "MD5:    " + page.tools.imageMd5 + "\n" : "") +
                              (page.tools.imageSha256.length > 0 ? "SHA256: " + page.tools.imageSha256 : "")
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

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: qsTr("Back")
                enabled: !page.tools.imageRunning
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
