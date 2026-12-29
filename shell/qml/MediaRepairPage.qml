import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property var tokens: ApplicationWindow.window ? ApplicationWindow.window.tokens : Theme.palette(true)
    readonly property string navSection: "mediaRepair"

    property var queuedFiles: []
    property string referencePath: ""
    property string outputDir: ""
    property int selectedIndex: -1

    readonly property var batchResults: scan && scan.tools ? scan.tools.repairBatchResults : []
    readonly property bool running: scan && scan.tools ? scan.tools.repairBatchRunning : false
    readonly property int batchDone: scan && scan.tools ? scan.tools.repairBatchDone : 0
    readonly property int batchTotal: scan && scan.tools ? scan.tools.repairBatchTotal : 0
    readonly property var selectedResult: (selectedIndex >= 0 && selectedIndex < batchResults.length)
                                          ? batchResults[selectedIndex] : null

    onBatchResultsChanged: {
        if (batchResults.length > 0 && (selectedIndex < 0 || selectedIndex >= batchResults.length)) {
            selectedIndex = batchResults.length - 1
        }
    }

    function addUrls(urls) {
        if (!urls || urls.length === 0) return
        var list = page.queuedFiles.slice()
        for (var i = 0; i < urls.length; ++i) {
            var local = page.scan.localPath(urls[i])
            if (local && local.length > 0 && list.indexOf(local) < 0) {
                list.push(local)
            }
        }
        page.queuedFiles = list
    }

    function removeQueued(idx) {
        if (page.running || idx < 0 || idx >= page.queuedFiles.length) return
        var list = page.queuedFiles.slice()
        list.splice(idx, 1)
        page.queuedFiles = list
    }

    function fileBaseName(path) {
        if (!path || path.length === 0) return ""
        var norm = path.replace(/\\/g, "/")
        var parts = norm.split("/")
        return parts[parts.length - 1] || path
    }

    function resultForInput(path) {
        for (var i = 0; i < page.batchResults.length; ++i) {
            if (page.batchResults[i].inputPath === path) return page.batchResults[i]
        }
        return null
    }

    function selectResultByInput(path) {
        for (var i = 0; i < page.batchResults.length; ++i) {
            if (page.batchResults[i].inputPath === path) {
                page.selectedIndex = i
                return
            }
        }
    }

    function statusLabel(st) {
        if (st === "repaired") return qsTr("Repaired")
        if (st === "intact") return qsTr("Already intact")
        if (st === "failed") return qsTr("Failed")
        return qsTr("Queued")
    }

    function statusTone(st) {
        if (st === "repaired") return "success"
        if (st === "intact") return "info"
        if (st === "failed") return "danger"
        return "neutral"
    }

    FileDialog {
        id: addFilesDialog
        title: qsTr("Select damaged photos, videos, or audio files")
        fileMode: FileDialog.OpenFiles
        nameFilters: [
            qsTr("Supported media (*.mp4 *.mov *.m4v *.braw *.insv *.ts *.mts *.m2ts *.h264 *.h265 *.avi *.mkv *.webm *.jpg *.jpeg *.png *.webp *.heic *.avif *.tif *.tiff *.dng *.cr2 *.cr3 *.nef *.arw *.orf *.rw2 *.wav *.flac *.mp3)"),
            qsTr("All files (*)")
        ]
        onAccepted: page.addUrls(selectedFiles)
    }

    FileDialog {
        id: refFileDialog
        title: qsTr("Select a healthy sample file from the same camera")
        nameFilters: [
            qsTr("Camera sample (*.mp4 *.mov *.m4v *.jpg *.jpeg)"),
            qsTr("All files (*)")
        ]
        onAccepted: page.referencePath = page.scan.localPath(selectedFile)
    }

    FolderDialog {
        id: outFolderDialog
        title: qsTr("Choose a folder for repaired copies")
        onAccepted: page.outputDir = page.scan.localPath(selectedFolder)
    }

    // Header Bar
    Item {
        id: headerBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.spacing.pageX
        anchors.rightMargin: Theme.spacing.pageX
        anchors.topMargin: 24
        height: headerCol.implicitHeight

        Row {
            id: headerActions
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            spacing: 8

            AppButton {
                tokens: page.tokens
                variant: "secondary"
                compact: true
                iconName: "plus"
                text: qsTr("Add files")
                enabled: !page.running
                onClicked: addFilesDialog.open()
            }

            AppButton {
                tokens: page.tokens
                variant: page.running ? "danger" : "primary"
                compact: true
                iconName: page.running ? "stop" : "wrench"
                text: page.running ? qsTr("Stop") : qsTr("Repair files")
                enabled: page.running || (page.queuedFiles.length > 0 && page.outputDir.length > 0)
                onClicked: {
                    if (page.running) {
                        page.scan.tools.stopMediaRepairBatch()
                    } else {
                        page.selectedIndex = -1
                        page.scan.tools.startMediaRepairBatch(page.queuedFiles, page.referencePath, page.outputDir)
                    }
                }
            }
        }

        Column {
            id: headerCol
            anchors.left: parent.left
            anchors.right: headerActions.left
            anchors.rightMargin: 16
            spacing: 4

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.title
                font.weight: Font.DemiBold
                font.letterSpacing: -0.3
                color: page.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Media repair")
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textSecondary
                textFormat: Text.PlainText
                text: qsTr("Repair unplayable videos, damaged photos, camera RAW files, and audio clips. Originals are never modified.")
            }
        }
    }

    Rectangle {
        id: headerRule
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: headerBar.bottom
        anchors.topMargin: 16
        height: 1
        color: page.tokens.borderSubtle
    }

    // Two-column studio workspace
    Item {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: headerRule.bottom
        anchors.bottom: parent.bottom
        anchors.leftMargin: Theme.spacing.pageX
        anchors.rightMargin: Theme.spacing.pageX
        anchors.topMargin: 18
        anchors.bottomMargin: 20

        readonly property int rightPaneW: Math.min(400, Math.max(290, Math.round(width * 0.37)))

        // Left pane: queue + reference sample + output folder
        Column {
            id: leftPane
            anchors.left: parent.left
            anchors.right: rightPane.left
            anchors.rightMargin: 20
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            spacing: 14

            // Settings strip (reference + output folder)
            Rectangle {
                width: parent.width
                height: settingsCol.implicitHeight + 24
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.borderSubtle

                Column {
                    id: settingsCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 12
                    spacing: 10

                    // Row 1: Output folder
                    Row {
                        width: parent.width
                        spacing: 10

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "folder"
                            size: 16
                            color: page.outputDir.length > 0 ? page.tokens.accent : page.tokens.textMuted
                        }

                        Column {
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(80, parent.width - outChooseBtn.implicitWidth - 36)
                            spacing: 1

                            Text {
                                width: parent.width
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Output folder for repaired copies")
                            }

                            Text {
                                width: parent.width
                                elide: Text.ElideMiddle
                                font.pixelSize: Theme.fontSize.caption
                                color: page.outputDir.length > 0 ? page.tokens.textSecondary : page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: page.outputDir.length > 0 ? page.outputDir : qsTr("Choose a destination folder before starting")
                            }
                        }

                        AppButton {
                            id: outChooseBtn
                            anchors.verticalCenter: parent.verticalCenter
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: qsTr("Choose…")
                            enabled: !page.running
                            onClicked: outFolderDialog.open()
                        }
                    }

                    Rectangle { width: parent.width; height: 1; color: page.tokens.borderSubtle }

                    // Row 2: Optional healthy camera sample
                    Row {
                        width: parent.width
                        spacing: 10

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "video"
                            size: 16
                            color: page.referencePath.length > 0 ? page.tokens.accent : page.tokens.textMuted
                        }

                        Column {
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(80, parent.width - refButtons.implicitWidth - 36)
                            spacing: 1

                            Text {
                                width: parent.width
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: qsTr("Healthy camera sample (optional)")
                            }

                            Text {
                                width: parent.width
                                elide: Text.ElideMiddle
                                font.pixelSize: Theme.fontSize.caption
                                color: page.referencePath.length > 0 ? page.tokens.textSecondary : page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: page.referencePath.length > 0
                                      ? page.fileBaseName(page.referencePath)
                                      : qsTr("Optional working video or photo from the same camera for severe header damage")
                            }
                        }

                        Row {
                            id: refButtons
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: 6

                            AppButton {
                                visible: page.referencePath.length > 0
                                tokens: page.tokens
                                variant: "ghost"
                                compact: true
                                text: qsTr("Clear")
                                enabled: !page.running
                                onClicked: page.referencePath = ""
                            }

                            AppButton {
                                tokens: page.tokens
                                variant: "secondary"
                                compact: true
                                text: qsTr("Select…")
                                enabled: !page.running
                                onClicked: refFileDialog.open()
                            }
                        }
                    }
                }
            }

            // Active batch progress bar
            Column {
                visible: page.running || (page.batchTotal > 0 && page.batchDone > 0)
                width: parent.width
                spacing: 6

                Item {
                    width: parent.width
                    height: 18

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: Font.Medium
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: page.running
                              ? qsTr("Repairing %1 of %2 files…").arg(page.batchDone).arg(page.batchTotal)
                              : qsTr("Processed %1 of %2 files").arg(page.batchDone).arg(page.batchTotal)
                    }

                    Text {
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.batchTotal > 0 ? Math.round((page.batchDone * 100) / page.batchTotal) + "%" : "0%"
                    }
                }

                AppProgress {
                    width: parent.width
                    tokens: page.tokens
                    value: page.batchTotal > 0 ? (page.batchDone / page.batchTotal) : 0
                }
            }

            // File queue container with Drag & Drop
            Rectangle {
                id: queueCard
                width: parent.width
                height: Math.max(180, parent.height - y)
                radius: Theme.radius.card
                color: queueDrop.containsDrag ? page.tokens.accentSoft : page.tokens.surface
                border.width: 1
                border.color: queueDrop.containsDrag ? page.tokens.accent : page.tokens.borderSubtle
                clip: true

                DropArea {
                    id: queueDrop
                    anchors.fill: parent
                    enabled: !page.running
                    onDropped: function(drop) {
                        if (drop.hasUrls) {
                            page.addUrls(drop.urls)
                        }
                    }
                }

                // Queue Header Bar
                Item {
                    id: queueHeader
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    height: 36

                    Text {
                        anchors.left: parent.left
                        anchors.leftMargin: 14
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: Font.DemiBold
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: page.queuedFiles.length > 0
                              ? qsTr("Repair queue (%1)").arg(page.queuedFiles.length)
                              : qsTr("Repair queue")
                    }

                    AppButton {
                        visible: page.queuedFiles.length > 0 && !page.running
                        anchors.right: parent.right
                        anchors.rightMargin: 8
                        anchors.verticalCenter: parent.verticalCenter
                        tokens: page.tokens
                        variant: "ghost"
                        compact: true
                        text: qsTr("Clear all")
                        onClicked: {
                            page.queuedFiles = []
                            page.selectedIndex = -1
                            page.scan.tools.clearMediaRepairBatch()
                        }
                    }

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        height: 1
                        color: page.tokens.borderSubtle
                    }
                }

                // Empty Drop Zone
                Column {
                    visible: page.queuedFiles.length === 0
                    anchors.centerIn: parent
                    anchors.verticalCenterOffset: 14
                    width: Math.min(parent.width - 48, 380)
                    spacing: 8

                    AppIcon {
                        anchors.horizontalCenter: parent.horizontalCenter
                        name: "wrench"
                        size: 26
                        color: page.tokens.textMuted
                    }

                    Text {
                        width: parent.width
                        horizontalAlignment: Text.AlignHCenter
                        font.pixelSize: Theme.fontSize.heading
                        font.weight: Font.DemiBold
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Drop damaged media files here")
                    }

                    Text {
                        width: parent.width
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Supports 4K/8K MP4, MOV, AVCHD/TS, AVI, MKV/WebM, JPEG, PNG, WebP, HEIC/AVIF, TIFF/RAW, Canon CR3, WAV, FLAC, and MP3.")
                    }

                    Item { width: 1; height: 4 }

                    AppButton {
                        anchors.horizontalCenter: parent.horizontalCenter
                        tokens: page.tokens
                        variant: "secondary"
                        compact: true
                        iconName: "plus"
                        text: qsTr("Browse files")
                        onClicked: addFilesDialog.open()
                    }
                }

                // Queued files list
                ListView {
                    visible: page.queuedFiles.length > 0
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: queueHeader.bottom
                    anchors.bottom: parent.bottom
                    clip: true
                    model: page.queuedFiles

                    delegate: Item {
                        id: qRow
                        required property int index
                        required property string modelData
                        readonly property var res: page.resultForInput(modelData)
                        readonly property bool isSel: res !== null && page.selectedResult !== null &&
                                                      page.selectedResult.inputPath === modelData

                        width: ListView.view.width
                        height: 54

                        Rectangle {
                            anchors.fill: parent
                            color: qRow.isSel ? page.tokens.surfaceActive
                                 : qHover.hovered ? page.tokens.surfaceHover : "transparent"
                        }

                        Row {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 10
                            spacing: 10

                            AppIcon {
                                anchors.verticalCenter: parent.verticalCenter
                                name: qRow.res && qRow.res.isImage ? "image" : "file"
                                size: 16
                                color: qRow.res && qRow.res.status === "repaired" ? page.tokens.success : page.tokens.textMuted
                            }

                            Column {
                                anchors.verticalCenter: parent.verticalCenter
                                width: Math.max(80, parent.width - statusBox.implicitWidth - removeBtn.width - 42)
                                spacing: 2

                                Text {
                                    width: parent.width
                                    elide: Text.ElideMiddle
                                    font.pixelSize: Theme.fontSize.body
                                    font.weight: Font.Medium
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: page.fileBaseName(qRow.modelData)
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: Theme.fontSize.caption
                                    color: qRow.res && qRow.res.status === "failed" ? page.tokens.danger : page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qRow.res ? qRow.res.summary : qRow.modelData
                                }
                            }

                            StatusBadge {
                                id: statusBox
                                anchors.verticalCenter: parent.verticalCenter
                                tokens: page.tokens
                                tone: page.statusTone(qRow.res ? qRow.res.status : "")
                                text: page.statusLabel(qRow.res ? qRow.res.status : "")
                            }

                            Item {
                                id: removeBtn
                                width: 26
                                height: 26
                                anchors.verticalCenter: parent.verticalCenter
                                visible: !page.running

                                AppIcon {
                                    anchors.centerIn: parent
                                    name: "x"
                                    size: 13
                                    color: remHover.hovered ? page.tokens.text : page.tokens.textMuted
                                }
                                HoverHandler { id: remHover; cursorShape: Qt.PointingHandCursor }
                                TapHandler { onTapped: page.removeQueued(qRow.index) }
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: page.tokens.borderSubtle
                        }

                        HoverHandler {
                            id: qHover
                            cursorShape: qRow.res ? Qt.PointingHandCursor : Qt.ArrowCursor
                        }
                        TapHandler {
                            enabled: qRow.res !== null
                            onTapped: page.selectResultByInput(qRow.modelData)
                        }
                    }
                }
            }
        }

        // Right pane: inspection report + repaired photo live preview
        Rectangle {
            id: rightPane
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            width: parent.rightPaneW
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.borderSubtle
            clip: true

            // Empty state before any result is selected
            Column {
                visible: page.selectedResult === null
                anchors.centerIn: parent
                width: parent.width - 40
                spacing: 8

                AppIcon {
                    anchors.horizontalCenter: parent.horizontalCenter
                    name: "eye"
                    size: 24
                    color: page.tokens.textMuted
                }

                Text {
                    width: parent.width
                    horizontalAlignment: Text.AlignHCenter
                    font.pixelSize: Theme.fontSize.heading
                    font.weight: Font.DemiBold
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Repair report & preview")
                }

                Text {
                    width: parent.width
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("Select a processed file from the queue to inspect its repair details, open the repaired copy, or preview recovered images.")
                }
            }

            Flickable {
                visible: page.selectedResult !== null
                anchors.fill: parent
                anchors.margins: 16
                contentHeight: detailCol.implicitHeight
                clip: true

                Column {
                    id: detailCol
                    width: parent.width
                    spacing: 12

                    Row {
                        width: parent.width
                        spacing: 8

                        Text {
                            width: Math.max(60, parent.width - detailBadge.implicitWidth - 8)
                            elide: Text.ElideMiddle
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.weight: Font.DemiBold
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: page.selectedResult ? page.selectedResult.fileName : ""
                        }

                        StatusBadge {
                            id: detailBadge
                            anchors.verticalCenter: parent.verticalCenter
                            tokens: page.tokens
                            tone: page.statusTone(page.selectedResult ? page.selectedResult.status : "")
                            text: page.statusLabel(page.selectedResult ? page.selectedResult.status : "")
                        }
                    }

                    // Live image preview for repaired images
                    Rectangle {
                        visible: page.selectedResult !== null && page.selectedResult.isImage &&
                                 page.selectedResult.previewUrl.length > 0
                        width: parent.width
                        height: 210
                        radius: Theme.radius.control
                        color: page.tokens.placeholder
                        border.width: 1
                        border.color: page.tokens.borderSubtle
                        clip: true

                        Image {
                            anchors.fill: parent
                            anchors.margins: 6
                            fillMode: Image.PreserveAspectFit
                            asynchronous: true
                            cache: false
                            source: (page.selectedResult && page.selectedResult.isImage)
                                    ? page.selectedResult.previewUrl : ""
                        }
                    }

                    // Summary box
                    Rectangle {
                        width: parent.width
                        height: sumText.implicitHeight + 20
                        radius: Theme.radius.control
                        color: page.tokens.surfaceRaised
                        border.width: 1
                        border.color: page.tokens.borderSubtle

                        Text {
                            id: sumText
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: 10
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.selectedResult && page.selectedResult.status === "failed"
                                   ? page.tokens.danger : page.tokens.text
                            textFormat: Text.PlainText
                            text: page.selectedResult ? page.selectedResult.summary : ""
                        }
                    }

                    // Metrics grid
                    Column {
                        width: parent.width
                        spacing: 6

                        Item {
                            width: parent.width
                            height: 20

                            Text {
                                anchors.left: parent.left
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Original size")
                            }

                            Text {
                                anchors.right: parent.right
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: Font.Medium
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: page.selectedResult ? Format.bytes(page.selectedResult.inputBytes || 0) : "—"
                            }
                        }

                        Item {
                            visible: page.selectedResult !== null && (page.selectedResult.outputBytes || 0) > 0
                            width: parent.width
                            height: 20

                            Text {
                                anchors.left: parent.left
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Repaired size")
                            }

                            Text {
                                anchors.right: parent.right
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: Font.Medium
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: page.selectedResult ? Format.bytes(page.selectedResult.outputBytes || 0) : "—"
                            }
                        }

                        Text {
                            visible: page.selectedResult !== null && page.selectedResult.outputPath.length > 0
                            width: parent.width
                            wrapMode: Text.WrapAnywhere
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.selectedResult ? page.selectedResult.outputPath : ""
                        }
                    }

                    // Open / Reveal actions
                    Row {
                        visible: page.selectedResult !== null && page.selectedResult.outputPath.length > 0
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            iconName: "play"
                            text: qsTr("Open file")
                            onClicked: page.scan.tools.openMediaPath(page.selectedResult.outputPath)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Show folder")
                            onClicked: page.scan.tools.revealMediaPath(page.selectedResult.outputPath)
                        }
                    }
                }
            }
        }
    }
}
