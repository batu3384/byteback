import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

// Expert view. Unlike the consumer pages, this one may use technical terms.
Item {
    id: page
    required property var scan
    property var row: ({})
    property var drives: null
    property string sourceOverride: ""
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property string effectiveSource: page.sourceOverride.length > 0 ? page.sourceOverride : (page.scan.sourceId || "")
    readonly property bool hasSelection: !!(page.row && page.row.fileId !== undefined)
    property bool rawMode: !hasSelection
    property int hexPageSize: 512
    property var currentOffset: 0
    property string hexTemplate: ""
    property string detectedTemplateName: page.parseTemplateName()
    property string selectedFieldName: ""
    property string selectedFieldValue: ""
    property var hexTemplateFields: page.parseTemplateJson()
    property int inspectorTab: 0 // 0 = Structure, 1 = Data Interpreter
    property var driveOptions: []

    function findSourceOptionIndex() {
        var cur = page.effectiveSource
        if (cur.length === 0) return -1
        for (var i = 0; i < page.driveOptions.length; ++i) {
            if (page.driveOptions[i].driveId === cur) return i
        }
        return -1
    }

    function rebuildDriveOptions() {
        var list = []
        if (typeof driveMirror !== "undefined" && driveMirror) {
            for (var i = 0; i < driveMirror.count; ++i) {
                var it = driveMirror.itemAt(i)
                if (it && it.rowDriveId.length > 0) {
                    var display = it.rowLabel.length > 0 ? it.rowLabel : it.rowDriveId
                    if (it.rowVolumes.length > 0) {
                        display += " (" + it.rowVolumes + ")"
                    }
                    if (it.rowSizeBytes > 0) {
                        display += " · " + Format.formatSize(it.rowSizeBytes)
                    }
                    list.push({
                        driveId: it.rowDriveId,
                        label: it.rowLabel.length > 0 ? it.rowLabel : it.rowDriveId,
                        display: display
                    })
                }
            }
        }
        var cur = page.effectiveSource
        if (cur.length > 0) {
            var found = false
            for (var j = 0; j < list.length; ++j) {
                if (list[j].driveId === cur) {
                    found = true
                    break
                }
            }
            if (!found) {
                var parts = cur.replace(/\\/g, "/").split("/")
                var shortName = parts[parts.length - 1] || cur
                list.unshift({
                    driveId: cur,
                    label: shortName,
                    display: shortName
                })
            }
        }
        page.driveOptions = list
        if (typeof rawSourceCombo !== "undefined" && rawSourceCombo) {
            rawSourceCombo.currentIndex = page.findSourceOptionIndex()
        }
    }

    function selectRawSource(src, label) {
        var trimmed = (src || "").trim()
        if (trimmed.length === 0) return
        page.sourceOverride = trimmed
        if (page.scan && page.scan.state === ScanController.Idle && page.scan.setSourceSelection) {
            page.scan.setSourceSelection(trimmed, label || "")
        }
        page.rawMode = true
        page.selectedFieldName = ""
        page.selectedFieldValue = ""
        page.rebuildDriveOptions()
        page.loadHexAt(0)
    }

    function formatByteOffset(off) {
        var n = Math.max(0, Math.floor(Number(off) || 0))
        var hex = n.toString(16).toUpperCase()
        if (hex.length < 2) hex = "0" + hex
        return "0x" + hex
    }

    function stepCursorOffset(delta) {
        if (!page.scan || page.scan.hexBytesRead <= 0 || !page.scan.inspectHexByte) return
        var maxOff = Math.max(0, page.scan.hexBytesRead - 1)
        var cur = Number(page.scan.hexCursorOffset) || 0
        var next = Math.max(0, Math.min(maxOff, cur + delta))
        page.scan.inspectHexByte(next)
        page.selectFieldBytes(next, 1)
    }

    function redecodeTemplate() {
        if (page.scan && page.scan.decodeHexTemplateAsync) {
            page.scan.decodeHexTemplateAsync(page.hexTemplate, page.currentOffset)
        }
    }

    function loadHexAt(off) {
        var target = Math.max(0, Math.floor(off))
        page.currentOffset = target
        offsetInput.text = "0x" + target.toString(16)
        if (page.rawMode) {
            if (page.effectiveSource.length === 0) return
            page.scan.loadHexPageAsync(0, target, page.hexPageSize, true, page.effectiveSource)
        } else if (page.hasSelection) {
            page.scan.loadHexPageAsync(page.row.fileId, target, page.hexPageSize, false)
        }
        page.redecodeTemplate()
    }

    onEffectiveSourceChanged: page.rebuildDriveOptions()

    function parseTemplateName() {
        var raw = page.scan.hexTemplateJson
        if (!raw || raw.length === 0) return ""
        try {
            var obj = JSON.parse(raw)
            return obj.template || ""
        } catch (e) {
            return ""
        }
    }

    function parseTemplateJson() {
        var raw = page.scan.hexTemplateJson
        if (!raw || raw.length === 0) return []
        try {
            var obj = JSON.parse(raw)
            return obj.fields || []
        } catch (e) {
            return []
        }
    }

    // TextEdit character span covering [fo, fo+len) buffer-relative bytes in the dump.
    function selectFieldBytes(fo, len) {
        var idx = Math.floor(fo)
        if (idx < 0 || idx >= page.scan.hexBytesRead || len <= 0) return
        var nl = dumpText.text.indexOf("\n")
        var lineLen = nl > 0 ? (nl + 1) : 78
        var startRow = Math.floor(idx / 16)
        var startCol = idx % 16
        var endIdx = Math.min(page.scan.hexBytesRead - 1, idx + Math.max(1, Math.floor(len)) - 1)
        var endRow = Math.floor(endIdx / 16)
        var endCol = endIdx % 16
        var start = startRow * lineLen + 10 + startCol * 3 + (startCol >= 8 ? 1 : 0)
        var endPos = endRow * lineLen + 10 + endCol * 3 + (endCol >= 8 ? 1 : 0) + 2
        dumpText.select(Math.min(dumpText.length, start), Math.min(dumpText.length, endPos))
    }

    function parseOffset(raw) {
        var s = (raw || "").trim()
        if (s.length === 0) return NaN
        var radix = (s.indexOf("0x") === 0 || s.indexOf("0X") === 0) ? 16 : 10
        return parseInt(s, radix)
    }

    Component.onCompleted: {
        page.rebuildDriveOptions()
        if (page.hasSelection || page.effectiveSource.length > 0) {
            page.loadHexAt(0)
        }
    }

    // Hidden mirror translating DrivesModel roles into plain JS objects for AppCombo.
    Item {
        visible: false
        width: 0
        height: 0

        Repeater {
            id: driveMirror
            model: page.drives || null
            onItemAdded: Qt.callLater(page.rebuildDriveOptions)
            onItemRemoved: Qt.callLater(page.rebuildDriveOptions)
            onCountChanged: Qt.callLater(page.rebuildDriveOptions)
            delegate: Item {
                readonly property var srcObj: (typeof modelData !== "undefined" && modelData && typeof modelData === "object") ? modelData : model
                readonly property string rowDriveId: srcObj && srcObj.driveId !== undefined ? String(srcObj.driveId) : ""
                readonly property string rowLabel: srcObj && srcObj.label !== undefined ? String(srcObj.label) : ""
                readonly property real rowSizeBytes: srcObj && srcObj.sizeBytes !== undefined ? Number(srcObj.sizeBytes) : 0
                readonly property string rowVolumes: srcObj && srcObj.mountedVolumes !== undefined ? String(srcObj.mountedVolumes) : ""
            }
        }
    }

    Connections {
        target: page.drives
        function onEnumerationCompleteChanged() {
            Qt.callLater(page.rebuildDriveOptions)
        }
    }

    Connections {
        target: page.scan
        function onHexChanged() {
            if (typeof cursorOffsetField !== "undefined" && cursorOffsetField && !cursorOffsetField.activeFocus) {
                cursorOffsetField.text = page.formatByteOffset(page.scan.hexCursorOffset)
            }
        }
    }

    FileDialog {
        id: rawImageDialog
        title: qsTr("Open disk image for raw hex inspection")
        nameFilters: page.scan.imageNameFilters ? page.scan.imageNameFilters() : [qsTr("All files (*)")]
        onAccepted: {
            var local = page.scan.localPath(selectedFile)
            if (local.length > 0) {
                var parts = local.replace(/\\/g, "/").split("/")
                var label = parts[parts.length - 1] || local
                page.selectRawSource(local, label)
            }
        }
    }

    FolderDialog {
        id: exportDialog
        title: qsTr("Choose where to save the CSV file")
        onAccepted: {
            var folder = page.scan.localPath(selectedFolder)
            if (folder.length > 0) {
                page.scan.exportResultsCsvAsync(folder)
            }
        }
    }

    FileDialog {
        id: hexUndoSaveDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save hex patch undo backup as")
        nameFilters: [qsTr("Byteback Hex Undo (*.hxundo)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.effectiveSource.length > 0 && page.scan.tools) {
                page.scan.tools.applySectorPatch(page.effectiveSource, page.currentOffset,
                                                 patchHexInput.text, p)
            }
        }
    }

    FileDialog {
        id: fieldUndoSaveDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save template field patch undo backup as")
        nameFilters: [qsTr("Byteback Hex Undo (*.hxundo)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            var tpl = page.hexTemplate.length > 0 ? page.hexTemplate : page.detectedTemplateName
            if (p.length > 0 && page.effectiveSource.length > 0 && tpl.length > 0 && page.selectedFieldName.length > 0 && page.scan.tools) {
                page.scan.tools.patchHexTemplateField(page.effectiveSource, page.currentOffset,
                                                      tpl, page.selectedFieldName,
                                                      fieldValueEdit.text, p)
            }
        }
    }

    FileDialog {
        id: hexUndoOpenDialog
        title: qsTr("Choose hex patch undo backup to restore")
        nameFilters: [qsTr("Byteback Hex Undo (*.hxundo)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.effectiveSource.length > 0 && page.scan.tools) {
                page.scan.tools.restoreSectorPatchUndo(page.effectiveSource, p)
            }
        }
    }

    Connections {
        target: page.scan && page.scan.tools ? page.scan.tools : null
        function onHexPatchChanged() {
            if (!page.scan.tools.hexPatchBusy &&
                page.scan.tools.hexPatchError.length === 0 &&
                page.scan.tools.hexPatchStatus.length > 0) {
                page.loadHexAt(page.currentOffset)
            }
        }
    }

    Popup {
        id: hexPatchConfirmPopup
        modal: true
        anchors.centerIn: Overlay.overlay
        width: Math.min(460, page.width - 48)
        padding: 20
        background: Rectangle {
            radius: Theme.radius.panel
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.dangerBorder
        }
        contentItem: Column {
            spacing: 12

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: qsTr("Confirm raw sector hex patch")
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.textSecondary
                textFormat: Text.PlainText
                text: qsTr("This writes raw bytes at offset 0x%1 on '%2'. Byteback saves a CRC-32-verified undo backup (.hxundo) first and refuses the active Windows system disk. Continue?")
                      .arg(page.currentOffset.toString(16))
                      .arg(page.effectiveSource)
            }

            Row {
                anchors.right: parent.right
                spacing: 8

                AppButton {
                    tokens: page.tokens
                    variant: "secondary"
                    compact: true
                    text: qsTr("Cancel")
                    onClicked: hexPatchConfirmPopup.close()
                }

                AppButton {
                    tokens: page.tokens
                    variant: "danger"
                    compact: true
                    text: qsTr("Save undo & patch")
                    onClicked: {
                        hexPatchConfirmPopup.close()
                        hexUndoSaveDialog.open()
                    }
                }
            }
        }
    }

    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: 12

        Row {
            width: parent.width
            spacing: 12

            Column {
                width: Math.max(160, parent.width - modeSwitchRow.width - 12)
                spacing: 3

                Text {
                    width: parent.width
                    font.pixelSize: 22
                    font.weight: Font.DemiBold
                    font.letterSpacing: -0.3
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Expert hex inspector")
                }

                Text {
                    width: parent.width
                    elide: Text.ElideMiddle
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: page.rawMode
                          ? qsTr("Raw source: %1").arg(page.effectiveSource || qsTr("No active source"))
                          : (page.hasSelection ? page.row.path : qsTr("Select a file in the results to inspect its bytes."))
                }
            }

            Row {
                id: modeSwitchRow
                anchors.verticalCenter: parent.verticalCenter
                spacing: 6

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: !page.rawMode ? "pill" : "secondary"
                    checked: !page.rawMode
                    iconName: "file"
                    text: qsTr("Selected file")
                    enabled: page.hasSelection && !page.scan.hexLoading
                    onClicked: {
                        page.rawMode = false
                        page.loadHexAt(0)
                    }
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: page.rawMode ? "pill" : "secondary"
                    checked: page.rawMode
                    iconName: "drive"
                    text: qsTr("Raw source")
                    enabled: !page.scan.hexLoading
                    onClicked: {
                        page.rawMode = true
                        if (page.effectiveSource.length > 0) {
                            page.loadHexAt(0)
                        }
                    }
                }
            }
        }

        // Compact Raw Source Picker (pre-scan direct drive or disk image inspection)
        Rectangle {
            visible: page.rawMode
            width: parent.width
            height: rawSourceFlow.implicitHeight + 16
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Flow {
                id: rawSourceFlow
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 8
                spacing: 8

                Text {
                    height: 30
                    verticalAlignment: Text.AlignVCenter
                    font.pixelSize: Theme.fontSize.caption
                    font.weight: Font.Medium
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("Source:")
                }

                AppCombo {
                    id: rawSourceCombo
                    tokens: page.tokens
                    compact: true
                    width: Math.min(360, Math.max(180, parent.width - openRawImageBtn.implicitWidth - 76))
                    model: page.driveOptions
                    textRole: "display"
                    displayText: currentIndex >= 0 ? currentText : qsTr("Select a drive…")
                    enabled: !page.scan.hexLoading && page.driveOptions.length > 0
                    Accessible.name: qsTr("Raw source drive selector")
                    onModelChanged: currentIndex = page.findSourceOptionIndex()
                    onActivated: function(idx) {
                        var opt = page.driveOptions[idx]
                        if (opt && opt.driveId) {
                            page.selectRawSource(opt.driveId, opt.label)
                        }
                    }
                }

                AppButton {
                    id: openRawImageBtn
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "disc"
                    text: qsTr("Open image…")
                    enabled: !page.scan.hexLoading
                    onClicked: rawImageDialog.open()
                }
            }
        }

        // Navigation & Entropy Toolbar Card
        Rectangle {
            width: parent.width
            height: navFlow.implicitHeight + 20
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Flow {
                id: navFlow
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 10
                spacing: 8

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "chevronLeft"
                    text: qsTr("Prev")
                    enabled: !page.scan.hexLoading && page.currentOffset > 0
                    onClicked: page.loadHexAt(page.currentOffset - page.hexPageSize)
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "chevronRight"
                    text: qsTr("Next")
                    enabled: !page.scan.hexLoading && page.scan.hexBytesRead >= page.hexPageSize
                    onClicked: page.loadHexAt(page.currentOffset + page.hexPageSize)
                }

                AppCombo {
                    id: pageSizeBox
                    tokens: page.tokens
                    compact: true
                    width: 96
                    model: ["512 B", "1 KiB", "4 KiB"]
                    Accessible.name: qsTr("Hex page size")
                    onActivated: function(idx) {
                        page.hexPageSize = idx === 2 ? 4096 : (idx === 1 ? 1024 : 512)
                        page.loadHexAt(page.currentOffset)
                    }
                }

                AppField {
                    id: offsetInput
                    tokens: page.tokens
                    width: 130
                    height: 32
                    placeholderText: qsTr("0x0")
                    Accessible.name: qsTr("Hex byte offset")
                    onAccepted: {
                        var parsed = page.parseOffset(text)
                        if (!isNaN(parsed) && parsed >= 0) page.loadHexAt(parsed)
                    }
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "primary"
                    text: qsTr("Jump")
                    enabled: !page.scan.hexLoading && (page.rawMode ? page.effectiveSource.length > 0 : page.hasSelection)
                    onClicked: {
                        var parsed = page.parseOffset(offsetInput.text)
                        if (!isNaN(parsed) && parsed >= 0) page.loadHexAt(parsed)
                    }
                }

                // Shannon Entropy Meter
                Row {
                    height: 32
                    spacing: 8

                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Entropy: %1 / 8.00 (%2 B)")
                              .arg(page.scan.hexEntropy.toFixed(2))
                              .arg(page.scan.hexBytesRead)
                    }

                    AppProgress {
                        anchors.verticalCenter: parent.verticalCenter
                        width: 84
                        barHeight: 7
                        tokens: page.tokens
                        from: 0; to: 8.0
                        value: page.scan.hexEntropy
                        fillColor: page.scan.hexEntropy >= 7.2 ? page.tokens.warning : page.tokens.accent
                    }

                    BusyIndicator {
                        anchors.verticalCenter: parent.verticalCenter
                        width: 20
                        height: 20
                        running: page.scan.hexLoading
                        visible: running
                    }
                }
            }
        }

        // Source Hex / ASCII Search Bar
        Row {
            width: parent.width
            spacing: 8

            AppField {
                id: hexQueryInput
                tokens: page.tokens
                iconName: "search"
                width: Math.max(160, parent.width - hexTypeBox.width - hexSearchBtn.width - 16)
                placeholderText: hexTypeBox.checked
                                 ? qsTr("Search raw source hex pattern (e.g. 50 4B 03 04)")
                                 : qsTr("Search raw source ASCII text")
                Accessible.name: qsTr("Raw source search pattern")
                onAccepted: {
                    if (text.trim().length > 0 && !page.scan.hexLoading && page.effectiveSource.length > 0) {
                        page.scan.searchSourceHexAsync(text, hexTypeBox.checked, page.effectiveSource)
                    }
                }
            }

            AppCheck {
                id: hexTypeBox
                tokens: page.tokens
                anchors.verticalCenter: parent.verticalCenter
                checked: true
                text: qsTr("Hex bytes")
            }

            AppButton {
                id: hexSearchBtn
                tokens: page.tokens
                variant: "secondary"
                iconName: "search"
                text: qsTr("Search source")
                enabled: !page.scan.hexLoading && hexQueryInput.text.trim().length > 0 && page.effectiveSource.length > 0
                onClicked: page.scan.searchSourceHexAsync(hexQueryInput.text, hexTypeBox.checked, page.effectiveSource)
            }
        }

        // Search Hits Chips
        Flow {
            width: parent.width
            visible: page.scan.hexSearchHits.length > 0
            spacing: 6

            Text {
                height: 30
                verticalAlignment: Text.AlignVCenter
                font.pixelSize: Theme.fontSize.caption
                font.bold: true
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("%1 match(es):").arg(page.scan.hexSearchHits.length)
            }

            Repeater {
                model: page.scan.hexSearchHits.slice(0, 16)
                delegate: AppButton {
                    required property var modelData
                    tokens: page.tokens
                    compact: true
                    variant: "pill"
                    text: "0x" + Number(modelData).toString(16)
                    onClicked: {
                        page.rawMode = true
                        page.loadHexAt(Number(modelData))
                    }
                }
            }
        }

        Text {
            width: parent.width
            visible: page.scan.hexError.length > 0
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: page.tokens.danger
            textFormat: Text.PlainText
            text: page.scan.hexError
        }
    }

    // Hex Dump Viewport
    Rectangle {
        id: dumpFrame
        anchors.left: parent.left
        anchors.right: inspectorPanel.left
        anchors.top: heading.bottom
        anchors.bottom: actions.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: 6
        anchors.topMargin: 10
        anchors.bottomMargin: 10
        radius: Theme.radius.panel
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        Flickable {
            id: dumpFlick
            anchors.fill: parent
            anchors.margins: 14
            contentWidth: dumpText.width
            contentHeight: dumpText.height
            clip: true
            ScrollBar.vertical: ScrollBar {}
            ScrollBar.horizontal: ScrollBar {}

            TextEdit {
                id: dumpText
                width: Math.max(dumpFlick.width, implicitWidth)
                readOnly: true
                selectByMouse: true
                font.family: "Consolas"
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.text
                textFormat: TextEdit.PlainText
                text: page.scan.hexDumpText.length > 0 ? page.scan.hexDumpText : qsTr("No bytes to show.")
            }
        }
    }

    // Structure & Live Data Interpreter Inspector
    Rectangle {
        id: inspectorPanel
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: actions.top
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 10
        anchors.bottomMargin: 10
        width: Math.min(340, Math.max(270, Math.floor(page.width * 0.28)))
        radius: Theme.radius.panel
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        Item {
            anchors.fill: parent
            anchors.margins: 12

            // 2-Tab Switch: Structure vs Data Interpreter
            Rectangle {
                id: inspectorTabBar
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                height: 32
                radius: Theme.radius.control
                color: page.tokens.surfaceElevated
                border.width: 1
                border.color: page.tokens.borderSubtle

                Row {
                    anchors.fill: parent
                    anchors.margins: 3
                    spacing: 3

                    Rectangle {
                        width: (parent.width - 3) / 2
                        height: parent.height
                        radius: 5
                        color: page.inspectorTab === 0 ? page.tokens.surface : (structTabHover.hovered ? page.tokens.surfaceHover : "transparent")
                        border.width: page.inspectorTab === 0 ? 1 : 0
                        border.color: page.tokens.border

                        Text {
                            anchors.centerIn: parent
                            font.pixelSize: Theme.fontSize.caption
                            font.weight: page.inspectorTab === 0 ? Font.DemiBold : Font.Medium
                            color: page.inspectorTab === 0 ? page.tokens.text : page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Structure")
                        }

                        HoverHandler {
                            id: structTabHover
                            cursorShape: Qt.PointingHandCursor
                        }
                        TapHandler {
                            onTapped: page.inspectorTab = 0
                        }
                    }

                    Rectangle {
                        width: (parent.width - 3) / 2
                        height: parent.height
                        radius: 5
                        color: page.inspectorTab === 1 ? page.tokens.surface : (interpTabHover.hovered ? page.tokens.surfaceHover : "transparent")
                        border.width: page.inspectorTab === 1 ? 1 : 0
                        border.color: page.tokens.border

                        Text {
                            anchors.centerIn: parent
                            font.pixelSize: Theme.fontSize.caption
                            font.weight: page.inspectorTab === 1 ? Font.DemiBold : Font.Medium
                            color: page.inspectorTab === 1 ? page.tokens.text : page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Data Interpreter")
                        }

                        HoverHandler {
                            id: interpTabHover
                            cursorShape: Qt.PointingHandCursor
                        }
                        TapHandler {
                            onTapped: page.inspectorTab = 1
                        }
                    }
                }
            }

            // Tab 0: Structure Template Decoder
            Item {
                visible: page.inspectorTab === 0
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: inspectorTabBar.bottom
                anchors.bottom: parent.bottom
                anchors.topMargin: 8

                Column {
                    id: structHeaderCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    spacing: 8

                    AppCombo {
                        id: templateBox
                        tokens: page.tokens
                        compact: true
                        width: parent.width
                        model: [
                            "Auto-detect", "MBR", "GPT", "NTFS Boot", "MFT Record",
                            "FAT32 BPB", "exFAT Boot", "ext4 Superblock", "F2FS Superblock", "XFS Superblock",
                            "Btrfs Superblock", "APFS Container", "ReFS Boot", "ZFS Uberblock",
                            "UFS1/2 Superblock", "VMFS VolInfo", "HFS+ Header", "Storage Spaces SDB",
                            "Windows LDM", "BitLocker FVE", "LUKS", "PE Executable", "ELF"
                        ]
                        property var values: [
                            "", "mbr", "gpt", "ntfs_boot", "mft_record",
                            "fat32_bpb", "exfat_boot", "ext4_superblock", "f2fs_superblock", "xfs_superblock",
                            "btrfs_superblock", "apfs_nxsb", "refs_boot", "zfs_uberblock",
                            "ufs_superblock", "vmfs_volinfo", "hfsplus_header", "storage_spaces_sdb",
                            "ldm_privhead", "bitlocker_fve", "luks", "pe", "elf"
                        ]
                        Accessible.name: qsTr("Structure template")
                        onActivated: function(idx) {
                            page.hexTemplate = templateBox.values[idx]
                            page.redecodeTemplate()
                        }
                    }

                    BusyIndicator {
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: 22
                        height: 22
                        running: page.scan.hexTemplateLoading
                        visible: running
                    }

                    Text {
                        width: parent.width
                        visible: !page.scan.hexTemplateLoading && page.hexTemplateFields.length === 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("No structure recognized at this offset.")
                    }

                    // Inline template field editor (raw source mode, auto-updates GPT CRC-32)
                    Column {
                        width: parent.width
                        spacing: 6
                        visible: page.rawMode && page.selectedFieldName.length > 0 && page.scan.tools

                        Text {
                            width: parent.width
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.micro
                            font.bold: true
                            color: page.tokens.accent
                            textFormat: Text.PlainText
                            text: qsTr("Edit field: %1").arg(page.selectedFieldName)
                        }

                        Row {
                            width: parent.width
                            spacing: 6

                            AppField {
                                id: fieldValueEdit
                                tokens: page.tokens
                                width: Math.max(90, parent.width - applyFieldBtn.width - 6)
                                height: 30
                                text: page.selectedFieldValue
                                Accessible.name: qsTr("New template field value")
                            }

                            AppButton {
                                id: applyFieldBtn
                                tokens: page.tokens
                                compact: true
                                variant: "danger"
                                text: qsTr("Patch")
                                enabled: page.scan.tools && !page.scan.tools.hexPatchBusy && fieldValueEdit.text.length > 0 && page.effectiveSource.length > 0
                                onClicked: fieldUndoSaveDialog.open()
                            }
                        }
                    }
                }

                Flickable {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: structHeaderCol.bottom
                    anchors.bottom: parent.bottom
                    anchors.topMargin: 6
                    clip: true
                    contentHeight: fieldCol.implicitHeight
                    visible: page.hexTemplateFields.length > 0
                    ScrollBar.vertical: ScrollBar {}

                    Column {
                        id: fieldCol
                        width: parent.width
                        spacing: 2

                        Repeater {
                            model: page.hexTemplateFields

                            delegate: Rectangle {
                                required property var modelData
                                width: fieldCol.width
                                height: fieldRow.implicitHeight + 8
                                radius: 4
                                color: fieldMouse.containsMouse ? page.tokens.surfaceHover : "transparent"

                                MouseArea {
                                    id: fieldMouse
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    onClicked: {
                                        page.selectFieldBytes(modelData.offset, modelData.length)
                                        page.selectedFieldName = modelData.name || ""
                                        page.selectedFieldValue = modelData.value || ""
                                        if (page.scan && page.scan.inspectHexByte) {
                                            page.scan.inspectHexByte(Math.floor(modelData.offset))
                                        }
                                    }
                                }

                                Column {
                                    id: fieldRow
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.leftMargin: 6
                                    anchors.rightMargin: 6
                                    spacing: 1

                                    Row {
                                        width: parent.width
                                        spacing: 6

                                        Text {
                                            font.pixelSize: Theme.fontSize.micro
                                            font.family: "Consolas"
                                            color: page.tokens.textMuted
                                            textFormat: Text.PlainText
                                            text: "+0x" + modelData.offset.toString(16)
                                        }

                                        Text {
                                            width: parent.width - 60
                                            elide: Text.ElideRight
                                            font.pixelSize: Theme.fontSize.caption
                                            font.weight: Font.DemiBold
                                            color: page.tokens.text
                                            textFormat: Text.PlainText
                                            text: modelData.name
                                        }
                                    }

                                    Text {
                                        width: parent.width
                                        elide: Text.ElideMiddle
                                        font.pixelSize: Theme.fontSize.micro
                                        font.family: "Consolas"
                                        color: page.tokens.textSecondary
                                        textFormat: Text.PlainText
                                        text: modelData.value
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Tab 1: Live Data Interpreter
            Item {
                visible: page.inspectorTab === 1
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: inspectorTabBar.bottom
                anchors.bottom: parent.bottom
                anchors.topMargin: 8

                Column {
                    id: interpHeaderCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    spacing: 6

                    Flow {
                        width: parent.width
                        spacing: 4

                        AppField {
                            id: cursorOffsetField
                            tokens: page.tokens
                            width: 78
                            height: 30
                            font.family: "Consolas"
                            font.pixelSize: Theme.fontSize.caption
                            text: page.formatByteOffset(page.scan.hexCursorOffset)
                            placeholderText: qsTr("0x00")
                            enabled: page.scan.hexBytesRead > 0
                            Accessible.name: qsTr("Byte offset in page")
                            function applyTypedOffset() {
                                var parsed = page.parseOffset(text)
                                if (!isNaN(parsed) && parsed >= 0 && page.scan.hexBytesRead > 0 && page.scan.inspectHexByte) {
                                    var clamped = Math.min(page.scan.hexBytesRead - 1, Math.floor(parsed))
                                    page.scan.inspectHexByte(clamped)
                                    page.selectFieldBytes(clamped, 1)
                                }
                                text = page.formatByteOffset(page.scan.hexCursorOffset)
                            }
                            onAccepted: applyTypedOffset()
                            onEditingFinished: applyTypedOffset()
                        }

                        AppButton {
                            tokens: page.tokens
                            compact: true
                            variant: "secondary"
                            text: "-1"
                            enabled: page.scan.hexBytesRead > 0 && (Number(page.scan.hexCursorOffset) || 0) > 0
                            onClicked: page.stepCursorOffset(-1)
                        }

                        AppButton {
                            tokens: page.tokens
                            compact: true
                            variant: "secondary"
                            text: "+1"
                            enabled: page.scan.hexBytesRead > 0 && ((Number(page.scan.hexCursorOffset) || 0) + 1) < page.scan.hexBytesRead
                            onClicked: page.stepCursorOffset(1)
                        }

                        AppButton {
                            tokens: page.tokens
                            compact: true
                            variant: "secondary"
                            text: "+4"
                            enabled: page.scan.hexBytesRead > 0 && ((Number(page.scan.hexCursorOffset) || 0) + 1) < page.scan.hexBytesRead
                            onClicked: page.stepCursorOffset(4)
                        }

                        AppButton {
                            tokens: page.tokens
                            compact: true
                            variant: "secondary"
                            text: "+8"
                            enabled: page.scan.hexBytesRead > 0 && ((Number(page.scan.hexCursorOffset) || 0) + 1) < page.scan.hexBytesRead
                            onClicked: page.stepCursorOffset(8)
                        }
                    }

                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.scan.hexBytesRead > 0
                              ? qsTr("Page +%1 / %2 · Abs 0x%3")
                                    .arg(page.formatByteOffset(page.scan.hexCursorOffset))
                                    .arg(page.formatByteOffset(page.scan.hexBytesRead - 1))
                                    .arg((page.currentOffset + (Number(page.scan.hexCursorOffset) || 0)).toString(16))
                              : qsTr("Load a file or raw source to interpret bytes.")
                    }

                    Row {
                        width: parent.width
                        visible: (page.scan.hexInterpreterRows || []).length > 0
                        spacing: 6

                        Text {
                            width: 112
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: Font.DemiBold
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Type")
                        }

                        Text {
                            width: Math.max(80, parent.width - 118)
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: Font.DemiBold
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Value")
                        }
                    }
                }

                ListView {
                    id: interpreterList
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: interpHeaderCol.bottom
                    anchors.bottom: parent.bottom
                    anchors.topMargin: 4
                    clip: true
                    spacing: 2
                    boundsBehavior: Flickable.StopAtBounds
                    model: page.scan.hexInterpreterRows || []
                    ScrollBar.vertical: ScrollBar {}

                    delegate: Rectangle {
                        required property var modelData
                        required property int index
                        width: interpreterList.width - 10
                        height: Math.max(24, interpRow.implicitHeight + 6)
                        radius: 4
                        color: index % 2 === 0 ? page.tokens.surfaceElevated : "transparent"

                        Row {
                            id: interpRow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: 6
                            anchors.rightMargin: 6
                            spacing: 6

                            Text {
                                width: 108
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                font.weight: Font.Medium
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: modelData.label || ""
                            }

                            Text {
                                width: Math.max(60, parent.width - 114)
                                wrapMode: Text.WrapAnywhere
                                font.family: "Consolas"
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: modelData.value || ""
                            }
                        }
                    }
                }
            }
        }
    }

    Column {
        id: actions
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: footerBar.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.bottomMargin: 10
        spacing: 6

        Row {
            spacing: 8

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                iconName: "shield"
                text: qsTr("Verify activity log")
                enabled: !page.scan.expertBusy
                onClicked: page.scan.verifyActivityLogAsync()
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                iconName: "download"
                text: qsTr("Export results to CSV")
                enabled: !page.scan.expertBusy && page.scan.resultsModel.totalCount > 0
                onClicked: exportDialog.open()
            }

            BusyIndicator {
                anchors.verticalCenter: parent.verticalCenter
                width: 22
                height: 22
                running: page.scan.expertBusy || (page.scan.tools && page.scan.tools.hexPatchBusy)
                visible: running
            }
        }

        // Undo-backed raw hex sector patcher (raw source mode only)
        Flow {
            width: parent.width
            visible: page.rawMode && page.effectiveSource.length > 0 && page.scan.tools
            spacing: 8

            AppField {
                id: patchHexInput
                tokens: page.tokens
                width: 220
                height: 32
                placeholderText: qsTr("Hex bytes to patch at 0x%1 (e.g. 55 AA)").arg(page.currentOffset.toString(16))
                Accessible.name: qsTr("Hex bytes to patch at current offset")
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "danger"
                text: qsTr("Patch bytes (with undo)")
                enabled: page.scan.tools && !page.scan.tools.hexPatchBusy && patchHexInput.text.trim().length >= 2
                onClicked: hexPatchConfirmPopup.open()
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                text: (page.scan.tools && page.scan.tools.hexUndoDepth > 0)
                      ? qsTr("Undo hex patch (%1)").arg(page.scan.tools.hexUndoDepth)
                      : qsTr("Undo last hex patch")
                enabled: page.scan.tools && !page.scan.tools.hexPatchBusy
                onClicked: {
                    if (page.scan.tools.hexUndoDepth > 0) {
                        page.scan.tools.popHexUndo(page.effectiveSource)
                    } else if (page.scan.tools.lastHexUndoPath && page.scan.tools.lastHexUndoPath.length > 0) {
                        page.scan.tools.restoreSectorPatchUndo(page.effectiveSource, page.scan.tools.lastHexUndoPath)
                    } else {
                        hexUndoOpenDialog.open()
                    }
                }
            }
        }

        Text {
            width: parent.width
            visible: page.scan.tools && (page.scan.tools.hexPatchStatus.length > 0 || page.scan.tools.hexPatchError.length > 0)
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: (page.scan.tools && page.scan.tools.hexPatchError.length > 0) ? page.tokens.danger : page.tokens.success
            textFormat: Text.PlainText
            text: page.scan.tools ? (page.scan.tools.hexPatchError.length > 0 ? page.scan.tools.hexPatchError : page.scan.tools.hexPatchStatus) : ""
        }

        Text {
            width: parent.width
            visible: page.scan.expertStatusText.length > 0
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: page.scan.expertStatusError ? page.tokens.danger : page.tokens.accent
            textFormat: Text.PlainText
            text: page.scan.expertStatusText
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
                text: page.hasSelection ? qsTr("Back to files") : qsTr("Back")
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
