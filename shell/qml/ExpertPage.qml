import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

// Expert view. Unlike the consumer pages, this one may use technical terms.
Item {
    id: page
    required property var scan
    required property var row
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property bool hasSelection: page.row && page.row.fileId !== undefined
    property bool rawMode: !hasSelection
    property int hexPageSize: 512
    property var currentOffset: 0

    function loadHexAt(off) {
        var target = Math.max(0, Math.floor(off))
        page.currentOffset = target
        offsetInput.text = "0x" + target.toString(16)
        if (page.rawMode) {
            page.scan.loadHexPageAsync(0, target, page.hexPageSize, true)
        } else if (page.hasSelection) {
            page.scan.loadHexPageAsync(page.row.fileId, target, page.hexPageSize, false)
        }
    }

    function parseOffset(raw) {
        var s = (raw || "").trim()
        if (s.length === 0) return NaN
        var radix = (s.indexOf("0x") === 0 || s.indexOf("0X") === 0) ? 16 : 10
        return parseInt(s, radix)
    }

    Component.onCompleted: {
        if (page.hasSelection || (page.scan.sourceId && page.scan.sourceId.length > 0)) {
            page.loadHexAt(0)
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
                          ? qsTr("Raw source: %1").arg(page.scan.sourceId || qsTr("No active source"))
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
                    enabled: !page.scan.hexLoading && (page.scan.sourceId || "").length > 0
                    onClicked: {
                        page.rawMode = true
                        page.loadHexAt(0)
                    }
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
                    enabled: !page.scan.hexLoading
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
                    if (text.trim().length > 0 && !page.scan.hexLoading) {
                        page.scan.searchSourceHexAsync(text, hexTypeBox.checked)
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
                enabled: !page.scan.hexLoading && hexQueryInput.text.trim().length > 0 && (page.scan.sourceId || "").length > 0
                onClicked: page.scan.searchSourceHexAsync(hexQueryInput.text, hexTypeBox.checked)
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
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: actions.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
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
                running: page.scan.expertBusy
                visible: running
            }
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
                text: qsTr("Back to files")
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
