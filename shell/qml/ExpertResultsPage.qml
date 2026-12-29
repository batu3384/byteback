import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

// Expert table of the current page of results. Technical columns are allowed here.
Item {
    id: page
    required property var scan
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property var results: page.scan.resultsModel
    readonly property bool scanActive: page.scan.state === ScanController.Scanning || page.scan.state === ScanController.Paused
    property bool contentSearched: false
    property bool caseDrawerOpen: false

    Component.onCompleted: {
        var info = page.scan.loadCaseInfo()
        if (info) {
            if (info.caseNumber) caseField.text = info.caseNumber
            if (info.investigator) investigatorField.text = info.investigator
            if (info.notes) notesField.text = info.notes
        }
    }

    FolderDialog {
        id: reportDialog
        title: qsTr("Choose where to save the report")
        onAccepted: {
            var folder = page.scan.localPath(selectedFolder)
            if (folder.length > 0) {
                page.scan.writeReportAsync(folder, caseField.text, investigatorField.text, notesField.text)
            }
        }
    }

    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: 10

        Item {
            width: parent.width
            height: 30

            Row {
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                spacing: 10

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 21
                    font.weight: Font.DemiBold
                    font.letterSpacing: -0.3
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Results table")
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("%1 shown of %2 · page %3 · %4 selected")
                          .arg(page.results.filteredCount)
                          .arg(page.results.totalCount)
                          .arg(page.results.pageIndex + 1)
                          .arg(page.results.selectedCount)
                }

                BusyIndicator {
                    anchors.verticalCenter: parent.verticalCenter
                    width: 18
                    height: 18
                    running: page.scan.expertBusy
                    visible: running
                }
            }

            AppButton {
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                tokens: page.tokens
                compact: true
                variant: page.caseDrawerOpen ? "pill" : "secondary"
                checked: page.caseDrawerOpen
                badgeDot: caseField.text.length > 0 || investigatorField.text.length > 0 || notesField.text.length > 0
                iconName: "file"
                text: qsTr("Case metadata")
                onClicked: page.caseDrawerOpen = !page.caseDrawerOpen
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

        Flow {
            visible: page.caseDrawerOpen
            width: parent.width
            spacing: 8

            AppField {
                id: caseField
                tokens: page.tokens
                compact: true
                width: 170
                placeholderText: qsTr("Case number (optional)")
                Accessible.name: qsTr("Case number")
            }

            AppField {
                id: investigatorField
                tokens: page.tokens
                compact: true
                width: 190
                placeholderText: qsTr("Investigator (optional)")
                Accessible.name: qsTr("Investigator")
            }

            AppField {
                id: notesField
                tokens: page.tokens
                compact: true
                width: Math.max(200, parent.width - caseField.width - investigatorField.width - 16)
                placeholderText: qsTr("Case notes (optional)")
                Accessible.name: qsTr("Case notes")
            }
        }
    }

    Row {
        id: searchRow
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 10
        spacing: 8

        function runSearch() {
            if (page.scanActive || contentQuery.text.trim().length === 0) return
            page.contentSearched = true
            page.scan.searchContent(contentQuery.text, regexBox.checked)
        }

        AppField {
            id: contentQuery
            tokens: page.tokens
            iconName: "search"
            width: Math.max(140, searchRow.width - regexBox.width - searchButton.width - 16)
            placeholderText: qsTr("Text to find inside files")
            Accessible.name: qsTr("Text to find inside files")
            onAccepted: searchRow.runSearch()
        }

        AppCheck {
            id: regexBox
            tokens: page.tokens
            anchors.verticalCenter: parent.verticalCenter
            text: qsTr("Regular expression")
        }

        AppButton {
            id: searchButton
            tokens: page.tokens
            variant: page.scan.contentSearching ? "danger" : "secondary"
            iconName: page.scan.contentSearching ? "stop" : "search"
            text: page.scan.contentSearching ? qsTr("Stop search") : qsTr("Search content")
            enabled: page.scan.contentSearching || (!page.scanActive && contentQuery.text.trim().length > 0)
            onClicked: page.scan.contentSearching ? page.scan.stopContentSearch() : searchRow.runSearch()
        }
    }

    Rectangle {
        id: tableFrame
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: searchRow.bottom
        anchors.bottom: matchPanel.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 10
        anchors.bottomMargin: 8
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        Rectangle {
            id: header
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            height: 32
            color: page.tokens.surfaceSubtle

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: page.tokens.borderSubtle
            }

            Row {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10

                Text { width: 40; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("PICK") }
                Text { width: (parent.width - 40) * 0.28; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("NAME") }
                Text { width: (parent.width - 40) * 0.36; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("PATH") }
                Text { width: (parent.width - 40) * 0.14; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("SIZE") }
                Text { width: (parent.width - 40) * 0.12; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("CONFIDENCE") }
                Text { width: (parent.width - 40) * 0.10; height: parent.height; verticalAlignment: Text.AlignVCenter; font.weight: Font.DemiBold; font.pixelSize: 10; font.letterSpacing: 0.5; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("TYPE") }
            }
        }

        ListView {
            id: table
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: header.bottom
            anchors.bottom: parent.bottom
            clip: true
            spacing: 0
            model: page.results
            ScrollBar.vertical: ScrollBar {}

            delegate: Item {
                width: table.width
                height: 36

                Rectangle {
                    anchors.fill: parent
                    color: tblHover.hovered ? page.tokens.surfaceHover : "transparent"
                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                }

                Rectangle {
                    visible: index > 0
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    height: 1
                    color: page.tokens.borderSubtle
                }

                HoverHandler { id: tblHover }

                Row {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10

                    AppCheck {
                        id: rowPickBox
                        tokens: page.tokens
                        width: 40
                        anchors.verticalCenter: parent.verticalCenter
                        Accessible.name: qsTr("Select %1").arg(model.name)
                        onToggled: page.results.toggleSelected(index)
                        Binding {
                            target: rowPickBox
                            property: "checked"
                            value: model.selected
                        }
                    }

                    Text {
                        width: (parent.width - 40) * 0.28
                        height: parent.height
                        verticalAlignment: Text.AlignVCenter
                        elide: Text.ElideRight
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: Font.Medium
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: model.name
                    }

                    Text {
                        width: (parent.width - 40) * 0.36
                        height: parent.height
                        verticalAlignment: Text.AlignVCenter
                        elide: Text.ElideMiddle
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: model.path
                    }

                    Text {
                        width: (parent.width - 40) * 0.14
                        height: parent.height
                        verticalAlignment: Text.AlignVCenter
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: Format.formatSize(model.sizeBytes)
                    }

                    Text {
                        width: (parent.width - 40) * 0.12
                        height: parent.height
                        verticalAlignment: Text.AlignVCenter
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: model.confidence + "%"
                    }

                    Text {
                        width: (parent.width - 40) * 0.10
                        height: parent.height
                        verticalAlignment: Text.AlignVCenter
                        elide: Text.ElideRight
                        font.pixelSize: Theme.fontSize.micro
                        font.weight: Font.Medium
                        color: page.tokens.accent
                        textFormat: Text.PlainText
                        text: model.extension && model.extension.length > 0
                              ? model.extension.toUpperCase()
                              : (model.category && model.category.length > 0 ? model.category : model.typeTag)
                    }
                }
            }
        }
    }

    Rectangle {
        id: matchPanel
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: footerBar.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.bottomMargin: 8
        visible: page.scan.contentSearching || page.scan.contentError.length > 0 || matchList.count > 0 || page.contentSearched
        height: visible ? matchCol.implicitHeight + 20 : 0
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border

        Column {
            id: matchCol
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
                color: page.scan.contentError.length > 0 ? page.tokens.danger : page.tokens.text
                textFormat: Text.PlainText
                text: page.scan.contentSearching
                      ? qsTr("Searching inside files (%1 %)").arg(page.scan.contentProgress)
                      : (page.scan.contentError.length > 0
                         ? page.scan.contentError
                         : qsTr("%1 file(s) contain this text").arg(page.scan.contentMatches.length))
            }

            AppProgress {
                width: parent.width
                visible: page.scan.contentSearching
                tokens: page.tokens
                from: 0; to: 100
                value: page.scan.contentProgress
                barHeight: 6
            }

            ListView {
                id: matchList
                width: parent.width
                height: Math.min(count, 4) * 34
                clip: true
                spacing: 2
                model: page.scan.contentMatches
                ScrollBar.vertical: ScrollBar {}

                delegate: Rectangle {
                    required property var modelData
                    width: matchList.width
                    height: 32
                    radius: 6
                    color: page.tokens.surfaceElevated

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: 10
                        anchors.rightMargin: 6
                        spacing: 8

                        Text {
                            width: Math.max(80, parent.width - selectMatchBtn.width - 8)
                            height: parent.height
                            verticalAlignment: Text.AlignVCenter
                            elide: Text.ElideMiddle
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: modelData.path + "  (" + Format.formatSize(modelData.sizeBytes) + ")"
                        }

                        AppButton {
                            id: selectMatchBtn
                            tokens: page.tokens
                            compact: true
                            variant: "secondary"
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("Select")
                            onClicked: page.results.selectFileId(modelData.fileId, modelData.name || modelData.path)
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
            spacing: 8

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: qsTr("Back to results")
                onClicked: page.StackView.view.pop()
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                iconName: "chevronLeft"
                text: qsTr("Previous page")
                enabled: page.results.hasPrev
                onClicked: page.results.prevPage()
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                iconName: "chevronRight"
                text: qsTr("Next page")
                enabled: page.results.hasNext
                onClicked: page.results.nextPage()
            }
        }

        AppButton {
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            tokens: page.tokens
            variant: "primary"
            highlighted: true
            iconName: "download"
            text: qsTr("Write report")
            enabled: !page.scan.expertBusy && page.results.totalCount > 0
            onClicked: reportDialog.open()
        }
    }
}
