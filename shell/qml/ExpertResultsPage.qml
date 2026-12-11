import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

// Expert table of the current page of results. Technical columns are allowed here.
Item {
    id: page
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    readonly property var results: page.scan.resultsModel
    property string statusText: ""

    FolderDialog {
        id: reportDialog
        title: "Choose where to save the report"
        onAccepted: {
            var folder = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\/\//, ""))
            var saved = page.scan.writeReport(folder)
            page.statusText = saved.length > 0 ? "Saved " + saved : "Report failed. Choose another folder and try again."
        }
    }

    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: Theme.space.xs

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.title
            font.bold: true
            color: page.tokens.text
            textFormat: Text.PlainText
            text: "Results table"
        }

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.results.totalCount + " results, page " + (page.results.pageIndex + 1) +
                  ", " + page.results.selectedCount + " selected"
        }

        Text {
            width: parent.width
            visible: page.statusText.length > 0
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.text
            textFormat: Text.PlainText
            text: page.statusText
        }
    }

    Row {
        id: searchRow
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        spacing: Theme.space.sm

        function runSearch() {
            page.scan.searchContent(contentQuery.text, regexBox.checked)
        }

        TextField {
            id: contentQuery
            width: searchRow.width - regexBox.width - searchButton.width - Theme.space.sm * 2
            placeholderText: "Text to find inside files"
            Accessible.name: "Text to find inside files"
            onAccepted: searchRow.runSearch()
        }

        CheckBox {
            id: regexBox
            text: "Regular expression"
        }

        Button {
            id: searchButton
            text: page.scan.contentSearching ? "Stop search" : "Search content"
            enabled: page.scan.contentSearching || contentQuery.text.trim().length > 0
            onClicked: page.scan.contentSearching ? page.scan.stopContentSearch() : searchRow.runSearch()
        }
    }

    Rectangle {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: searchRow.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        height: 32
        radius: Theme.radius.control
        color: page.tokens.surfaceMuted

        Row {
            anchors.fill: parent

            Text { width: 48; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Pick" }
            Text { width: (parent.width - 48) * 0.28; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Name" }
            Text { width: (parent.width - 48) * 0.36; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Path" }
            Text { width: (parent.width - 48) * 0.14; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Size" }
            Text { width: (parent.width - 48) * 0.12; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Confidence" }
            Text { width: (parent.width - 48) * 0.10; height: parent.height; verticalAlignment: Text.AlignVCenter; font.bold: true; color: page.tokens.text; textFormat: Text.PlainText; text: "Type" }
        }
    }

    ListView {
        id: table
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: header.bottom
        anchors.bottom: matchPanel.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.xs
        anchors.bottomMargin: Theme.space.sm
        clip: true
        spacing: 2
        model: page.results

        delegate: Rectangle {
            width: table.width
            height: 36
            color: index % 2 === 0 ? page.tokens.surface : page.tokens.window

            Row {
                anchors.fill: parent

                CheckBox {
                    width: 48
                    checked: model.selected
                    Accessible.name: "Select " + model.name
                    onToggled: page.results.toggleSelected(index)
                }

                Text {
                    width: (parent.width - 48) * 0.28
                    height: parent.height
                    verticalAlignment: Text.AlignVCenter
                    elide: Text.ElideRight
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: model.name
                }

                Text {
                    width: (parent.width - 48) * 0.36
                    height: parent.height
                    verticalAlignment: Text.AlignVCenter
                    elide: Text.ElideMiddle
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: model.path
                }

                Text {
                    width: (parent.width - 48) * 0.14
                    height: parent.height
                    verticalAlignment: Text.AlignVCenter
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: Format.formatSize(model.sizeBytes)
                }

                Text {
                    width: (parent.width - 48) * 0.12
                    height: parent.height
                    verticalAlignment: Text.AlignVCenter
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: String(model.confidenceTier)
                }

                Text {
                    width: (parent.width - 48) * 0.10
                    height: parent.height
                    verticalAlignment: Text.AlignVCenter
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: model.typeTag
                }
            }
        }
    }

    Column {
        id: matchPanel
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: footer.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.bottomMargin: Theme.space.sm
        spacing: Theme.space.xs
        visible: page.scan.contentSearching || page.scan.contentError.length > 0 || matchList.count > 0

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            font.bold: true
            color: page.scan.contentError.length > 0 ? page.tokens.danger : page.tokens.text
            textFormat: Text.PlainText
            text: page.scan.contentSearching ? "Searching the content of the files..." :
                  (page.scan.contentError.length > 0 ? page.scan.contentError :
                   page.scan.contentMatches.length + " file(s) contain this text")
        }

        ListView {
            id: matchList
            width: parent.width
            height: Math.min(count, 4) * 32
            clip: true
            model: page.scan.contentMatches

            delegate: Text {
                required property var modelData
                width: matchList.width
                height: 32
                verticalAlignment: Text.AlignVCenter
                elide: Text.ElideMiddle
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.text
                textFormat: Text.PlainText
                text: modelData.path + "  " + Format.formatSize(modelData.sizeBytes)
            }
        }
    }

    Row {
        id: footer
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Previous page"
            enabled: page.results.hasPrev
            onClicked: page.results.prevPage()
        }

        Button {
            text: "Next page"
            enabled: page.results.hasNext
            onClicked: page.results.nextPage()
        }

        Button {
            text: "Write report"
            enabled: page.results.totalCount > 0
            onClicked: reportDialog.open()
        }

        Button {
            text: "Back to results"
            onClicked: page.StackView.view.pop()
        }
    }
}
