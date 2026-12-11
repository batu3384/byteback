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

    Rectangle {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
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
        anchors.bottom: footer.top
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
