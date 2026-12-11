import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

// Expert view. Unlike the consumer pages, this one may use technical terms.
Item {
    id: page
    required property var scan
    required property var row
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    readonly property bool hasSelection: page.row.fileId !== undefined
    property string dumpText: ""
    property string statusText: ""

    Component.onCompleted: {
        if (page.hasSelection)
            page.dumpText = page.scan.hexDump(page.row.fileId)
    }

    FolderDialog {
        id: exportDialog
        title: "Choose where to save the CSV file"
        onAccepted: {
            var folder = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\/\//, ""))
            var saved = page.scan.exportResultsCsv(folder)
            page.statusText = saved.length > 0 ? "Saved " + saved : "Export failed. Choose another folder and try again."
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
            text: "Expert view"
        }

        Text {
            width: parent.width
            wrapMode: Text.WrapAnywhere
            font.pixelSize: Theme.fontSize.caption
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.hasSelection ? page.row.path : "Select a file in the results to see its bytes."
        }
    }

    Rectangle {
        id: dumpFrame
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: actions.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        anchors.bottomMargin: Theme.space.md
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        Flickable {
            id: dumpFlick
            anchors.fill: parent
            anchors.margins: Theme.space.md
            contentWidth: dumpText.width
            contentHeight: dumpText.height
            clip: true

            TextEdit {
                id: dumpText
                width: Math.max(dumpFlick.width, implicitWidth)
                readOnly: true
                selectByMouse: true
                font.family: "Consolas"
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.text
                textFormat: TextEdit.PlainText
                text: page.dumpText.length > 0 ? page.dumpText : "No bytes to show."
            }
        }
    }

    Column {
        id: actions
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: footer.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.bottomMargin: Theme.space.sm
        spacing: Theme.space.sm

        Row {
            spacing: Theme.space.sm

            Button {
                text: "Check activity log"
                onClicked: page.statusText = page.scan.verifyActivityLog()
            }

            Button {
                text: "Export results to CSV"
                enabled: page.scan.resultsModel.totalCount > 0
                onClicked: exportDialog.open()
            }
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            visible: page.statusText.length > 0
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.text
            textFormat: Text.PlainText
            text: page.statusText
        }
    }

    Row {
        id: footer
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Back to files"
            onClicked: page.StackView.view.pop()
        }
    }
}
