import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

Rectangle {
    id: pane
    // Fields of the selected row (ResultsModel.rowAt), or an empty object.
    required property var row
    required property int generation
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    readonly property bool hasSelection: pane.row.fileId !== undefined

    radius: Theme.radius.card
    color: pane.tokens.surface
    border.width: 1
    border.color: pane.tokens.border

    Text {
        anchors.centerIn: parent
        width: parent.width - Theme.space.lg * 2
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !pane.hasSelection
        font.pixelSize: Theme.fontSize.body
        color: pane.tokens.textMuted
        textFormat: Text.PlainText
        text: "Select a file to see its preview."
    }

    Column {
        anchors.fill: parent
        anchors.margins: Theme.space.md
        spacing: Theme.space.sm
        visible: pane.hasSelection

        Rectangle {
            width: parent.width
            height: width
            radius: Theme.radius.control
            color: pane.tokens.placeholder
            clip: true

            Image {
                id: large
                anchors.fill: parent
                anchors.margins: Theme.space.xs
                fillMode: Image.PreserveAspectFit
                asynchronous: true
                sourceSize.width: 640
                sourceSize.height: 640
                source: pane.hasSelection ? "image://preview/" + pane.row.fileId + "/" + pane.generation : ""
                Accessible.role: Accessible.Graphic
                Accessible.name: pane.hasSelection ? "Preview of " + pane.row.name : ""
            }

            Text {
                anchors.centerIn: parent
                width: parent.width - Theme.space.md * 2
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                visible: large.status === Image.Error
                font.pixelSize: Theme.fontSize.caption
                color: pane.tokens.textMuted
                textFormat: Text.PlainText
                text: "No preview is available for this file."
            }
        }

        Text {
            width: parent.width
            elide: Text.ElideMiddle
            font.pixelSize: Theme.fontSize.heading
            font.bold: true
            color: pane.tokens.text
            textFormat: Text.PlainText
            text: pane.hasSelection ? pane.row.name : ""
        }

        Text {
            width: parent.width
            wrapMode: Text.WrapAnywhere
            font.pixelSize: Theme.fontSize.caption
            color: pane.tokens.textMuted
            textFormat: Text.PlainText
            text: pane.hasSelection ? pane.row.path : ""
        }

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.caption
            color: pane.tokens.textMuted
            textFormat: Text.PlainText
            text: pane.hasSelection ? Format.formatSize(pane.row.sizeBytes) : ""
        }
    }
}
