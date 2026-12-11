import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

// Disk image of the scanned source. Technical terms are allowed on this page.
Item {
    id: page
    required property var scan
    readonly property var tools: page.scan.tools
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    property string folder: ""
    readonly property string fileName: nameField.text.trim()
    readonly property string outputPath: page.folder.length > 0 && page.fileName.length > 0 ?
        page.folder + "/" + page.fileName + (page.fileName.indexOf(".") >= 0 ? "" : (formatBox.checked ? ".E01" : ".img")) :
        ""
    readonly property string statusMessage: {
        if (page.tools.imageError.length > 0)
            return page.tools.imageError
        if (page.tools.imageRunning)
            return "Imaging " + page.tools.imageProgress + " %"
        if (page.tools.imageState === 1)
            return "Image complete." + (page.tools.imageMd5.length > 0 ? " MD5 " + page.tools.imageMd5 : "")
        if (page.tools.imageState === 2)
            return "Stopped. The image is incomplete and was not saved under its file name. Partial data stays in a .part file next to it."
        return ""
    }

    FolderDialog {
        id: folderDialog
        title: "Choose the folder for the image"
        onAccepted: page.folder = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\/\//, ""))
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
            text: "Disk image"
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Source: " + page.scan.sourceId
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "The source is read only. Choose a folder on a different drive: an image written onto the source disk is refused."
        }
    }

    Column {
        id: form
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        spacing: Theme.space.sm

        Row {
            spacing: Theme.space.sm

            Button {
                text: "Choose folder"
                enabled: !page.tools.imageRunning
                onClicked: folderDialog.open()
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                width: form.width - 160
                elide: Text.ElideMiddle
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.text
                textFormat: Text.PlainText
                text: page.folder.length > 0 ? page.folder : "No folder chosen"
            }
        }

        TextField {
            id: nameField
            width: form.width
            text: "byteback-image"
            placeholderText: "File name"
            enabled: !page.tools.imageRunning
            Accessible.name: "Image file name"
        }

        CheckBox {
            id: formatBox
            text: "Expert Witness format (.E01, with an MD5 digest)"
            enabled: !page.tools.imageRunning
        }

        Row {
            spacing: Theme.space.sm

            Button {
                text: "Start image"
                enabled: !page.tools.imageRunning && page.outputPath.length > 0 && page.scan.sourceId.length > 0
                onClicked: page.tools.startImage(page.scan.sourceId, page.outputPath, formatBox.checked)
            }

            Button {
                text: "Stop"
                enabled: page.tools.imageRunning
                onClicked: page.tools.stopImage()
            }
        }

        ProgressBar {
            width: form.width
            visible: page.tools.imageRunning
            from: 0
            to: 100
            value: page.tools.imageProgress
        }

        Text {
            width: form.width
            visible: page.statusMessage.length > 0
            wrapMode: Text.WrapAnywhere
            font.pixelSize: Theme.fontSize.body
            font.bold: true
            color: page.tools.imageError.length > 0 ? page.tokens.danger : page.tokens.text
            textFormat: Text.PlainText
            text: page.statusMessage
        }
    }

    Row {
        id: footer
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Back to drive details"
            enabled: !page.tools.imageRunning
            onClicked: page.StackView.view.pop()
        }
    }
}
