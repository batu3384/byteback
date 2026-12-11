import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    readonly property bool running: page.scan.recoveryRunning
    readonly property bool finished: !page.running && page.scan.recoveryTotal > 0 &&
                                     page.scan.recoveryDone === page.scan.recoveryTotal
    property string destination: ""

    FolderDialog {
        id: folderDialog
        title: "Choose where to save the recovered files"
        onAccepted: page.destination = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\/\//, ""))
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
            text: "Recover files"
        }

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.scan.resultsModel.selectedCount + " files selected"
        }
    }

    Rectangle {
        id: destinationCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        height: destinationRow.implicitHeight + Theme.space.md * 2
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border

        Row {
            id: destinationRow
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.margins: Theme.space.md
            spacing: Theme.space.md

            Column {
                width: parent.width - chooseButton.width - Theme.space.md
                anchors.verticalCenter: parent.verticalCenter
                spacing: Theme.space.xs

                Text {
                    width: parent.width
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: "Save recovered files to"
                }

                Text {
                    width: parent.width
                    wrapMode: Text.WrapAnywhere
                    font.pixelSize: Theme.fontSize.body
                    font.bold: true
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: page.destination.length > 0 ? page.destination : "No folder chosen yet"
                }
            }

            Button {
                id: chooseButton
                anchors.verticalCenter: parent.verticalCenter
                text: "Choose folder"
                enabled: !page.running
                onClicked: folderDialog.open()
            }
        }
    }

    Column {
        id: progressBlock
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: destinationCard.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        spacing: Theme.space.sm

        Row {
            spacing: Theme.space.sm

            Button {
                text: "Start recovery"
                enabled: !page.running && !page.finished && page.destination.length > 0 &&
                         page.scan.resultsModel.selectedCount > 0
                onClicked: page.scan.startRecovery(page.destination)
            }
        }

        ProgressBar {
            width: parent.width
            visible: page.scan.recoveryTotal > 0
            from: 0
            to: Math.max(1, page.scan.recoveryTotal)
            value: page.scan.recoveryDone
        }

        Text {
            width: parent.width
            visible: page.scan.recoveryTotal > 0
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.finished ?
                      page.scan.recoveredCount + " recovered. " +
                      (page.scan.recoveryTotal - page.scan.recoveredCount) + " not recovered." :
                      page.scan.recoveryDone + " of " + page.scan.recoveryTotal + " processed"
        }

        Text {
            width: parent.width
            visible: page.scan.recoveryError.length > 0
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.danger
            textFormat: Text.PlainText
            text: page.scan.recoveryError
        }
    }

    ListView {
        id: outcomes
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: progressBlock.bottom
        anchors.bottom: footer.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        anchors.bottomMargin: Theme.space.md
        clip: true
        spacing: Theme.space.xs
        model: page.scan.recoveryResults

        delegate: Rectangle {
            width: outcomes.width
            height: 56
            radius: Theme.radius.control
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Column {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Theme.space.md
                anchors.rightMargin: Theme.space.md
                spacing: Theme.space.xs

                Text {
                    width: parent.width
                    elide: Text.ElideMiddle
                    font.pixelSize: Theme.fontSize.body
                    font.bold: true
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: name
                }

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    font.pixelSize: Theme.fontSize.caption
                    color: recovered ? page.tokens.success : page.tokens.danger
                    textFormat: Text.PlainText
                    text: outcome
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
            text: "Back to files"
            enabled: !page.running
            onClicked: page.StackView.view.pop()
        }

        Button {
            text: "Open folder"
            visible: page.finished && page.scan.recoveredCount > 0
            onClicked: Qt.openUrlExternally("file:///" + encodeURI(page.scan.recoveryFolder))
        }
    }
}
