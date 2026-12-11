import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)

    property bool cancelRequested: false
    readonly property bool active: page.scan.state === ScanController.Scanning ||
                                   page.scan.state === ScanController.Paused

    function titleText() {
        if (page.active)
            return page.cancelRequested ? "Stopping…" : "Looking for files…"
        if (page.scan.state === ScanController.Paused)
            return "Search paused"
        if (page.scan.state === ScanController.Completed)
            return "Search complete"
        if (page.scan.state === ScanController.Failed)
            return "Search failed"
        return "Search stopped"
    }

    Column {
        id: status
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.title
            font.bold: true
            color: page.tokens.text
            textFormat: Text.PlainText
            text: page.titleText() +
                  (page.scan.state === ScanController.Failed && page.scan.errorMessage.length > 0 ?
                       ": " + page.scan.errorMessage : "")
        }

        ProgressBar {
            width: parent.width
            from: 0
            to: 1
            value: page.scan.progress
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.scan.filesFound + " files found so far"
        }

        Text {
            width: parent.width
            visible: page.scan.state === ScanController.Paused
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Paused. Resume to pick up where the search stopped."
        }

        Rectangle {
            id: evidenceNotice
            width: parent.width
            visible: page.scan.scanDbOnEvidence
            height: visible ? evidenceText.implicitHeight + Theme.space.md * 2 : 0
            radius: Theme.radius.card
            color: page.tokens.warningSurface

            Text {
                id: evidenceText
                anchors.fill: parent
                anchors.margins: Theme.space.md
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.warning
                textFormat: Text.PlainText
                text: "Scan data is being saved on the drive being scanned, because no other drive is available. Saving can overwrite deleted files on that drive. Connect a second drive to avoid this."
            }
        }
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - Theme.space.xl * 2
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: page.scan.filesFound === 0 && page.scan.state === ScanController.Completed
        font.pixelSize: Theme.fontSize.body
        color: page.tokens.textMuted
        textFormat: Text.PlainText
        text: "No recoverable files were found on this drive."
    }

    Row {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Back to start"
            visible: !page.active
            onClicked: page.StackView.view.pop(null)
        }

        Button {
            text: "Show files"
            visible: !page.active && page.scan.state === ScanController.Completed && page.scan.filesFound > 0
            onClicked: page.StackView.view.push(Qt.resolvedUrl("ResultsPage.qml"), {scan: page.scan})
        }

        Button {
            text: "Pause"
            visible: page.scan.state === ScanController.Scanning && page.scan.deepScan
            onClicked: page.scan.pause()
        }

        Button {
            text: "Resume"
            visible: page.scan.state === ScanController.Paused && page.scan.deepScan
            onClicked: page.scan.resume()
        }

        Button {
            text: page.cancelRequested ? "Stopping…" : "Cancel"
            visible: page.active
            enabled: !page.cancelRequested
            onClicked: {
                page.cancelRequested = true
                page.scan.cancel()
            }
        }
    }
}
