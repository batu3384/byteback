import QtQuick
import QtQuick.Controls

Item {
    id: page
    required property var scan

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

    Text {
        id: scanTitle
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: 16
        font.bold: true
        font.pixelSize: 22
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: page.titleText() +
              (page.scan.state === ScanController.Failed && page.scan.errorMessage.length > 0 ?
                   ": " + page.scan.errorMessage : "")
    }

    ProgressBar {
        id: scanProgress
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: scanTitle.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 12
        from: 0
        to: 1
        value: page.scan.progress
    }

    Text {
        id: scanCount
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: scanProgress.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 10
        color: "#555555"
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: page.scan.filesFound + " files found so far"
    }

    Text {
        id: evidenceNotice
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: scanCount.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 6
        height: visible ? implicitHeight : 0
        visible: page.scan.scanDbOnEvidence
        wrapMode: Text.WordWrap
        color: "#a4262c"
        textFormat: Text.PlainText
        text: "Scan data is being saved on the drive being scanned, because no other drive is available. Saving can overwrite deleted files on that drive. Connect a second drive to avoid this."
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: page.scan.filesFound === 0 && page.scan.state === ScanController.Completed
        color: "#666666"
        textFormat: Text.PlainText
        text: "No recoverable files were found on this drive."
    }

    Row {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: 16
        anchors.bottomMargin: 16
        spacing: 8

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
