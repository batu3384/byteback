import QtQuick
import QtQuick.Controls

ApplicationWindow {
    id: window
    width: 760
    height: 520
    visible: true
    title: "Byteback"
    color: "#f3f3f3"

    property bool scanViewVisible: false
    property bool cancelRequested: false
    readonly property bool scanOperationActive: scanController.state === ScanController.Scanning ||
                                                scanController.state === ScanController.Paused

    function formatSize(bytes) {
        var units = ["B", "KB", "MB", "GB", "TB"]
        var value = bytes
        var unit = 0
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024
            unit += 1
        }
        return (unit === 0 ? value : value.toFixed(1)) + " " + units[unit]
    }

    function scanStatusText() {
        if (window.cancelRequested && window.scanOperationActive)
            return "Stopping…"
        if (scanController.state === ScanController.Scanning)
            return "Scanning…"
        if (scanController.state === ScanController.Paused)
            return "Scan paused"
        if (scanController.state === ScanController.Completed)
            return "Scan complete"
        if (scanController.state === ScanController.Failed)
            return "Scan failed"
        return "Scan stopped"
    }

    DrivesModel {
        id: drivesModel
    }

    ScanController {
        id: scanController
    }

    ListView {
        id: drivesView
        anchors.fill: parent
        anchors.margins: 16
        anchors.bottomMargin: 64
        visible: !window.scanViewVisible
        clip: true
        model: drivesModel
        spacing: 8

        delegate: Rectangle {
            width: drivesView.width
            height: 64
            radius: 6
            color: "#ffffff"
            opacity: isSystem ? 0.45 : 1.0

            Column {
                anchors.left: parent.left
                anchors.right: scanButton.left
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                spacing: 4

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    font.bold: true
                    textFormat: Text.PlainText
                    text: label
                }

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    color: "#555555"
                    textFormat: Text.PlainText
                    text: driveId + " • " + window.formatSize(sizeBytes) +
                          (isSystem ? " • System drive" : isRemovable ? " • USB" : "")
                }
            }

            Button {
                id: scanButton
                anchors.right: parent.right
                anchors.rightMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                text: "Scan"
                enabled: !window.scanOperationActive
                onClicked: {
                    window.cancelRequested = false
                    scanController.startScan(driveId)
                    window.scanViewVisible = true
                }
            }
        }
    }

    Button {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: 16
        anchors.bottomMargin: 16
        visible: !window.scanViewVisible
        enabled: drivesModel.enumerationComplete
        text: "Refresh"
        onClicked: drivesModel.refresh()
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !window.scanViewVisible && !drivesModel.enumerationComplete
        textFormat: Text.PlainText
        text: "Listing drives…"
        color: "#666666"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !window.scanViewVisible && drivesModel.enumerationComplete &&
                 drivesModel.errorString.length > 0
        textFormat: Text.PlainText
        text: "Drives could not be listed"
        color: "#a4262c"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !window.scanViewVisible && drivesModel.enumerationComplete &&
                 drivesModel.errorString.length === 0 && drivesModel.nonSystemDriveCount === 0
        textFormat: Text.PlainText
        text: "No external drives found — connect a USB drive"
        color: "#666666"
    }

    Rectangle {
        id: scanView
        anchors.fill: parent
        visible: window.scanViewVisible
        color: "#f3f3f3"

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
            text: window.scanStatusText() +
                  (scanController.state === ScanController.Failed && scanController.errorMessage.length > 0 ?
                       ": " + scanController.errorMessage : "")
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
            value: scanController.progress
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
            textFormat: Text.PlainText
            text: scanController.filesFound + " files found"
        }

        Text {
            id: evidenceNotice
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: scanCount.bottom
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            anchors.topMargin: 4
            height: visible ? implicitHeight : 0
            visible: scanController.scanDbOnEvidence
            wrapMode: Text.WordWrap
            color: "#a4262c"
            textFormat: Text.PlainText
            text: "No safer writable volume is available, so scan metadata is being written to the disk being scanned. This can overwrite deleted data."
        }

        Row {
            id: loadErrorNotice
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: evidenceNotice.bottom
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            anchors.topMargin: 4
            height: visible ? implicitHeight : 0
            visible: scanController.resultsModel.loadFailed
            spacing: 12

            Text {
                color: "#a4262c"
                textFormat: Text.PlainText
                text: "Could not load this page of files."
            }

            Button {
                text: "Try again"
                onClicked: scanController.resultsModel.reload()
            }
        }

        ListView {
            id: resultsView
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: loadErrorNotice.bottom
            anchors.bottom: pageBar.top
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            anchors.topMargin: 10
            anchors.bottomMargin: 12
            clip: true
            model: scanController.resultsModel
            spacing: 6

            // The first page follows the scan as batches arrive. Later pages
            // load only when the user asks for them.
            Connections {
                target: scanController
                function onFilesFoundChanged() {
                    if (scanController.resultsModel.pageIndex === 0)
                        scanController.resultsModel.reload()
                }
            }

            delegate: Rectangle {
                width: resultsView.width
                height: 54
                radius: 5
                color: "#ffffff"

                Column {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 3

                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        font.bold: true
                        textFormat: Text.PlainText
                        text: name
                    }

                    Text {
                        width: parent.width
                        elide: Text.ElideMiddle
                        color: "#555555"
                        textFormat: Text.PlainText
                        text: path + " • " + window.formatSize(sizeBytes)
                    }
                }
            }
        }

        Text {
            anchors.centerIn: resultsView
            width: resultsView.width - 32
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            visible: scanController.filesFound === 0
            color: "#666666"
            textFormat: Text.PlainText
            text: scanController.state === ScanController.Completed ?
                      "No files found" : "Files will appear here as they are found"
        }

        Row {
            id: pageBar
            anchors.left: parent.left
            anchors.bottom: parent.bottom
            anchors.leftMargin: 16
            anchors.bottomMargin: 16
            spacing: 8

            Button {
                text: "Previous page"
                enabled: scanController.resultsModel.hasPrev
                onClicked: scanController.resultsModel.prevPage()
            }

            Text {
                color: "#555555"
                textFormat: Text.PlainText
                text: "Page " + (scanController.resultsModel.pageIndex + 1)
            }

            Button {
                text: "Next page"
                enabled: scanController.resultsModel.hasNext
                onClicked: scanController.resultsModel.nextPage()
            }
        }

        Button {
            id: scanAction
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.rightMargin: 16
            anchors.bottomMargin: 16
            text: window.scanOperationActive ? (window.cancelRequested ? "Stopping…" : "Cancel") : "Back"
            enabled: !window.cancelRequested || !window.scanOperationActive
            onClicked: {
                if (window.scanOperationActive) {
                    window.cancelRequested = true
                    scanController.cancel()
                } else {
                    window.scanViewVisible = false
                }
            }
        }
    }
}
