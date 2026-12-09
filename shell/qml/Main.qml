import QtQuick
import QtQuick.Controls

ApplicationWindow {
    id: window
    width: 720
    height: 480
    visible: true
    title: "Byteback"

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

    DrivesModel {
        id: drivesModel
    }

    ListView {
        id: drivesView
        anchors.fill: parent
        anchors.margins: 16
        clip: true
        model: drivesModel
        spacing: 8

        delegate: Rectangle {
            width: drivesView.width
            height: 64
            radius: 6
            color: "#f5f5f5"
            opacity: isSystem ? 0.45 : 1.0

            Column {
                anchors.fill: parent
                anchors.margins: 12
                spacing: 4

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    font.bold: true
                    text: label
                }

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    color: "#555555"
                    text: driveId + " • " + window.formatSize(sizeBytes) +
                          (isSystem ? " • System drive" : isRemovable ? " • USB" : "")
                }
            }
        }
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !drivesModel.enumerationComplete
        text: "Listing drives…"
        color: "#666666"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: drivesModel.enumerationComplete && drivesModel.errorString.length > 0
        text: "Drives could not be listed"
        color: "#a4262c"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: drivesModel.enumerationComplete && drivesModel.errorString.length === 0 &&
                 drivesModel.nonSystemDriveCount === 0
        text: "No external drives found — connect a USB drive"
        color: "#666666"
    }
}
