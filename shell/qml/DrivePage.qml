import QtQuick
import QtQuick.Controls
import "Format.js" as Format

Item {
    id: page
    required property var drives
    required property var scan

    ListView {
        id: drivesView
        anchors.fill: parent
        anchors.margins: 16
        anchors.bottomMargin: 64
        visible: page.drives.enumerationComplete && page.drives.errorString.length === 0
        clip: true
        model: page.drives
        spacing: 8

        delegate: Rectangle {
            width: drivesView.width
            height: 64
            radius: 6
            color: "#ffffff"
            opacity: isSystem ? 0.45 : 1.0

            Rectangle {
                id: glyph
                anchors.left: parent.left
                anchors.leftMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                width: 56
                height: 32
                radius: 4
                color: isSystem ? "#8a8a8a" : isRemovable ? "#0b6cbf" : "#2e7d32"

                Text {
                    anchors.centerIn: parent
                    color: "#ffffff"
                    font.pixelSize: 12
                    font.bold: true
                    textFormat: Text.PlainText
                    text: isSystem ? "System" : isRemovable ? "USB" : "Internal"
                }
            }

            Column {
                anchors.left: glyph.right
                anchors.right: chooseButton.left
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
                    text: Format.formatSize(sizeBytes) + (isSystem ? " • System drive" : isRemovable ? " • USB drive" : " • Internal drive")
                }
            }

            Button {
                id: chooseButton
                anchors.right: parent.right
                anchors.rightMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                text: "Choose"
                onClicked: page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                    driveId: driveId,
                    driveLabel: label,
                    isSsd: isSsd,
                    scan: page.scan
                })
            }
        }
    }

    Button {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: 16
        anchors.bottomMargin: 16
        text: "Refresh"
        enabled: page.drives.enumerationComplete
        onClicked: page.drives.refresh()
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: !page.drives.enumerationComplete
        textFormat: Text.PlainText
        text: "Looking for drives…"
        color: "#666666"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: page.drives.enumerationComplete && page.drives.errorString.length > 0
        textFormat: Text.PlainText
        text: "Drives could not be listed. Try Refresh."
        color: "#a4262c"
    }

    Text {
        anchors.centerIn: parent
        width: parent.width - 32
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: page.drives.enumerationComplete && page.drives.errorString.length === 0 &&
                 page.drives.nonSystemDriveCount === 0
        textFormat: Text.PlainText
        text: "No external drives found. Connect a USB drive and press Refresh."
        color: "#666666"
    }
}
