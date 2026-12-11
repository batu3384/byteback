import QtQuick
import QtQuick.Controls
import QtCore
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var drives
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)

    Settings {
        id: settings
        category: "Interface"
        property bool expertMode: false
    }

    Switch {
        id: expertSwitch
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        text: "Expert mode"
        checked: settings.expertMode
        onToggled: settings.expertMode = checked
    }

    Button {
        id: raidButton
        anchors.right: expertSwitch.left
        anchors.rightMargin: Theme.space.md
        anchors.verticalCenter: expertSwitch.verticalCenter
        visible: settings.expertMode
        text: "RAID layout"
        onClicked: page.StackView.view.push(Qt.resolvedUrl("RaidPage.qml"), {scan: page.scan})
    }

    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: raidButton.left
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: Theme.space.xs

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.title
            font.bold: true
            color: page.tokens.text
            textFormat: Text.PlainText
            text: "Choose a drive"
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Pick the drive that held the files you lost."
        }
    }

    ListView {
        id: drivesView
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: refreshButton.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        anchors.bottomMargin: Theme.space.md
        visible: drives.enumerationComplete && drives.errorString.length === 0
        clip: true
        model: page.drives
        spacing: Theme.space.sm

        delegate: Rectangle {
            width: drivesView.width
            height: 72
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border
            Accessible.role: Accessible.ListItem
            Accessible.name: label

            Rectangle {
                id: chip
                anchors.left: parent.left
                anchors.leftMargin: Theme.space.md
                anchors.verticalCenter: parent.verticalCenter
                width: 88
                height: 28
                radius: Theme.radius.control
                color: isSystem ? page.tokens.warningSurface : isRemovable ? page.tokens.accent : page.tokens.surfaceMuted

                Text {
                    anchors.centerIn: parent
                    font.pixelSize: Theme.fontSize.caption
                    font.bold: true
                    color: isSystem ? page.tokens.warning : isRemovable ? page.tokens.onAccent : page.tokens.text
                    textFormat: Text.PlainText
                    text: isSystem ? "System" : isRemovable ? "USB" : "Internal"
                }
            }

            Column {
                anchors.left: chip.right
                anchors.right: chooseButton.left
                anchors.leftMargin: Theme.space.md
                anchors.rightMargin: Theme.space.md
                anchors.verticalCenter: parent.verticalCenter
                spacing: Theme.space.xs

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    font.pixelSize: Theme.fontSize.heading
                    font.bold: true
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: label
                }

                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: Format.formatSize(sizeBytes) + (isSystem ? " • Windows drive" : isRemovable ? " • Removable" : " • Built-in")
                }
            }

            Button {
                id: chooseButton
                anchors.right: parent.right
                anchors.rightMargin: Theme.space.md
                anchors.verticalCenter: parent.verticalCenter
                text: "Choose"
                onClicked: page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                    driveId: driveId,
                    driveLabel: label,
                    isSsd: isSsd,
                    encryption: page.scan.detectEncryption(driveId),
                    scan: page.scan
                })
            }
        }
    }

    Column {
        anchors.centerIn: parent
        width: parent.width - Theme.space.xl * 2
        spacing: Theme.space.sm
        visible: !page.drives.enumerationComplete || page.drives.errorString.length > 0 || drivesView.count === 0

        Text {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.drives.errorString.length > 0 ? page.tokens.danger : page.tokens.textMuted
            textFormat: Text.PlainText
            text: !page.drives.enumerationComplete ? "Looking for drives…" :
                  page.drives.errorString.length > 0 ? "Drives could not be listed. Try Refresh." :
                  "No drives found. Connect a USB drive and press Refresh."
        }
    }

    Button {
        id: refreshButton
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        text: "Refresh"
        enabled: page.drives.enumerationComplete
        onClicked: page.drives.refresh()
    }
}
