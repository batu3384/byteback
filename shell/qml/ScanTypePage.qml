import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    required property string driveId
    required property string driveLabel
    required property int isSsd
    required property int encryption
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)

    // An SSD, or a drive we cannot confirm is not one, needs an explicit
    // acknowledgement before any search starts.
    readonly property bool needsAcknowledgement: page.isSsd !== 0
    property bool acknowledged: !page.needsAcknowledgement
    // An encrypted drive is read only after its password is given.
    readonly property bool needsSecret: page.encryption > 0
    readonly property bool canStart: page.acknowledged && (!page.needsSecret || secretField.text.length > 0)

    function startSearch(deep) {
        page.scan.startScan(page.driveId, deep, secretField.text)
        secretField.text = ""
        page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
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
            text: "Choose a search"
        }

        Text {
            width: parent.width
            elide: Text.ElideRight
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.driveLabel
        }
    }

    Rectangle {
        id: unlockCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        height: visible ? unlockColumn.implicitHeight + Theme.space.md * 2 : 0
        visible: page.needsSecret
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border

        Column {
            id: unlockColumn
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.margins: Theme.space.md
            spacing: Theme.space.sm

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.text
                textFormat: Text.PlainText
                text: "This drive is encrypted. Enter its password to scan it."
            }

            TextField {
                id: secretField
                objectName: "secretField"
                width: parent.width
                echoMode: TextInput.Password
                placeholderText: "Password or recovery key"
                Accessible.name: "Password or recovery key"
            }
        }
    }

    Rectangle {
        id: ssdNoticeCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: unlockCard.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        height: visible ? noticeRow.implicitHeight + Theme.space.md * 2 : 0
        visible: page.needsAcknowledgement
        radius: Theme.radius.card
        color: page.tokens.warningSurface

        Row {
            id: noticeRow
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.margins: Theme.space.md
            spacing: Theme.space.md

            Text {
                id: ssdNotice
                objectName: "ssdNotice"
                width: parent.width - (ssdAck.visible ? ssdAck.width + Theme.space.md : 0)
                visible: page.needsAcknowledgement
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.warning
                textFormat: Text.PlainText
                text: "This drive is an SSD, or we could not confirm it is not. On SSDs, deleted files are often erased quickly and may not be recoverable. Recovery is still worth trying."
            }

            Button {
                id: ssdAck
                objectName: "ssdAck"
                anchors.verticalCenter: parent.verticalCenter
                visible: page.needsAcknowledgement && !page.acknowledged
                text: "I understand, continue"
                onClicked: page.acknowledged = true
            }
        }
    }

    Rectangle {
        id: quickCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: ssdNoticeCard.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        height: 112
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border

        Column {
            anchors.left: parent.left
            anchors.right: quickButton.left
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Theme.space.md
            anchors.rightMargin: Theme.space.md
            spacing: Theme.space.xs

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.tokens.text
                textFormat: Text.PlainText
                text: "Quick search"
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: "Checks the drive's file list. Fast. Finds files that are still listed."
            }
        }

        Button {
            id: quickButton
            objectName: "quickStart"
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.md
            anchors.verticalCenter: parent.verticalCenter
            text: "Start quick search"
            enabled: page.canStart
            onClicked: page.startSearch(false)
        }
    }

    Rectangle {
        id: deepCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: quickCard.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.sm
        height: 112
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border

        Column {
            anchors.left: parent.left
            anchors.right: deepButton.left
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: Theme.space.md
            anchors.rightMargin: Theme.space.md
            spacing: Theme.space.xs

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.tokens.text
                textFormat: Text.PlainText
                text: "Deep search"
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: "Also looks through free space for files that were deleted. Takes longer."
            }
        }

        Button {
            id: deepButton
            objectName: "deepStart"
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.md
            anchors.verticalCenter: parent.verticalCenter
            text: "Start deep search"
            enabled: page.canStart
            onClicked: page.startSearch(true)
        }
    }

    Button {
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        text: "Back"
        onClicked: page.StackView.view.pop()
    }
}
