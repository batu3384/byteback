import QtQuick
import QtQuick.Controls

Item {
    id: page
    required property var scan
    required property string driveId
    required property string driveLabel
    required property int isSsd

    // An SSD, or a drive we cannot confirm is not one, needs an explicit
    // acknowledgement before any search starts.
    readonly property bool needsAcknowledgement: page.isSsd !== 0
    property bool acknowledged: !page.needsAcknowledgement

    function startSearch(deep) {
        page.scan.startScan(page.driveId, deep)
        page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
    }

    Text {
        id: title
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: 16
        font.bold: true
        font.pixelSize: 22
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: "Choose a search"
    }

    Text {
        id: subtitle
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: title.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        elide: Text.ElideRight
        color: "#555555"
        textFormat: Text.PlainText
        text: page.driveLabel
    }

    Row {
        id: ssdRow
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: subtitle.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 10
        height: visible ? implicitHeight : 0
        visible: page.needsAcknowledgement
        spacing: 12

        Text {
            width: parent.width - (ackButton.visible ? ackButton.width + parent.spacing : 0)
            objectName: "ssdNotice"
            wrapMode: Text.WordWrap
            color: "#8a5a00"
            textFormat: Text.PlainText
            text: "This drive is an SSD, or we could not confirm it is not. On SSDs, deleted files are often erased quickly and may not be recoverable. Recovery is still worth trying."
        }

        Button {
            id: ackButton
            objectName: "ssdAck"
            visible: !page.acknowledged
            text: "I understand, continue"
            onClicked: page.acknowledged = true
        }
    }

    Rectangle {
        id: quickCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: ssdRow.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 16
        height: 104
        radius: 6
        color: "#ffffff"

        Column {
            anchors.left: parent.left
            anchors.right: quickButton.left
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: 14
            anchors.rightMargin: 14
            spacing: 6

            Text {
                width: parent.width
                font.bold: true
                textFormat: Text.PlainText
                text: "Quick search"
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                color: "#555555"
                textFormat: Text.PlainText
                text: "Checks the drive's file list. Fast. Finds files that are still listed."
            }
        }

        Button {
            id: quickButton
            objectName: "quickStart"
            anchors.right: parent.right
            anchors.rightMargin: 14
            anchors.verticalCenter: parent.verticalCenter
            text: "Start quick search"
            enabled: page.acknowledged
            onClicked: page.startSearch(false)
        }
    }

    Rectangle {
        id: deepCard
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: quickCard.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 10
        height: 104
        radius: 6
        color: "#ffffff"

        Column {
            anchors.left: parent.left
            anchors.right: deepButton.left
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: 14
            anchors.rightMargin: 14
            spacing: 6

            Text {
                width: parent.width
                font.bold: true
                textFormat: Text.PlainText
                text: "Deep search"
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                color: "#555555"
                textFormat: Text.PlainText
                text: "Also looks through free space for files that were deleted. Takes longer."
            }
        }

        Button {
            id: deepButton
            objectName: "deepStart"
            anchors.right: parent.right
            anchors.rightMargin: 14
            anchors.verticalCenter: parent.verticalCenter
            text: "Start deep search"
            enabled: page.acknowledged
            onClicked: page.startSearch(true)
        }
    }

    Button {
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.leftMargin: 16
        anchors.bottomMargin: 16
        text: "Back"
        onClicked: page.StackView.view.pop()
    }
}
