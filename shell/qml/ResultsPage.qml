import QtQuick
import QtQuick.Controls
import "Format.js" as Format

Item {
    id: page
    required property var scan

    Component.onCompleted: page.scan.resultsModel.reload()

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
        text: "Files found"
    }

    Row {
        id: loadErrorNotice
        anchors.left: parent.left
        anchors.top: title.bottom
        anchors.leftMargin: 16
        anchors.topMargin: 6
        height: visible ? implicitHeight : 0
        visible: page.scan.resultsModel.loadFailed
        spacing: 12

        Text {
            color: "#a4262c"
            textFormat: Text.PlainText
            text: "Could not load this page of files."
        }

        Button {
            text: "Try again"
            onClicked: page.scan.resultsModel.reload()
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
        model: page.scan.resultsModel
        spacing: 6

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
                    text: path + " • " + Format.formatSize(sizeBytes)
                }
            }
        }
    }

    Row {
        id: pageBar
        anchors.left: parent.left
        anchors.bottom: backButton.bottom
        anchors.leftMargin: 16
        spacing: 8

        Button {
            text: "Previous page"
            enabled: page.scan.resultsModel.hasPrev
            onClicked: page.scan.resultsModel.prevPage()
        }

        Text {
            anchors.verticalCenter: parent.verticalCenter
            color: "#555555"
            textFormat: Text.PlainText
            text: "Page " + (page.scan.resultsModel.pageIndex + 1)
        }

        Button {
            text: "Next page"
            enabled: page.scan.resultsModel.hasNext
            onClicked: page.scan.resultsModel.nextPage()
        }
    }

    Button {
        id: backButton
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: 16
        anchors.bottomMargin: 16
        text: "Back to start"
        onClicked: page.StackView.view.pop(null)
    }
}
