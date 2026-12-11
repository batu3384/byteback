import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

// RAID layout check for a set of member images. Technical terms are allowed here.
Item {
    id: page
    required property var scan
    readonly property var tools: page.scan.tools
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    property var members: []
    readonly property var report: page.tools.raidReport

    function pathOf(url) {
        return decodeURIComponent(url.toString().replace(/^file:\/\/\//, ""))
    }

    FileDialog {
        id: memberDialog
        title: "Choose the member images of the RAID set"
        fileMode: FileDialog.OpenFiles
        onAccepted: {
            var chosen = []
            for (var i = 0; i < selectedFiles.length; ++i)
                chosen.push(page.pathOf(selectedFiles[i]))
            page.members = chosen
        }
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
            text: "RAID layout"
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Choose the images of every member disk (2 to 16, all the same size). A RAID set can be scanned in this release; recovery, previews and imaging of a RAID set are not available yet."
        }
    }

    Column {
        id: body
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        spacing: Theme.space.sm

        Button {
            text: "Choose member images"
            enabled: !page.tools.raidSearching
            onClicked: memberDialog.open()
        }

        Text {
            width: parent.width
            wrapMode: Text.WrapAnywhere
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.text
            textFormat: Text.PlainText
            text: page.members.length > 0 ? page.members.length + " member(s): " + page.members.join(", ") : "No members chosen"
        }

        Button {
            text: "Check layout"
            enabled: !page.tools.raidSearching && page.members.length >= 2 && page.members.length <= 16
            onClicked: page.tools.detectRaid(page.members)
        }

        Text {
            width: parent.width
            visible: page.tools.raidSearching
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Checking the layout..."
        }

        Text {
            width: parent.width
            visible: page.tools.raidError.length > 0
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.danger
            textFormat: Text.PlainText
            text: page.tools.raidError
        }

        Text {
            width: parent.width
            visible: page.report.valid === false
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            font.bold: true
            color: page.tokens.text
            textFormat: Text.PlainText
            text: "No RAID layout reached the confidence floor for these members."
        }

        Button {
            text: "Scan this RAID set"
            visible: page.report.valid === true
            enabled: !page.tools.raidSearching && page.members.length >= 2
            onClicked: {
                page.scan.startScan("raid:" + page.members.join("|"), true)
                page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
            }
        }

        Rectangle {
            width: parent.width
            visible: page.report.valid === true
            height: reportColumn.implicitHeight + Theme.space.md * 2
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Column {
                id: reportColumn
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: Theme.space.md
                spacing: Theme.space.xs

                Text {
                    width: parent.width
                    font.pixelSize: Theme.fontSize.body
                    font.bold: true
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: "Layout: " + page.report.level
                }

                Text {
                    width: parent.width
                    font.pixelSize: Theme.fontSize.body
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: "Stripe size: " + page.report.stripeBytes + " bytes"
                }

                Text {
                    width: parent.width
                    font.pixelSize: Theme.fontSize.body
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: "Confidence: " + Number(page.report.confidence).toFixed(2) +
                          (page.report.filesystemConfirmed ? ", a known filesystem is visible" : ", no known filesystem visible")
                }

                Text {
                    width: parent.width
                    wrapMode: Text.WordWrap
                    font.pixelSize: Theme.fontSize.body
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: "Member order in the set: " + page.report.memberOrder.join(", ")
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
            text: "Back"
            enabled: !page.tools.raidSearching
            onClicked: page.StackView.view.pop()
        }
    }
}
