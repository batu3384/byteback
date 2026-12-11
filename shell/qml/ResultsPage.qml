import QtQuick
import QtQuick.Controls
import QtCore
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)

    Settings {
        id: settings
        category: "Interface"
        property bool expertMode: false
    }
    readonly property int generation: page.scan.resultsModel.generation
    readonly property var selectedRow: grid.currentIndex >= 0 ? page.scan.resultsModel.rowAt(grid.currentIndex) : ({})

    Component.onCompleted: page.scan.resultsModel.reload()

    Connections {
        target: page.scan.resultsModel
        function onPageChanged() {
            grid.currentIndex = -1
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
            text: "Files found"
        }

        Text {
            width: parent.width
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: page.scan.resultsModel.totalCount + " files in this search · " +
                  page.scan.resultsModel.selectedCount + " selected"
        }

        Row {
            id: loadErrorNotice
            visible: page.scan.resultsModel.loadFailed
            spacing: Theme.space.md

            Text {
                anchors.verticalCenter: parent.verticalCenter
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: "Could not load this page of files."
            }

            Button {
                text: "Try again"
                onClicked: page.scan.resultsModel.reload()
            }
        }
    }

    GridView {
        id: grid
        anchors.left: parent.left
        anchors.right: pane.left
        anchors.top: heading.bottom
        anchors.bottom: footer.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.md
        anchors.topMargin: Theme.space.md
        anchors.bottomMargin: Theme.space.md
        clip: true
        focus: true
        cellWidth: 176
        cellHeight: 188
        model: page.scan.resultsModel

        delegate: Rectangle {
            width: grid.cellWidth - Theme.space.sm
            height: grid.cellHeight - Theme.space.sm
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: GridView.isCurrentItem ? 2 : 1
            border.color: GridView.isCurrentItem ? page.tokens.focus : page.tokens.border
            Accessible.role: Accessible.ListItem
            Accessible.name: name

            Rectangle {
                id: thumbFrame
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: Theme.space.sm
                height: 120
                radius: Theme.radius.control
                color: page.tokens.placeholder
                clip: true

                Image {
                    id: thumb
                    anchors.fill: parent
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    sourceSize.width: 160
                    sourceSize.height: 160
                    source: "image://preview/" + fileId + "/" + page.generation
                }

                Text {
                    anchors.centerIn: parent
                    width: parent.width - Theme.space.sm * 2
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    visible: thumb.status === Image.Error
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: "No preview"
                }
            }

            Text {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                anchors.margins: Theme.space.sm
                elide: Text.ElideMiddle
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.text
                textFormat: Text.PlainText
                text: name
            }

            MouseArea {
                anchors.fill: parent
                onClicked: grid.currentIndex = index
            }

            CheckBox {
                anchors.top: parent.top
                anchors.right: parent.right
                anchors.margins: Theme.space.xs
                checked: selected
                Accessible.name: "Select " + name
                onToggled: page.scan.resultsModel.toggleSelected(index)
            }
        }
    }

    Row {
        id: headerActions
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Select all on this page"
            enabled: grid.count > 0
            onClicked: page.scan.resultsModel.setPageSelected(true)
        }

        Button {
            text: "Expert view"
            visible: settings.expertMode
            enabled: grid.currentIndex >= 0
            onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertPage.qml"), {
                scan: page.scan,
                row: page.selectedRow
            })
        }

        Button {
            text: "Drive details"
            visible: settings.expertMode
            onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertDrivePage.qml"), {scan: page.scan})
        }

        Button {
            text: "Table view"
            visible: settings.expertMode
            onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertResultsPage.qml"), {scan: page.scan})
        }
    }

    PreviewPane {
        id: pane
        anchors.top: heading.bottom
        anchors.right: parent.right
        anchors.bottom: footer.top
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: Theme.space.md
        anchors.bottomMargin: Theme.space.md
        width: 280
        row: page.selectedRow
        generation: page.generation
    }

    Text {
        anchors.centerIn: grid
        width: grid.width - Theme.space.xl * 2
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: grid.count === 0
        font.pixelSize: Theme.fontSize.body
        color: page.tokens.textMuted
        textFormat: Text.PlainText
        text: page.scan.state === ScanController.Completed && page.scan.resultsModel.totalCount === 0 ?
                  "No recoverable files were found on this drive." :
                  page.scan.resultsModel.totalCount > 0 ? "Loading files…" :
                  "Files will appear here as they are found."
    }

    Row {
        id: footer
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Previous page"
            enabled: page.scan.resultsModel.hasPrev
            onClicked: page.scan.resultsModel.prevPage()
        }

        Text {
            anchors.verticalCenter: parent.verticalCenter
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: "Page " + (page.scan.resultsModel.pageIndex + 1)
        }

        Button {
            text: "Next page"
            enabled: page.scan.resultsModel.hasNext
            onClicked: page.scan.resultsModel.nextPage()
        }
    }

    Row {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Theme.space.lg
        spacing: Theme.space.sm

        Button {
            text: "Recover selected"
            enabled: page.scan.resultsModel.selectedCount > 0
            onClicked: page.StackView.view.push(Qt.resolvedUrl("RecoveryPage.qml"), {scan: page.scan})
        }

        Button {
            text: "Back to start"
            onClicked: page.StackView.view.pop(null)
        }
    }
}
