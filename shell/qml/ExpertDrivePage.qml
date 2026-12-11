import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

// Expert view of the scanned drive. Technical terms are allowed on this page.
Item {
    id: page
    required property var scan
    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    readonly property var parts: page.scan.partitions
    readonly property var health: page.scan.health
    readonly property bool healthLoaded: page.health.model !== undefined || page.health.error !== undefined
    readonly property bool healthFailed: page.health.error !== undefined
    readonly property real totalSectors: {
        var end = 0
        for (var i = 0; i < page.parts.length; ++i)
            end = Math.max(end, page.parts[i].startSector + page.parts[i].sizeSectors)
        return end
    }
    readonly property var healthRows: page.healthLoaded && !page.healthFailed ? [
        ["Model", page.health.model],
        ["Health", page.health.health],
        ["Temperature", page.health.temperatureC + " °C"],
        ["Power-on hours", page.health.powerOnHours],
        ["Reallocated sectors", page.health.reallocatedSectors],
        ["Pending sectors", page.health.pendingSectors],
        ["Solid state", page.health.isSsd === 1 ? "Yes" : (page.health.isSsd === 0 ? "No" : "Unknown")],
        ["NVMe endurance used", page.health.isNvme ? page.health.percentageUsed + " %" : "Not an NVMe drive"]
    ] : []

    Component.onCompleted: page.scan.loadDriveInfo()

    ScrollView {
        id: scroller
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.bottom: footer.top
        anchors.margins: Theme.space.lg
        contentWidth: availableWidth
        clip: true

        Column {
            width: scroller.availableWidth
            spacing: Theme.space.md

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.title
                font.bold: true
                color: page.tokens.text
                textFormat: Text.PlainText
                text: "Drive details"
            }

            Text {
                width: parent.width
                visible: page.scan.driveInfoLoading
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: "Reading the partition table and SMART health..."
            }

            Rectangle {
                id: diskMap
                width: parent.width
                height: 48
                radius: Theme.radius.control
                color: page.tokens.surfaceMuted
                border.width: 1
                border.color: page.tokens.border

                Repeater {
                    model: page.parts
                    delegate: Rectangle {
                        required property var modelData
                        readonly property real unit: diskMap.width / Math.max(1, page.totalSectors)
                        x: modelData.startSector * unit
                        width: Math.max(2, modelData.sizeSectors * unit)
                        y: 4
                        height: diskMap.height - 8
                        radius: Theme.radius.control
                        color: page.tokens.accent
                        opacity: modelData.active ? 1 : 0.6
                    }
                }
            }

            Text {
                width: parent.width
                visible: !page.scan.driveInfoLoading
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                font.bold: true
                color: page.scan.partitionError.length > 0 ? page.tokens.danger : page.tokens.text
                textFormat: Text.PlainText
                text: page.scan.partitionError.length > 0 ? page.scan.partitionError :
                      (page.parts.length === 0 ? "No partition table found on this source" :
                       page.parts.length + " partition(s)")
            }

            Repeater {
                model: page.parts
                delegate: Rectangle {
                    required property var modelData
                    width: parent.width
                    height: 56
                    radius: Theme.radius.control
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border

                    Column {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.leftMargin: Theme.space.md
                        anchors.rightMargin: Theme.space.md
                        spacing: 2

                        Text {
                            width: parent.width
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: "Partition " + modelData.number + "  " + modelData.type +
                                  (modelData.label.length > 0 ? "  " + modelData.label : "") +
                                  (modelData.active ? "  (active)" : "")
                        }

                        Text {
                            width: parent.width
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: "Starts at sector " + modelData.startSector + ", " +
                                  Format.formatSize(modelData.sizeSectors * 512)
                        }
                    }
                }
            }

            Text {
                width: parent.width
                font.pixelSize: Theme.fontSize.body
                font.bold: true
                color: page.tokens.text
                textFormat: Text.PlainText
                text: "Lost partitions"
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: "Reads the whole source to find partitions the table no longer lists. This can take hours on a large drive."
            }

            Row {
                spacing: Theme.space.sm

                Button {
                    text: "Search whole source"
                    enabled: !page.scan.tools.lostSearching
                    onClicked: page.scan.tools.findLostPartitions(page.scan.sourceId)
                }

                Button {
                    text: "Stop search"
                    enabled: page.scan.tools.lostSearching
                    onClicked: page.scan.tools.stopLostSearch()
                }
            }

            Text {
                width: parent.width
                visible: page.scan.tools.lostSearching
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: "Searching " + page.scan.tools.lostProgress + " %"
            }

            Text {
                width: parent.width
                visible: page.scan.tools.lostError.length > 0
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: page.scan.tools.lostError
            }

            Text {
                width: parent.width
                visible: page.scan.tools.lostPartitions.length > 0
                font.pixelSize: Theme.fontSize.body
                font.bold: true
                color: page.tokens.text
                textFormat: Text.PlainText
                text: page.scan.tools.lostPartitions.length + " lost partition(s) found"
            }

            Repeater {
                model: page.scan.tools.lostPartitions
                delegate: Text {
                    required property var modelData
                    width: parent.width
                    wrapMode: Text.WordWrap
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: "Lost partition " + modelData.number + "  " + modelData.type +
                          "  starts at sector " + modelData.startSector + ", " +
                          Format.formatSize(modelData.sizeSectors * 512)
                }
            }

            Rectangle {
                width: parent.width
                height: healthColumn.implicitHeight + Theme.space.md * 2
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: healthColumn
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
                        text: "SMART health"
                    }

                    Text {
                        width: parent.width
                        visible: page.healthFailed
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.healthFailed ? page.health.error : ""
                    }

                    Repeater {
                        model: page.healthRows
                        delegate: Text {
                            required property var modelData
                            width: healthColumn.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: modelData[0] + ": " + modelData[1]
                        }
                    }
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
            text: "Create disk image"
            onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertImagePage.qml"), {scan: page.scan})
        }

        Button {
            text: "Reload"
            enabled: !page.scan.driveInfoLoading
            onClicked: page.scan.loadDriveInfo()
        }

        Button {
            text: "Back to results"
            onClicked: page.StackView.view.pop()
        }
    }
}
