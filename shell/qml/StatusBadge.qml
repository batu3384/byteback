import QtQuick
import "Theme.js" as Theme

// Minimal rectangular tag badge — restrained typography, optional leading status dot.
Rectangle {
    id: badge
    property string text: ""
    property color bgColor: "transparent"
    property color fgColor: "transparent"
    property color borderColor: "transparent"
    property color dotColor: "transparent"

    implicitWidth: contentRow.implicitWidth + 12
    implicitHeight: Math.max(20, contentRow.implicitHeight + 4)
    radius: 5
    color: bgColor
    border.width: borderColor.a > 0 ? 1 : 0
    border.color: borderColor

    Row {
        id: contentRow
        anchors.centerIn: parent
        spacing: 5

        Rectangle {
            visible: badge.dotColor.a > 0
            width: 6
            height: 6
            radius: 3
            anchors.verticalCenter: parent.verticalCenter
            color: badge.dotColor
        }

        Text {
            id: label
            anchors.verticalCenter: parent.verticalCenter
            font.pixelSize: 11
            font.weight: Font.Medium
            color: badge.fgColor
            textFormat: Text.PlainText
            text: badge.text
        }
    }
}
