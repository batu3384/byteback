import QtQuick
import "Theme.js" as Theme

// Minimal rectangular tag badge — restrained typography, never loud neon pills.
Rectangle {
    id: badge
    property string text: ""
    property color bgColor: "transparent"
    property color fgColor: "transparent"
    property color borderColor: "transparent"

    implicitWidth: label.implicitWidth + 12
    implicitHeight: Math.max(20, label.implicitHeight + 5)
    radius: 5
    color: bgColor
    border.width: borderColor.a > 0 ? 1 : 0
    border.color: borderColor

    Text {
        id: label
        anchors.centerIn: parent
        font.pixelSize: 11
        font.weight: Font.Medium
        color: badge.fgColor
        textFormat: Text.PlainText
        text: badge.text
    }
}
