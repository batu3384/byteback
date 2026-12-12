import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Restrained precision toggle switch.
Switch {
    id: sw
    required property var tokens

    hoverEnabled: true
    spacing: 9
    padding: 2

    HoverHandler {
        cursorShape: sw.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    indicator: Rectangle {
        implicitWidth: 34
        implicitHeight: 20
        x: sw.leftPadding
        y: parent.height / 2 - height / 2
        radius: Theme.radius.pill
        color: sw.checked ? sw.tokens.accent : sw.tokens.surfaceMuted
        border.width: sw.visualFocus ? 2 : 1
        border.color: sw.visualFocus ? sw.tokens.focus
                    : sw.checked ? sw.tokens.accent
                    : sw.tokens.borderStrong

        Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

        Rectangle {
            x: sw.checked ? parent.width - width - 3 : 3
            y: (parent.height - height) / 2
            width: 14
            height: 14
            radius: Theme.radius.pill
            color: sw.checked ? sw.tokens.onAccent : sw.tokens.textMuted

            Behavior on x { NumberAnimation { duration: Theme.anim.fast; easing.type: Easing.OutCubic } }
        }
    }

    contentItem: Text {
        visible: sw.text.length > 0
        text: sw.text
        font.pixelSize: Theme.fontSize.caption
        font.weight: Font.Medium
        color: sw.tokens.textSecondary
        verticalAlignment: Text.AlignVCenter
        leftPadding: sw.indicator.width + sw.spacing
        textFormat: Text.PlainText
    }
}
