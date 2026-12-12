import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Crisp monochrome-precision checkbox.
CheckBox {
    id: cb
    required property var tokens

    spacing: 8
    padding: 3
    hoverEnabled: true

    HoverHandler {
        cursorShape: cb.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    indicator: Rectangle {
        implicitWidth: 16
        implicitHeight: 16
        x: cb.leftPadding
        y: parent.height / 2 - height / 2
        radius: 4
        color: cb.checked ? cb.tokens.primaryBg : (cb.hovered ? cb.tokens.surfaceHover : cb.tokens.surfaceElevated)
        border.width: cb.visualFocus ? 2 : (cb.checked ? 0 : 1.2)
        border.color: cb.visualFocus ? cb.tokens.focus : cb.tokens.borderStrong

        Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

        AppIcon {
            anchors.centerIn: parent
            visible: cb.checked
            name: "check"
            size: 11
            strokeWidth: 2.6
            color: cb.tokens.primaryFg
        }
    }

    contentItem: Text {
        visible: cb.text.length > 0
        text: cb.text
        font.pixelSize: Theme.fontSize.body
        color: cb.enabled ? cb.tokens.text : cb.tokens.textMuted
        verticalAlignment: Text.AlignVCenter
        leftPadding: cb.indicator.width + cb.spacing
        textFormat: Text.PlainText
    }
}
