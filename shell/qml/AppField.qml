import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Recessed studio input with leading icon and crisp focus ring.
TextField {
    id: field
    required property var tokens
    property string iconName: ""

    topInset: 0
    bottomInset: 0
    leftInset: 0
    rightInset: 0
    implicitHeight: 34
    leftPadding: iconName.length > 0 ? 32 : 11
    rightPadding: 11
    topPadding: 0
    bottomPadding: 0
    verticalAlignment: TextInput.AlignVCenter
    font.pixelSize: Theme.fontSize.body
    color: tokens.text
    placeholderTextColor: tokens.textMuted
    selectionColor: tokens.accentSoft
    selectedTextColor: tokens.text
    selectByMouse: true

    AppIcon {
        visible: field.iconName.length > 0
        anchors.left: parent.left
        anchors.leftMargin: 10
        anchors.verticalCenter: parent.verticalCenter
        name: field.iconName
        size: 14
        color: field.activeFocus ? field.tokens.text : field.tokens.textMuted
    }

    background: Rectangle {
        radius: Theme.radius.control
        color: field.activeFocus ? field.tokens.surface : field.tokens.surfaceElevated
        border.width: field.activeFocus ? 1.5 : 1
        border.color: field.activeFocus ? field.tokens.focus
                    : field.hovered ? field.tokens.borderStrong
                    : field.tokens.border

        Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }
    }
}
