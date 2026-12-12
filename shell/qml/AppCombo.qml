import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Cohesive studio dropdown matching Carbon/Alabaster tokens in both box and menu.
ComboBox {
    id: combo
    required property var tokens
    property bool compact: false

    topInset: 0
    bottomInset: 0
    leftInset: 0
    rightInset: 0
    implicitHeight: compact ? 30 : 34
    leftPadding: 11
    rightPadding: 28
    font.pixelSize: compact ? Theme.fontSize.caption : Theme.fontSize.body

    HoverHandler {
        cursorShape: combo.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    background: Rectangle {
        radius: Theme.radius.control
        color: combo.hovered || combo.pressed ? combo.tokens.surfaceHover : combo.tokens.surfaceElevated
        border.width: combo.activeFocus || combo.popup.visible ? 1.5 : 1
        border.color: combo.activeFocus || combo.popup.visible ? combo.tokens.focus
                    : combo.hovered ? combo.tokens.borderStrong
                    : combo.tokens.border

        Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
    }

    indicator: AppIcon {
        x: combo.width - width - 9
        y: (combo.height - height) / 2
        name: "chevronDown"
        size: 14
        color: combo.tokens.textMuted
    }

    contentItem: Text {
        leftPadding: 0
        rightPadding: 4
        text: combo.displayText
        font: combo.font
        color: combo.enabled ? combo.tokens.text : combo.tokens.textMuted
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
        textFormat: Text.PlainText
    }

    delegate: ItemDelegate {
        id: del
        required property var modelData
        required property int index
        width: combo.width - 8
        height: 32
        highlighted: combo.highlightedIndex === index

        background: Rectangle {
            radius: 5
            color: del.highlighted || del.hovered ? combo.tokens.surfaceHover : "transparent"
        }

        contentItem: Text {
            text: combo.textRole ? (modelData[combo.textRole] !== undefined ? modelData[combo.textRole] : "") : String(modelData)
            font.pixelSize: Theme.fontSize.body
            font.weight: combo.currentIndex === del.index ? Font.DemiBold : Font.Normal
            color: combo.currentIndex === del.index ? combo.tokens.text : combo.tokens.textSecondary
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
            textFormat: Text.PlainText
        }
    }

    popup: Popup {
        y: combo.height + 4
        width: combo.width
        implicitHeight: Math.min(280, contentItem.implicitHeight + 8)
        padding: 4

        background: Rectangle {
            radius: Theme.radius.card
            color: combo.tokens.surface
            border.width: 1
            border.color: combo.tokens.borderStrong
        }

        contentItem: ListView {
            clip: true
            implicitHeight: contentHeight
            model: combo.popup.visible ? combo.delegateModel : null
            currentIndex: combo.highlightedIndex
            spacing: 2
            ScrollBar.vertical: ScrollBar {}
        }
    }
}
