import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Tactile desktop button inheriting QtQuick.Controls.Button.
// Stable bounds on press (zero jitter), subtle 1px top specular bevel, optional
// leading/trailing icons and optional accent status dot.
Button {
    id: control
    required property var tokens
    // "primary", "secondary", "ghost", "danger", "pill"
    property string variant: highlighted ? "primary" : "secondary"
    property string iconName: ""
    property string trailingIcon: ""
    property bool compact: false
    property bool badgeDot: false
    property int iconSize: compact ? 13 : 14

    readonly property bool isPrimary: variant === "primary" || (highlighted && variant !== "pill" && variant !== "danger")
    readonly property bool isPill: variant === "pill"
    readonly property bool isGhost: variant === "ghost"
    readonly property bool isDanger: variant === "danger"
    readonly property bool isSelectedPill: isPill && (checked || highlighted)

    topInset: 0
    bottomInset: 0
    leftInset: 0
    rightInset: 0
    leftPadding: text.length > 0 ? (compact ? 10 : 13) : 7
    rightPadding: leftPadding
    topPadding: 0
    bottomPadding: 0
    implicitHeight: compact ? 28 : 32
    implicitWidth: Math.max(compact ? 28 : 32, contentRow.implicitWidth + leftPadding + rightPadding)
    hoverEnabled: true
    opacity: enabled ? 1.0 : 0.42

    readonly property color fgColor: {
        if (isPrimary) return tokens.primaryFg
        if (isSelectedPill) return tokens.text
        if (isDanger) return tokens.danger
        if (isGhost) return hovered ? tokens.text : tokens.textSecondary
        return tokens.text
    }

    HoverHandler {
        cursorShape: control.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    background: Rectangle {
        radius: control.isPill ? Theme.radius.pill : Theme.radius.control
        color: {
            if (control.isPrimary) {
                if (control.down) return control.tokens.primaryPressed
                if (control.hovered) return control.tokens.primaryHover
                return control.tokens.primaryBg
            }
            if (control.isSelectedPill) {
                return control.tokens.surfaceActive
            }
            if (control.isDanger) {
                if (control.down) return control.tokens.dangerSurface
                return control.hovered ? control.tokens.dangerSurface : "transparent"
            }
            if (control.isGhost) {
                if (control.down) return control.tokens.surfaceActive
                if (control.hovered) return control.tokens.surfaceHover
                return "transparent"
            }
            if (control.down) return control.tokens.surfaceActive
            if (control.hovered) return control.tokens.surfaceHover
            return control.tokens.surfaceElevated
        }
        border.width: control.visualFocus ? 2 : (control.isPrimary || (control.isGhost && !control.hovered) ? 0 : 1)
        border.color: {
            if (control.visualFocus) return control.tokens.focus
            if (control.isSelectedPill) return control.tokens.borderStrong
            if (control.isDanger) return control.tokens.dangerBorder
            if (control.hovered) return control.tokens.borderStrong
            return control.tokens.border
        }

        // Tactile 1px top specular highlight on elevated secondary controls
        Rectangle {
            visible: !control.isGhost && !control.down && !control.isPrimary
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.leftMargin: 1
            anchors.rightMargin: 1
            anchors.topMargin: 1
            height: 1
            radius: parent.radius
            color: control.tokens.specular
        }

        Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
        Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }
    }

    contentItem: Item {
        implicitWidth: contentRow.implicitWidth
        implicitHeight: contentRow.implicitHeight

        Row {
            id: contentRow
            anchors.centerIn: parent
            spacing: 6

            AppIcon {
                visible: control.iconName.length > 0
                anchors.verticalCenter: parent.verticalCenter
                name: control.iconName
                size: control.iconSize
                color: control.fgColor
            }

            Text {
                visible: control.text.length > 0
                anchors.verticalCenter: parent.verticalCenter
                text: control.text
                font.pixelSize: control.compact ? Theme.fontSize.caption : Theme.fontSize.body
                font.weight: control.isPrimary || control.isSelectedPill ? Font.DemiBold : Font.Medium
                color: control.fgColor
                textFormat: Text.PlainText
                elide: Text.ElideRight
            }

            Rectangle {
                visible: control.badgeDot
                width: 6
                height: 6
                radius: 3
                anchors.verticalCenter: parent.verticalCenter
                color: control.tokens.accent
            }

            AppIcon {
                visible: control.trailingIcon.length > 0
                anchors.verticalCenter: parent.verticalCenter
                name: control.trailingIcon
                size: control.iconSize
                color: control.fgColor
            }
        }
    }
}
