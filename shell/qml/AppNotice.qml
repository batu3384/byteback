import QtQuick
import "Theme.js" as Theme

// Restrained inline status strip with a crisp 3px semantic left rail.
// Replaces heavy colored boxes while preserving immediate visual hierarchy.
Rectangle {
    id: notice
    required property var tokens
    // "info", "warning", "danger", "success"
    property string tone: "info"
    property string title: ""
    property string text: ""
    property string actionText: ""
    property string actionIcon: ""
    property string actionVariant: "secondary"
    property bool showAction: actionText.length > 0
    property bool dismissible: false

    signal actionClicked()
    signal dismissed()

    readonly property color railColor: tone === "danger" ? tokens.danger
                                     : tone === "warning" ? tokens.warning
                                     : tone === "success" ? tokens.success
                                     : tokens.accent

    implicitHeight: inner.implicitHeight + 18
    height: visible ? implicitHeight : 0
    radius: Theme.radius.control + 1
    color: tone === "danger" ? tokens.dangerSurface : tokens.surface
    border.width: 1
    border.color: tone === "danger" ? tokens.dangerBorder : tokens.border
    clip: true

    Rectangle {
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        width: 3
        color: notice.railColor
    }

    Item {
        id: inner
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: 15
        anchors.rightMargin: 12
        implicitHeight: Math.max(textCol.implicitHeight, rightActions.implicitHeight)

        Column {
            id: textCol
            anchors.left: parent.left
            anchors.right: rightActions.visible ? rightActions.left : parent.right
            anchors.rightMargin: rightActions.visible ? 12 : 0
            anchors.verticalCenter: parent.verticalCenter
            spacing: 2

            Text {
                visible: notice.title.length > 0
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                font.weight: Font.DemiBold
                color: notice.tone === "danger" ? notice.tokens.danger : notice.tokens.text
                textFormat: Text.PlainText
                text: notice.title
            }

            Text {
                visible: notice.text.length > 0
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: notice.tone === "danger" ? notice.tokens.danger : notice.tokens.textSecondary
                textFormat: Text.PlainText
                text: notice.text
            }
        }

        Row {
            id: rightActions
            visible: notice.showAction || notice.dismissible
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            spacing: 6

            AppButton {
                visible: notice.showAction
                tokens: notice.tokens
                compact: true
                variant: notice.actionVariant
                iconName: notice.actionIcon
                text: notice.actionText
                onClicked: notice.actionClicked()
            }

            AppButton {
                visible: notice.dismissible
                tokens: notice.tokens
                compact: true
                variant: "ghost"
                iconName: "x"
                Accessible.name: qsTr("Dismiss")
                onClicked: notice.dismissed()
            }
        }
    }
}
