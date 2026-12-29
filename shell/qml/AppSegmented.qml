import QtQuick
import "Theme.js" as Theme

// Precision desktop segmented switcher & underline tab strip.
// Supports variant: "pill" (recessed segmented control) or "underline" (Linear/macOS tab strip).
Item {
    id: root
    required property var tokens
    // Array of { value: <any>, label: string, icon?: string, count?: string|number }
    property var items: []
    property var currentValue: ""
    property string variant: "underline"
    property bool compact: false
    property bool enabled: true
    property bool stretch: variant === "pill"

    signal activated(var value)

    implicitHeight: variant === "underline" ? 34 : (compact ? 28 : 30)
    implicitWidth: variant === "underline" ? underlineRow.implicitWidth : pillRow.implicitWidth + 6
    opacity: enabled ? 1.0 : 0.45

    // Underline Tab Strip Variant
    Item {
        visible: root.variant === "underline"
        anchors.fill: parent

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: root.tokens.borderSubtle
        }

        Flickable {
            anchors.fill: parent
            contentWidth: underlineRow.implicitWidth
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Row {
                id: underlineRow
                height: parent.height
                spacing: 2

                Repeater {
                    model: root.items

                    delegate: Item {
                        required property var modelData
                        readonly property bool active: root.currentValue === modelData.value
                        readonly property bool hasIcon: (modelData.icon || "").length > 0
                        readonly property bool hasCount: modelData.count !== undefined && String(modelData.count).length > 0
                        width: tabContent.implicitWidth + 18
                        height: parent.height

                        Rectangle {
                            anchors.fill: parent
                            anchors.bottomMargin: 3
                            radius: 6
                            color: tabHover.hovered && !active ? root.tokens.surfaceHover : "transparent"

                            Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                        }

                        Row {
                            id: tabContent
                            anchors.centerIn: parent
                            spacing: 6

                            AppIcon {
                                visible: hasIcon
                                anchors.verticalCenter: parent.verticalCenter
                                name: modelData.icon || "file"
                                size: 13
                                color: active ? root.tokens.text : root.tokens.textMuted
                            }

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.caption
                                font.weight: active ? Font.DemiBold : Font.Normal
                                color: active ? root.tokens.text : root.tokens.textSecondary
                                textFormat: Text.PlainText
                                text: modelData.label || ""
                            }

                            Text {
                                visible: hasCount
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.micro
                                font.weight: active ? Font.Medium : Font.Normal
                                color: active ? root.tokens.textSecondary : root.tokens.textMuted
                                textFormat: Text.PlainText
                                text: hasCount ? String(modelData.count) : ""
                            }
                        }

                        Rectangle {
                            visible: active
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            anchors.leftMargin: 6
                            anchors.rightMargin: 6
                            height: 2
                            radius: 1
                            color: root.tokens.accent
                        }

                        HoverHandler {
                            id: tabHover
                            cursorShape: root.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                        }

                        TapHandler {
                            enabled: root.enabled
                            onTapped: root.activated(modelData.value)
                        }
                    }
                }
            }
        }
    }

    // Recessed Pill Segmented Control Variant
    Rectangle {
        visible: root.variant === "pill"
        anchors.fill: parent
        radius: Theme.radius.control
        color: root.tokens.surfaceMuted
        border.width: 1
        border.color: root.tokens.borderSubtle

        Row {
            id: pillRow
            anchors.fill: parent
            anchors.margins: 2
            spacing: 2

            Repeater {
                model: root.items

                delegate: Rectangle {
                    required property var modelData
                    readonly property bool active: root.currentValue === modelData.value
                    readonly property bool hasIcon: (modelData.icon || "").length > 0
                    readonly property bool hasLabel: (modelData.label || "").length > 0
                    width: root.stretch
                           ? Math.max(24, (pillRow.width - Math.max(0, root.items.length - 1) * 2) / Math.max(1, root.items.length))
                           : (segContent.implicitWidth + (hasLabel ? 16 : 12))
                    height: pillRow.height
                    radius: 5
                    color: active ? root.tokens.surface
                         : (segHover.hovered && root.enabled ? root.tokens.surfaceHover : "transparent")
                    border.width: active ? 1 : 0
                    border.color: root.tokens.border

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Row {
                        id: segContent
                        anchors.centerIn: parent
                        spacing: 4

                        AppIcon {
                            visible: hasIcon
                            anchors.verticalCenter: parent.verticalCenter
                            name: modelData.icon || "file"
                            size: root.compact ? 11 : 13
                            color: active ? root.tokens.text : root.tokens.textMuted
                        }

                        Text {
                            visible: hasLabel
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: root.compact ? Theme.fontSize.micro : Theme.fontSize.caption
                            font.weight: active ? Font.DemiBold : Font.Normal
                            color: active ? root.tokens.text : root.tokens.textMuted
                            textFormat: Text.PlainText
                            text: modelData.label || ""
                        }
                    }

                    HoverHandler {
                        id: segHover
                        cursorShape: root.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                    }

                    TapHandler {
                        enabled: root.enabled
                        onTapped: root.activated(modelData.value)
                    }
                }
            }
        }
    }
}
