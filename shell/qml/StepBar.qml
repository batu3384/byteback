import QtQuick
import "Theme.js" as Theme

// Restrained macOS/Linear-style inline breadcrumb stepper.
Item {
    id: bar
    property int currentStep: 0
    required property var tokens

    readonly property var steps: [
        qsTr("Drive"),
        qsTr("Search"),
        qsTr("Results"),
        qsTr("Recover")
    ]

    implicitWidth: stepRow.implicitWidth
    implicitHeight: 24

    Row {
        id: stepRow
        anchors.verticalCenter: parent.verticalCenter
        spacing: 6

        Repeater {
            model: bar.steps.length

            Row {
                required property int index
                readonly property bool isDone: index < bar.currentStep
                readonly property bool isActive: index === bar.currentStep
                spacing: 6

                Rectangle {
                    width: 6
                    height: 6
                    radius: 3
                    anchors.verticalCenter: parent.verticalCenter
                    color: isDone ? bar.tokens.success
                         : isActive ? bar.tokens.accent
                         : bar.tokens.stepIdle
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: Theme.fontSize.caption
                    font.weight: isActive ? Font.DemiBold : Font.Normal
                    color: isActive ? bar.tokens.text
                         : isDone ? bar.tokens.textSecondary
                         : bar.tokens.textMuted
                    textFormat: Text.PlainText
                    text: bar.steps[index]
                }

                AppIcon {
                    visible: index < bar.steps.length - 1
                    anchors.verticalCenter: parent.verticalCenter
                    name: "chevronRight"
                    size: 12
                    color: bar.tokens.stepIdle
                }
            }
        }
    }
}
