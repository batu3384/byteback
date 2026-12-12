import QtQuick
import "Theme.js" as Theme

// Sleek themed pill progress track with smooth animated fill and indeterminate sweep.
Item {
    id: bar
    required property var tokens
    property real value: 0
    property real from: 0
    property real to: 1
    property bool indeterminate: false
    property color fillColor: tokens.accent
    property int barHeight: 8

    implicitHeight: barHeight
    height: barHeight

    readonly property real ratio: {
        var span = to - from
        if (span <= 0) return 0
        return Math.max(0, Math.min(1, (value - from) / span))
    }

    Rectangle {
        anchors.fill: parent
        radius: Theme.radius.pill
        color: bar.tokens.surfaceMuted
        clip: true

        Rectangle {
            visible: !bar.indeterminate
            height: parent.height
            width: parent.width * bar.ratio
            radius: Theme.radius.pill
            color: bar.fillColor

            Behavior on width {
                NumberAnimation { duration: Theme.anim.normal; easing.type: Easing.OutCubic }
            }
        }

        Rectangle {
            id: runner
            visible: bar.indeterminate
            height: parent.height
            width: Math.max(48, parent.width * 0.28)
            radius: Theme.radius.pill
            color: bar.fillColor

            SequentialAnimation on x {
                running: bar.visible && bar.indeterminate
                loops: Animation.Infinite
                NumberAnimation {
                    from: -runner.width
                    to: bar.width
                    duration: 1150
                    easing.type: Easing.InOutQuad
                }
            }
        }
    }
}
