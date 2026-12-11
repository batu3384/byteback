import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

ApplicationWindow {
    id: window
    width: 880
    height: 600
    minimumWidth: 640
    minimumHeight: 480
    visible: true
    title: "Byteback"
    color: window.tokens.window

    readonly property var tokens: Theme.palette(Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)

    DrivesModel {
        id: drivesModel
    }

    ScanController {
        id: scanController
    }

    // Each page is a plain step in one flow. A running scan keeps its page
    // on screen; Cancel is the only way out of it.
    StackView {
        id: stack
        anchors.fill: parent
        initialItem: DrivePage {
            drives: drivesModel
            scan: scanController
        }
    }
}
