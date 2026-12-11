import QtQuick
import QtQuick.Controls

ApplicationWindow {
    id: window
    width: 760
    height: 520
    visible: true
    title: "Byteback"
    color: "#f3f3f3"

    DrivesModel {
        id: drivesModel
    }

    ScanController {
        id: scanController
    }

    // Pages offer Back only when no scan is running; while one runs, Cancel
    // is the only exit.
    StackView {
        id: stack
        anchors.fill: parent
        initialItem: DrivePage {
            drives: drivesModel
            scan: scanController
        }
    }
}
