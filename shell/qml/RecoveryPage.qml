import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property bool running: page.scan.recoveryRunning
    readonly property bool cancelled: page.scan.recoveryCancelled
    readonly property bool finished: !page.running && page.scan.recoveryTotal > 0 &&
                                     page.scan.recoveryDone === page.scan.recoveryTotal
    property string destination: ""
    property int savedConflictIndex: 0
    property bool showOnlyFailed: false
    readonly property int failedCount: Math.max(0, page.scan.recoveryTotal - page.scan.recoveredCount - (page.scan.skippedCount || 0))
    readonly property bool destSpaceKnown: page.scan.destAvailableBytes > 0
    readonly property bool destSpaceShort: page.destSpaceKnown && page.scan.selectedTotalBytes > 0 &&
                                           page.scan.selectedTotalBytes > page.scan.destAvailableBytes

    onDestinationChanged: {
        if (page.scan && page.scan.updateDestSpace) {
            page.scan.updateDestSpace(page.destination)
        }
    }

    Component.onCompleted: {
        if (page.scan && !page.scan.recoveryRunning && page.scan.resetRecovery) {
            page.scan.resetRecovery()
        }
    }

    FolderDialog {
        id: folderDialog
        title: qsTr("Choose where to save the recovered files")
        onAccepted: {
            page.destination = page.scan.localPath(selectedFolder)
            if (page.scan && !page.scan.recoveryRunning && page.scan.resetRecovery) {
                page.scan.resetRecovery()
            }
        }
    }

    // Scrollable container: header holds controls & summary so the outcome list never collapses at 540px height.
    ListView {
        id: outcomes
        width: Math.min(parent.width - 56, 920)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.bottom: footerBar.top
        anchors.topMargin: 20
        anchors.bottomMargin: 12
        clip: true
        spacing: 6
        model: page.scan.recoveryResults
        ScrollBar.vertical: ScrollBar {}

        header: Item {
            width: outcomes.width
            height: topCol.implicitHeight + 14

            Column {
                id: topCol
                width: parent.width
                spacing: 16

                StepBar {
                    width: parent.width
                    currentStep: 3
                    tokens: page.tokens
                }

                Column {
                    width: parent.width
                    spacing: 4

                    Text {
                        width: parent.width
                        font.pixelSize: 22
                        font.weight: Font.DemiBold
                        font.letterSpacing: -0.3
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Recover files")
                    }

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("%1 files selected").arg(page.scan.resultsModel.selectedCount)
                    }
                }

                // Destination Folder Picker Card
                Rectangle {
                    id: destinationCard
                    width: parent.width
                    height: destinationRow.implicitHeight + 28
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border

                    Row {
                        id: destinationRow
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins: 16
                        spacing: 14

                        Rectangle {
                            width: 38
                            height: 38
                            radius: 8
                            anchors.verticalCenter: parent.verticalCenter
                            color: page.tokens.surfaceElevated
                            border.width: 1
                            border.color: page.tokens.borderSubtle

                            AppIcon {
                                anchors.centerIn: parent
                                name: "folder"
                                size: 18
                                color: page.tokens.textSecondary
                            }
                        }

                        Column {
                            width: Math.max(120, parent.width - chooseButton.width - 70)
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: 3

                            Text {
                                width: parent.width
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Save recovered files to (choose a different drive)")
                            }

                            Text {
                                width: parent.width
                                wrapMode: Text.WrapAnywhere
                                font.pixelSize: Theme.fontSize.body
                                font.weight: Font.DemiBold
                                color: page.destination.length > 0 ? page.tokens.text : page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: page.destination.length > 0 ? page.destination : qsTr("No folder chosen yet")
                            }

                            Column {
                                width: parent.width
                                spacing: 3
                                visible: page.destination.length > 0 && page.destSpaceKnown

                                Row {
                                    width: parent.width
                                    spacing: 6

                                    Text {
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.destSpaceShort ? page.tokens.danger : page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: page.scan.selectedTotalBytes > 0
                                              ? (page.destSpaceShort
                                                 ? qsTr("Not enough space: %1 needed, %2 free")
                                                   .arg(Format.formatSize(page.scan.selectedTotalBytes))
                                                   .arg(Format.formatSize(page.scan.destAvailableBytes))
                                                 : qsTr("%1 needed · %2 free")
                                                   .arg(Format.formatSize(page.scan.selectedTotalBytes))
                                                   .arg(Format.formatSize(page.scan.destAvailableBytes)))
                                              : qsTr("%1 free").arg(Format.formatSize(page.scan.destAvailableBytes))
                                    }
                                }

                                Rectangle {
                                    width: parent.width
                                    height: 5
                                    radius: 2.5
                                    color: page.tokens.surfaceElevated
                                    border.width: 1
                                    border.color: page.tokens.borderSubtle
                                    visible: page.scan.selectedTotalBytes > 0

                                    Rectangle {
                                        width: Math.min(1.0, page.scan.selectedTotalBytes / page.scan.destAvailableBytes) * parent.width
                                        height: parent.height
                                        radius: 2.5
                                        color: page.destSpaceShort ? page.tokens.danger : page.tokens.accent
                                    }
                                }
                            }
                        }

                        AppButton {
                            id: chooseButton
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "folder"
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("Choose folder")
                            enabled: !page.running
                            onClicked: folderDialog.open()
                        }
                    }
                }

                // Options & Start Card
                Rectangle {
                    width: parent.width
                    height: optFlow.implicitHeight + 28
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border

                    Flow {
                        id: optFlow
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins: 14
                        spacing: 14

                        AppCheck {
                            id: preserveFolders
                            tokens: page.tokens
                            checked: true
                            enabled: !page.running
                            text: qsTr("Keep original folder structure")
                            onToggled: if (!page.running && page.scan.resetRecovery) page.scan.resetRecovery()
                        }

                        AppCheck {
                            id: repairMedia
                            tokens: page.tokens
                            checked: false
                            enabled: !page.running
                            text: qsTr("Attempt repair on damaged photos and videos")
                            Accessible.name: qsTr("Attempt repair on damaged photos and videos")
                            onToggled: if (!page.running && page.scan.resetRecovery) page.scan.resetRecovery()
                        }

                        Row {
                            spacing: 8

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("If a file already exists:")
                            }

                            AppCombo {
                                id: conflictPolicy
                                tokens: page.tokens
                                compact: true
                                width: 164
                                enabled: !page.running
                                model: [qsTr("Rename new file"), qsTr("Skip existing"), qsTr("Replace existing")]
                                Accessible.name: qsTr("Existing file handling")
                                onModelChanged: currentIndex = page.savedConflictIndex
                                onActivated: {
                                    page.savedConflictIndex = currentIndex
                                    if (!page.running && page.scan.resetRecovery) page.scan.resetRecovery()
                                }
                            }
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: page.running ? "danger" : "primary"
                            highlighted: !page.running
                            iconName: page.running ? "stop" : "download"
                            text: page.running ? qsTr("Stop recovery") : (page.finished ? qsTr("Recover again") : qsTr("Start recovery"))
                            enabled: page.running || (page.destination.length > 0 &&
                                     page.scan.resultsModel.selectedCount > 0)
                            onClicked: {
                                if (page.running) {
                                    page.scan.stopRecovery()
                                } else {
                                    page.showOnlyFailed = false
                                    page.scan.startRecovery(page.destination, preserveFolders.checked, conflictPolicy.currentIndex, repairMedia.checked)
                                }
                            }
                        }
                    }
                }

                AppProgress {
                    width: parent.width
                    visible: page.scan.recoveryTotal > 0
                    tokens: page.tokens
                    from: 0
                    to: Math.max(1, page.scan.recoveryTotal)
                    value: page.scan.recoveryDone
                    fillColor: page.cancelled ? page.tokens.warning : (page.finished ? page.tokens.success : page.tokens.accent)
                }

                Flow {
                    width: parent.width
                    visible: page.scan.recoveryTotal > 0
                    spacing: Theme.space.sm

                    StatusBadge {
                        visible: page.cancelled && !page.running
                        text: qsTr("Stopped")
                        bgColor: page.tokens.warningSurface
                        fgColor: page.tokens.warning
                    }

                    StatusBadge {
                        text: page.finished
                              ? qsTr("%1 recovered").arg(page.scan.recoveredCount)
                              : qsTr("%1 of %2 processed").arg(page.scan.recoveryDone).arg(page.scan.recoveryTotal)
                        bgColor: page.tokens.successSurface
                        fgColor: page.tokens.success
                    }

                    StatusBadge {
                        visible: (page.scan.skippedCount || 0) > 0
                        text: qsTr("%1 skipped").arg(page.scan.skippedCount || 0)
                        bgColor: page.tokens.warningSurface
                        fgColor: page.tokens.warning
                    }

                    StatusBadge {
                        visible: page.finished && page.failedCount > 0
                        text: qsTr("%1 not recovered").arg(page.failedCount)
                        bgColor: page.tokens.dangerSurface
                        fgColor: page.tokens.danger
                    }

                    AppButton {
                        visible: page.finished && page.failedCount > 0
                        tokens: page.tokens
                        compact: true
                        variant: page.showOnlyFailed ? "pill" : "secondary"
                        checked: page.showOnlyFailed
                        text: page.showOnlyFailed ? qsTr("Show all") : qsTr("Only failed")
                        onClicked: page.showOnlyFailed = !page.showOnlyFailed
                    }
                }

                Rectangle {
                    width: parent.width
                    visible: page.scan.recoveryError.length > 0
                    height: visible ? recErrText.implicitHeight + 20 : 0
                    radius: Theme.radius.control
                    color: page.tokens.dangerSurface
                    border.width: 1
                    border.color: page.tokens.dangerBorder

                    Text {
                        id: recErrText
                        anchors.fill: parent
                        anchors.margins: 10
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.recoveryError
                    }
                }
            }
        }

        delegate: Rectangle {
            readonly property int kind: (typeof outcomeKind !== "undefined") ? outcomeKind : (recovered ? 1 : 0)
            readonly property bool shown: !page.showOnlyFailed || kind === 0
            visible: shown
            width: outcomes.width
            height: shown ? 58 : 0
            radius: Theme.radius.control
            color: page.tokens.surface
            border.width: 1
            border.color: kind === 1 ? page.tokens.borderSubtle
                        : kind === 2 ? page.tokens.warningBorder
                        : page.tokens.dangerBorder

            Row {
                anchors.fill: parent
                anchors.leftMargin: 14
                anchors.rightMargin: 14
                spacing: 12
                visible: shown

                Rectangle {
                    width: 30
                    height: 30
                    radius: 8
                    anchors.verticalCenter: parent.verticalCenter
                    color: kind === 1 ? page.tokens.successSurface
                         : kind === 2 ? page.tokens.warningSurface
                         : page.tokens.dangerSurface

                    AppIcon {
                        anchors.centerIn: parent
                        name: kind === 1 ? "check" : (kind === 2 ? "info" : "alert")
                        size: 16
                        color: kind === 1 ? page.tokens.success
                             : kind === 2 ? page.tokens.warning
                             : page.tokens.danger
                    }
                }

                Column {
                    width: parent.width - 44
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 2

                    Text {
                        width: parent.width
                        elide: Text.ElideMiddle
                        font.pixelSize: Theme.fontSize.body
                        font.weight: Font.DemiBold
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: name
                    }

                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        font.pixelSize: Theme.fontSize.caption
                        color: kind === 1 ? page.tokens.success
                             : kind === 2 ? page.tokens.warning
                             : page.tokens.danger
                        textFormat: Text.PlainText
                        text: outcome
                    }
                }
            }
        }
    }

    // Anchored Bottom Footer Bar
    Rectangle {
        id: footerBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        height: 60
        color: page.tokens.headerBg

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            height: 1
            color: page.tokens.borderSubtle
        }

        Row {
            anchors.left: parent.left
            anchors.leftMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space.sm

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: qsTr("Back to files")
                enabled: !page.running
                onClicked: page.StackView.view.pop()
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                highlighted: true
                iconName: "folder"
                text: qsTr("Open folder")
                visible: page.finished && page.scan.recoveredCount > 0
                onClicked: Qt.openUrlExternally(page.scan.localFileUrl(page.scan.recoveryFolder))
            }
        }
    }
}
