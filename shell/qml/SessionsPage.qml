import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property string navSection: "sessions"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    property string statusError: ""
    property string pendingDeleteId: ""
    property string pendingDeleteLabel: ""

    Component.onCompleted: page.scan.refreshSessions()

    function statusLabel(stateText, lang) {
        void lang
        if (stateText === "completed") return qsTr("Completed")
        if (stateText === "paused") return qsTr("Paused")
        if (stateText === "scanning") return qsTr("Interrupted")
        if (stateText === "stopped") return qsTr("Stopped")
        return qsTr("Incomplete")
    }

    function statusBg(stateText) {
        if (stateText === "completed") return page.tokens.successSurface
        if (stateText === "paused" || stateText === "scanning") return page.tokens.warningSurface
        return page.tokens.surfaceMuted
    }

    function statusFg(stateText) {
        if (stateText === "completed") return page.tokens.success
        if (stateText === "paused" || stateText === "scanning") return page.tokens.warning
        return page.tokens.textMuted
    }

    Column {
        id: heading
        width: Math.min(parent.width - 56, 960)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: 24
        spacing: 12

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
                text: qsTr("Recent sessions")
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("Saved sessions keep a list of found file names on this PC until you delete them or after 30 days.")
            }
        }

        AppField {
            id: sessionSecretField
            tokens: page.tokens
            iconName: "lock"
            width: Math.min(parent.width, 400)
            echoMode: TextInput.Password
            placeholderText: qsTr("Password (only if session source is encrypted)")
            Accessible.name: qsTr("Password for encrypted session")
        }

        Rectangle {
            width: parent.width
            visible: page.statusError.length > 0
            height: visible ? errLbl.implicitHeight + 20 : 0
            radius: Theme.radius.control
            color: page.tokens.dangerSurface
            border.width: 1
            border.color: page.tokens.dangerBorder

            Text {
                id: errLbl
                anchors.fill: parent
                anchors.margins: 10
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: page.statusError
            }
        }
    }

    ListView {
        id: list
        width: Math.min(parent.width - 56, 960)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.topMargin: 16
        anchors.bottomMargin: 14
        clip: true
        spacing: 8
        model: page.scan.recentSessions
        ScrollBar.vertical: ScrollBar {}

        delegate: Rectangle {
            width: list.width
            height: 82
            radius: Theme.radius.card
            color: sessHover.containsMouse ? page.tokens.surfaceHover : page.tokens.surface
            border.width: 1
            border.color: sessHover.containsMouse ? page.tokens.borderStrong : page.tokens.border
            Accessible.role: Accessible.ListItem
            Accessible.name: modelData.label

            Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

            MouseArea {
                id: sessHover
                anchors.fill: parent
                hoverEnabled: true
                acceptedButtons: Qt.NoButton
            }

            Row {
                anchors.left: parent.left
                anchors.right: actionsRow.left
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: 16
                anchors.rightMargin: 12
                spacing: 12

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
                        name: "clock"
                        size: 17
                        color: page.tokens.textSecondary
                    }
                }

                Column {
                    width: Math.max(100, parent.width - 52)
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 4

                    Row {
                        width: parent.width
                        spacing: 8

                        Text {
                            width: Math.min(implicitWidth, Math.max(80, parent.width - stBadge.implicitWidth - 8))
                            elide: Text.ElideMiddle
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: modelData.label
                        }

                        StatusBadge {
                            id: stBadge
                            anchors.verticalCenter: parent.verticalCenter
                            text: page.statusLabel(modelData.state, page.scan.language)
                            bgColor: page.statusBg(modelData.state)
                            fgColor: page.statusFg(modelData.state)
                        }
                    }

                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: (modelData.deep ? qsTr("Deep search") : qsTr("Quick search")) + " · " +
                              qsTr("%1 files").arg(modelData.filesFound) + " · " +
                              (modelData.updatedAt > 0 ? new Date(modelData.updatedAt * 1000).toLocaleString() : "")
                    }
                }
            }

            Row {
                id: actionsRow
                anchors.right: parent.right
                anchors.rightMargin: 14
                anchors.verticalCenter: parent.verticalCenter
                spacing: 6

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "folder"
                    text: qsTr("Open")
                    onClicked: {
                        page.statusError = ""
                        if (page.scan.openSession(modelData.id, false, sessionSecretField.text)) {
                            sessionSecretField.text = ""
                            page.StackView.view.push(Qt.resolvedUrl("ResultsPage.qml"), {scan: page.scan})
                        } else {
                            page.statusError = page.scan.errorMessage
                        }
                    }
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "primary"
                    iconName: "play"
                    text: qsTr("Resume")
                    visible: modelData.resumable === true
                    onClicked: {
                        page.statusError = ""
                        if (page.scan.openSession(modelData.id, true, sessionSecretField.text)) {
                            sessionSecretField.text = ""
                            page.StackView.view.push(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
                        } else {
                            page.statusError = page.scan.errorMessage
                        }
                    }
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "danger"
                    iconName: "trash"
                    text: qsTr("Delete")
                    onClicked: {
                        page.pendingDeleteId = modelData.id
                        page.pendingDeleteLabel = modelData.label || modelData.id
                        deleteConfirmPopup.open()
                    }
                }
            }
        }
    }

    Popup {
        id: deleteConfirmPopup
        anchors.centerIn: parent
        width: Math.min(parent.width - Theme.space.lg * 2, 400)
        modal: true
        focus: true
        padding: 24

        Overlay.modal: Rectangle {
            color: page.tokens.scrim
        }

        background: Rectangle {
            radius: 16
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.borderStrong
        }

        contentItem: Column {
            spacing: Theme.space.md

            Row {
                spacing: 10

                AppIcon {
                    anchors.verticalCenter: parent.verticalCenter
                    name: "trash"
                    size: 20
                    color: page.tokens.danger
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 16
                    font.bold: true
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Delete saved session?")
                }
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("This permanently removes saved search data for %1.").arg(page.pendingDeleteLabel)
            }

            Row {
                anchors.right: parent.right
                spacing: Theme.space.sm

                AppButton {
                    tokens: page.tokens
                    variant: "secondary"
                    text: qsTr("Cancel")
                    onClicked: deleteConfirmPopup.close()
                }

                AppButton {
                    tokens: page.tokens
                    variant: "danger"
                    iconName: "trash"
                    text: qsTr("Delete")
                    onClicked: {
                        deleteConfirmPopup.close()
                        page.statusError = ""
                        if (!page.scan.deleteSession(page.pendingDeleteId)) {
                            page.statusError = qsTr("Could not delete the saved session.")
                        }
                    }
                }
            }
        }
    }

    Column {
        anchors.centerIn: list
        width: Math.min(360, list.width - 32)
        visible: list.count === 0
        spacing: 10

        AppIcon {
            anchors.horizontalCenter: parent.horizontalCenter
            name: "clock"
            size: 32
            color: page.tokens.textMuted
        }

        Text {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.body
            color: page.tokens.textMuted
            textFormat: Text.PlainText
            text: qsTr("No saved sessions yet.")
        }
    }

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
                text: qsTr("Back")
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
