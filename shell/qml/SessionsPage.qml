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
    property string pendingOpenId: ""
    property bool pendingOpenResume: false

    Component.onCompleted: page.scan.refreshSessions()

    function statusLabel(stateText, lang) {
        void lang
        if (stateText === "completed") return qsTr("Completed")
        if (stateText === "paused") return qsTr("Paused")
        if (stateText === "scanning") return qsTr("Interrupted")
        if (stateText === "stopped") return qsTr("Stopped")
        return qsTr("Incomplete")
    }

    function statusDot(stateText) {
        if (stateText === "completed") return page.tokens.success
        if (stateText === "paused" || stateText === "scanning") return page.tokens.warning
        return page.tokens.textMuted
    }

    function tryOpen(sessionId, resumeFlag) {
        page.statusError = ""
        if (page.scan.openSession(sessionId, resumeFlag)) {
            page.StackView.view.push(Qt.resolvedUrl(resumeFlag ? "ScanningPage.qml" : "ResultsPage.qml"), {scan: page.scan})
            return
        }
        var err = page.scan.errorMessage || ""
        if (err.toLowerCase().indexOf("password") >= 0 || err.toLowerCase().indexOf("parola") >= 0 || err.toLowerCase().indexOf("encrypted") >= 0) {
            page.pendingOpenId = sessionId
            page.pendingOpenResume = resumeFlag
            unlockPassField.text = ""
            unlockPassError.text = ""
            unlockPopup.open()
            unlockPassField.forceActiveFocus()
        } else {
            page.statusError = err
        }
    }

    Column {
        id: heading
        width: Math.min(parent.width - 56, 920)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: 24
        spacing: 12

        Column {
            width: parent.width
            spacing: 3

            Text {
                width: parent.width
                font.pixelSize: 21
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

        AppNotice {
            width: parent.width
            visible: page.statusError.length > 0
            tokens: page.tokens
            tone: "danger"
            text: page.statusError
            dismissible: true
            onDismissed: page.statusError = ""
        }
    }

    // Grouped Hairline-Separated Session List
    Rectangle {
        visible: list.count > 0
        width: Math.min(parent.width - 56, 920)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.topMargin: 16
        anchors.bottomMargin: 14
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        ListView {
            id: list
            anchors.fill: parent
            clip: true
            spacing: 0
            model: page.scan.recentSessions
            ScrollBar.vertical: ScrollBar {}

            delegate: Item {
                width: list.width
                height: 66
                Accessible.role: Accessible.ListItem
                Accessible.name: modelData.label

                Rectangle {
                    anchors.fill: parent
                    color: sessHover.hovered ? page.tokens.surfaceHover : "transparent"
                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                }

                Rectangle {
                    visible: index > 0
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    height: 1
                    color: page.tokens.borderSubtle
                }

                HoverHandler { id: sessHover }

                Row {
                    anchors.left: parent.left
                    anchors.right: actionsRow.left
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 12
                    spacing: 12

                    Rectangle {
                        width: 34
                        height: 34
                        radius: 8
                        anchors.verticalCenter: parent.verticalCenter
                        color: page.tokens.surfaceElevated
                        border.width: 1
                        border.color: page.tokens.borderSubtle

                        AppIcon {
                            anchors.centerIn: parent
                            name: "clock"
                            size: 16
                            color: page.tokens.textSecondary
                        }
                    }

                    Column {
                        width: Math.max(100, parent.width - 46)
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 3

                        Row {
                            width: parent.width
                            spacing: 8

                            Text {
                                width: Math.min(implicitWidth, Math.max(80, parent.width - stBadge.implicitWidth - 8))
                                elide: Text.ElideMiddle
                                anchors.verticalCenter: parent.verticalCenter
                                font.pixelSize: Theme.fontSize.body
                                font.weight: Font.DemiBold
                                color: page.tokens.text
                                textFormat: Text.PlainText
                                text: modelData.label
                            }

                            StatusBadge {
                                id: stBadge
                                anchors.verticalCenter: parent.verticalCenter
                                text: page.statusLabel(modelData.state, page.scan.language)
                                dotColor: page.statusDot(modelData.state)
                                bgColor: page.tokens.surfaceElevated
                                fgColor: page.tokens.textSecondary
                                borderColor: page.tokens.borderSubtle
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
                        onClicked: page.tryOpen(modelData.id, false)
                    }

                    AppButton {
                        tokens: page.tokens
                        compact: true
                        variant: "primary"
                        iconName: "play"
                        text: qsTr("Resume")
                        visible: modelData.resumable === true
                        onClicked: page.tryOpen(modelData.id, true)
                    }

                    AppButton {
                        tokens: page.tokens
                        compact: true
                        variant: "ghost"
                        iconName: "trash"
                        Accessible.name: qsTr("Delete")
                        onClicked: {
                            page.pendingDeleteId = modelData.id
                            page.pendingDeleteLabel = modelData.label || modelData.id
                            deleteConfirmPopup.open()
                        }
                    }
                }
            }
        }
    }

    Popup {
        id: unlockPopup
        anchors.centerIn: parent
        width: Math.min(parent.width - Theme.space.lg * 2, 410)
        modal: true
        focus: true
        padding: 22

        Overlay.modal: Rectangle { color: page.tokens.scrim }

        background: Rectangle {
            radius: Theme.radius.panel
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.borderStrong
        }

        function submit() {
            if (unlockPassField.text.length === 0) return
            if (page.scan.openSession(page.pendingOpenId, page.pendingOpenResume, unlockPassField.text)) {
                var resume = page.pendingOpenResume
                unlockPassField.text = ""
                unlockPassError.text = ""
                unlockPopup.close()
                page.StackView.view.push(Qt.resolvedUrl(resume ? "ScanningPage.qml" : "ResultsPage.qml"), {scan: page.scan})
            } else {
                unlockPassError.text = page.scan.errorMessage || qsTr("Could not unlock this session.")
            }
        }

        contentItem: Column {
            spacing: 12

            Row {
                spacing: 8

                AppIcon {
                    anchors.verticalCenter: parent.verticalCenter
                    name: "lock"
                    size: 17
                    color: page.tokens.accent
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 15
                    font.weight: Font.DemiBold
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Unlock saved session")
                }
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("This saved session belongs to an encrypted drive. Enter its password to continue.")
            }

            AppField {
                id: unlockPassField
                tokens: page.tokens
                iconName: "lock"
                width: parent.width
                echoMode: TextInput.Password
                placeholderText: qsTr("Password or recovery key")
                Accessible.name: qsTr("Password for encrypted session")
                onAccepted: unlockPopup.submit()
            }

            Text {
                id: unlockPassError
                width: parent.width
                visible: text.length > 0
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: ""
            }

            Row {
                anchors.right: parent.right
                spacing: 8

                AppButton {
                    tokens: page.tokens
                    variant: "secondary"
                    text: qsTr("Cancel")
                    onClicked: {
                        unlockPassField.text = ""
                        unlockPopup.close()
                    }
                }

                AppButton {
                    tokens: page.tokens
                    variant: "primary"
                    highlighted: true
                    text: qsTr("Unlock")
                    enabled: unlockPassField.text.length > 0
                    onClicked: unlockPopup.submit()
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
        padding: 22

        Overlay.modal: Rectangle { color: page.tokens.scrim }

        background: Rectangle {
            radius: Theme.radius.panel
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
                    size: 18
                    color: page.tokens.danger
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 15
                    font.weight: Font.DemiBold
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Delete saved session?")
                }
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textSecondary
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
        anchors.centerIn: parent
        width: Math.min(360, parent.width - 48)
        visible: list.count === 0
        spacing: 8

        AppIcon {
            anchors.horizontalCenter: parent.horizontalCenter
            name: "clock"
            size: 28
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
        height: 56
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
