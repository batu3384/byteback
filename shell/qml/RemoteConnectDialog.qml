import QtQuick
import QtQuick.Controls
import "Theme.js" as Theme

// Expert-mode "Connect to remote PC" modal: pair with a byteback-agent on the
// LAN and scan one of its drives. The pairing token is the encryption key —
// it is never persisted, never sent anywhere except the TLS-PSK handshake
// with that agent. Expert vocabulary is allowed on this dialog.
Popup {
    id: dlg
    required property var scan
    required property var tokens

    readonly property var tools: scan.tools
    readonly property bool probing: tools && tools.remoteProbing
    readonly property var remoteDrives: tools ? tools.remoteDrives : []
    readonly property string probeError: tools ? tools.remoteError : ""

    anchors.centerIn: parent
    width: Math.min(parent.width - Theme.space.lg * 2, 460)
    modal: true
    focus: true
    padding: 22

    Overlay.modal: Rectangle {
        color: dlg.tokens.scrim
    }

    background: Rectangle {
        radius: Theme.radius.panel
        color: dlg.tokens.surface
        border.width: 1
        border.color: dlg.tokens.borderStrong
    }

    onClosed: {
        if (dlg.tools && dlg.tools.resetRemoteProbe) dlg.tools.resetRemoteProbe()
    }

    function probe() {
        if (!dlg.tools || !dlg.tools.probeRemoteAgent) return
        var port = parseInt(portField.text, 10)
        if (isNaN(port) || port <= 0 || port > 65535) port = 18630
        dlg.tools.probeRemoteAgent(hostField.text.trim(), port, tokenField.text)
    }

    function openDrive(driveId, label, isSsd) {
        dlg.close()
        dlg.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
            driveId: driveId,
            driveLabel: label,
            isSsd: isSsd,
            encryption: 0,
            scan: dlg.scan
        })
    }

    contentItem: Column {
        spacing: 12

        Row {
            spacing: 8

            AppIcon {
                anchors.verticalCenter: parent.verticalCenter
                name: "globe"
                size: 18
                color: dlg.tokens.accent
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                font.pixelSize: 16
                font.weight: Font.DemiBold
                color: dlg.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Connect to remote PC")
            }
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: dlg.tokens.textMuted
            textFormat: Text.PlainText
            text: qsTr("Scan a drive on another computer running byteback-agent. Type the pairing token shown on that PC — it never leaves this dialog except as the encryption key for the connection.")
        }

        AppField {
            id: hostField
            tokens: dlg.tokens
            iconName: "globe"
            width: parent.width
            placeholderText: qsTr("Host or IP address")
        }

        Row {
            width: parent.width
            spacing: 8

            AppField {
                id: portField
                tokens: dlg.tokens
                width: 110
                text: "18630"
                placeholderText: qsTr("Port")
                inputMethodHints: Qt.ImhDigitsOnly
            }

            AppField {
                id: tokenField
                tokens: dlg.tokens
                iconName: "lock"
                width: parent.width - 118
                echoMode: TextInput.Password
                placeholderText: qsTr("Pairing token")
            }
        }

        Row {
            width: parent.width
            spacing: 8

            AppButton {
                tokens: dlg.tokens
                variant: "primary"
                text: dlg.probing ? qsTr("Connecting…") : qsTr("Connect")
                enabled: !dlg.probing && hostField.text.trim().length > 0 && tokenField.text.length > 0
                onClicked: dlg.probe()
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                visible: dlg.probeError.length > 0
                width: parent.width - 120
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                color: dlg.tokens.danger
                textFormat: Text.PlainText
                text: dlg.probeError
            }
        }

        // Drive list after a successful probe
        Column {
            width: parent.width
            spacing: 6
            visible: dlg.remoteDrives.length > 0

            Text {
                font.pixelSize: Theme.fontSize.caption
                font.weight: Font.DemiBold
                color: dlg.tokens.textSecondary
                textFormat: Text.PlainText
                text: qsTr("Drives on remote PC")
            }

            Repeater {
                model: dlg.remoteDrives

                delegate: Rectangle {
                    required property var modelData
                    width: parent.width
                    height: driveRowInner.implicitHeight + 14
                    radius: Theme.radius.control
                    color: dlg.tokens.surfaceMuted
                    border.width: 1
                    border.color: dlg.tokens.border

                    Row {
                        id: driveRowInner
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.leftMargin: 12
                        anchors.rightMargin: 10
                        spacing: 10

                        Column {
                            anchors.verticalCenter: parent.verticalCenter
                            width: parent.width - scanBtn.width - 10
                            spacing: 2

                            Text {
                                font.pixelSize: Theme.fontSize.body
                                color: dlg.tokens.text
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                width: parent.width
                                text: modelData.label || modelData.id
                            }

                            Text {
                                font.pixelSize: Theme.fontSize.caption
                                color: dlg.tokens.textMuted
                                textFormat: Text.PlainText
                                text: modelData.id
                            }
                        }

                        AppButton {
                            id: scanBtn
                            anchors.verticalCenter: parent.verticalCenter
                            tokens: dlg.tokens
                            compact: true
                            variant: "secondary"
                            text: qsTr("Scan")
                            onClicked: dlg.openDrive(modelData.id, modelData.label || modelData.id, modelData.isSsd)
                        }
                    }
                }
            }
        }
    }
}
