import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var drives
    required property var scan
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property bool isExpertMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.expertMode : false
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    property bool resumeBannerDismissed: false
    property string sessionError: ""
    property string pendingSessionId: ""
    property bool pendingSessionResume: false

    function tryOpenSession(sessionId, resumeFlag) {
        page.sessionError = ""
        if (page.scan.openSession(sessionId, resumeFlag)) {
            page.StackView.view.push(Qt.resolvedUrl(resumeFlag ? "ScanningPage.qml" : "ResultsPage.qml"), {scan: page.scan})
            return
        }
        var err = page.scan.errorMessage || ""
        if (err.toLowerCase().indexOf("password") >= 0 || err.toLowerCase().indexOf("parola") >= 0 || err.toLowerCase().indexOf("encrypted") >= 0) {
            page.pendingSessionId = sessionId
            page.pendingSessionResume = resumeFlag
            sessionPassField.text = ""
            sessionPassError.text = ""
            sessionPasswordPopup.open()
            sessionPassField.forceActiveFocus()
        } else {
            page.sessionError = err
        }
    }

    function openImageLocalPath(local) {
        if (!local || local.length === 0) return
        var parts = local.replace(/\\/g, "/").split("/")
        var name = parts[parts.length - 1] || local
        if (page.scan && page.scan.setSourceSelection) {
            page.scan.setSourceSelection(local, name)
        }
        page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
            driveId: local,
            driveLabel: name,
            isSsd: 0,
            encryption: 0,
            scan: page.scan,
            drives: page.drives
        })
    }

    FileDialog {
        id: imageDialog
        title: qsTr("Choose a disk image to search")
        nameFilters: page.scan.imageNameFilters()
        onAccepted: page.openImageLocalPath(page.scan.localPath(selectedFile))
    }

    // Full-page drag-and-drop target for disk image files
    DropArea {
        id: pageDropArea
        anchors.fill: parent
        z: 50
        onEntered: function(drag) {
            drag.accepted = drag.hasUrls
        }
        onDropped: function(drop) {
            if (drop.hasUrls && drop.urls.length > 0) {
                var url = drop.urls[0]
                if (typeof uiSettings !== "undefined" && uiSettings && uiSettings.isLocalFile && !uiSettings.isLocalFile(url)) {
                    page.sessionError = qsTr("Drop a single disk image file, not a folder.")
                    return
                }
                page.sessionError = ""
                page.openImageLocalPath(page.scan.localPath(url))
            }
        }
    }

    Rectangle {
        visible: pageDropArea.containsDrag
        anchors.fill: parent
        anchors.margins: 12
        z: 51
        radius: Theme.radius.panel
        color: page.tokens.accentSoft
        opacity: 0.94
        border.width: 2
        border.color: page.tokens.accent

        Column {
            anchors.centerIn: parent
            spacing: 8

            AppIcon {
                anchors.horizontalCenter: parent.horizontalCenter
                name: "disc"
                size: 30
                color: page.tokens.accent
            }

            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                font.pixelSize: 15
                font.weight: Font.DemiBold
                color: page.tokens.text
                textFormat: Text.PlainText
                text: qsTr("Drop disk image file to start configuring recovery.")
            }
        }
    }

    Flickable {
        id: scroller
        anchors.fill: parent
        contentWidth: width
        contentHeight: Math.max(height, canvasCol.implicitHeight + 48)
        clip: true
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        Column {
            id: canvasCol
            width: Math.min(parent.width - 56, 920)
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.top: parent.top
            anchors.topMargin: 24
            spacing: 18

            StepBar {
                width: parent.width
                currentStep: 0
                tokens: page.tokens
            }

            // Crisp Page Header + Action Cluster
            Column {
                width: parent.width
                spacing: 10

                Item {
                    width: parent.width
                    height: parent.width >= 660
                            ? Math.max(headerTitles.implicitHeight, headerActionsWide.implicitHeight)
                            : headerTitles.implicitHeight

                    Column {
                        id: headerTitles
                        anchors.left: parent.left
                        anchors.right: parent.width >= 660 ? headerActionsWide.left : parent.right
                        anchors.rightMargin: parent.width >= 660 ? 16 : 0
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 3

                        Text {
                            width: parent.width
                            font.pixelSize: 21
                            font.weight: Font.DemiBold
                            font.letterSpacing: -0.3
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Choose a drive")
                        }

                        Text {
                            width: parent.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Pick the drive or disk image that held the files you lost.")
                        }
                    }

                    Row {
                        id: headerActionsWide
                        visible: parent.width >= 660
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 6

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "globe"
                            visible: page.isExpertMode
                            text: qsTr("Connect to remote PC")
                            onClicked: remoteConnectDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "disc"
                            text: qsTr("Open disk image")
                            onClicked: imageDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            iconName: "refresh"
                            text: qsTr("Refresh")
                            enabled: page.drives.enumerationComplete
                            onClicked: page.drives.refresh()
                        }
                    }
                }

                Flow {
                    visible: parent.width < 660
                    width: parent.width
                    spacing: 6

                    AppButton {
                        tokens: page.tokens
                        variant: "secondary"
                        iconName: "globe"
                        visible: page.isExpertMode
                        text: qsTr("Connect to remote PC")
                        onClicked: remoteConnectDialog.open()
                    }

                    AppButton {
                        tokens: page.tokens
                        variant: "secondary"
                        iconName: "disc"
                        text: qsTr("Open disk image")
                        onClicked: imageDialog.open()
                    }

                    AppButton {
                        tokens: page.tokens
                        variant: "ghost"
                        iconName: "refresh"
                        text: qsTr("Refresh")
                        enabled: page.drives.enumerationComplete
                        onClicked: page.drives.refresh()
                    }
                }
            }

            // Calm Inline Status Advisories (left 3px rail, zero loud banners)
            AppNotice {
                width: parent.width
                visible: !page.scan.isElevated
                tokens: page.tokens
                tone: "warning"
                text: qsTr("Running without administrator privileges. Physical drives cannot be scanned directly — restart Byteback as administrator, or open a disk image file.")
                actionText: qsTr("Restart as admin")
                actionIcon: "shield"
                onActionClicked: {
                    if (typeof uiSettings !== "undefined" && uiSettings && uiSettings.relaunchAsAdministrator) {
                        uiSettings.relaunchAsAdministrator()
                    }
                }
            }

            AppNotice {
                width: parent.width
                visible: !page.scan.signaturesLoaded
                tokens: page.tokens
                tone: "warning"
                text: qsTr("Extended file type definitions could not be loaded from the application folder. Built-in file types remain available.")
            }

            // Interrupted Session Resume Bar
            Rectangle {
                id: resumeBanner
                width: parent.width
                visible: !page.resumeBannerDismissed && page.scan.interruptedSession.id !== undefined
                height: visible ? resumeRow.implicitHeight + 20 : 0
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Rectangle {
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 3
                    color: page.tokens.accent
                }

                Item {
                    id: resumeRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 16
                    anchors.rightMargin: 12
                    implicitHeight: Math.max(resumeText.implicitHeight, resumeButtons.implicitHeight)

                    Text {
                        id: resumeText
                        anchors.left: parent.left
                        anchors.right: resumeButtons.left
                        anchors.rightMargin: 12
                        anchors.verticalCenter: parent.verticalCenter
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: Font.Medium
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: page.scan.interruptedSession.label !== undefined
                              ? qsTr("A previous search on %1 did not finish.").arg(page.scan.interruptedSession.label)
                              : ""
                    }

                    Row {
                        id: resumeButtons
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 6

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            iconName: "play"
                            text: qsTr("Resume")
                            onClicked: page.tryOpenSession(page.scan.interruptedSession.id, true)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: qsTr("Open results")
                            onClicked: page.tryOpenSession(page.scan.interruptedSession.id, false)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            Accessible.name: qsTr("Dismiss")
                            onClicked: page.resumeBannerDismissed = true
                        }
                    }
                }
            }

            AppNotice {
                width: parent.width
                visible: page.sessionError.length > 0
                tokens: page.tokens
                tone: "danger"
                text: page.sessionError
                dismissible: true
                onDismissed: page.sessionError = ""
            }

            // Connected Storage Hardware Table
            Column {
                width: parent.width
                spacing: 8

                Item {
                    width: parent.width
                    height: 18

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: 10
                        font.weight: Font.DemiBold
                        font.letterSpacing: 0.7
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("CONNECTED STORAGE")
                    }

                    Text {
                        visible: page.drives.enumerationComplete && page.drives.count > 0
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("%1 drives").arg(page.drives.count)
                    }
                }

                Rectangle {
                    visible: page.drives.enumerationComplete && page.drives.errorString.length === 0 && page.drives.count > 0
                    width: parent.width
                    height: driveRowsCol.implicitHeight
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border
                    clip: true

                    Column {
                        id: driveRowsCol
                        width: parent.width

                        Repeater {
                            model: page.drives

                            delegate: Item {
                                id: driveRow
                                width: driveRowsCol.width
                                height: 64
                                activeFocusOnTab: true
                                Accessible.role: Accessible.ListItem
                                Accessible.name: label

                                function chooseDrive() {
                                    if (page.scan && page.scan.setSourceSelection) {
                                        page.scan.setSourceSelection(driveId, label)
                                    }
                                    page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                                        driveId: driveId,
                                        driveLabel: label,
                                        isSsd: isSsd,
                                        encryption: 0,
                                        scan: page.scan,
                                        drives: page.drives
                                    })
                                }

                                Keys.onReturnPressed: chooseDrive()
                                Keys.onSpacePressed: chooseDrive()

                                Rectangle {
                                    anchors.fill: parent
                                    color: rowHover.hovered ? page.tokens.surfaceHover : "transparent"
                                    border.width: driveRow.activeFocus ? 2 : 0
                                    border.color: page.tokens.focus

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

                                HoverHandler {
                                    id: rowHover
                                    cursorShape: Qt.PointingHandCursor
                                }

                                TapHandler {
                                    onTapped: driveRow.chooseDrive()
                                }

                                Row {
                                    anchors.left: parent.left
                                    anchors.right: rightMeta.left
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.leftMargin: 16
                                    anchors.rightMargin: 16
                                    spacing: 12

                                    Rectangle {
                                        width: 36
                                        height: 36
                                        radius: 8
                                        anchors.verticalCenter: parent.verticalCenter
                                        color: page.tokens.surfaceElevated
                                        border.width: 1
                                        border.color: rowHover.hovered ? page.tokens.borderStrong : page.tokens.borderSubtle

                                        AppIcon {
                                            anchors.centerIn: parent
                                            name: isRemovable ? "usb" : (isSsd === 1 ? "ssd" : "drive")
                                            size: 17
                                            color: rowHover.hovered ? page.tokens.text : page.tokens.textSecondary
                                        }
                                    }

                                    Column {
                                        width: Math.max(100, parent.width - 48)
                                        anchors.verticalCenter: parent.verticalCenter
                                        spacing: 2

                                        Text {
                                            width: parent.width
                                            elide: Text.ElideRight
                                            font.pixelSize: 13
                                            font.weight: Font.DemiBold
                                            color: page.tokens.text
                                            textFormat: Text.PlainText
                                            text: label
                                        }

                                        Text {
                                            width: parent.width
                                            elide: Text.ElideRight
                                            font.pixelSize: Theme.fontSize.caption
                                            color: page.tokens.textMuted
                                            textFormat: Text.PlainText
                                            text: {
                                                var base = isSystem
                                                    ? qsTr("Windows drive · System")
                                                    : isRemovable
                                                      ? qsTr("Removable storage")
                                                      : qsTr("Internal storage")
                                                var vols = (typeof mountedVolumes !== "undefined" && mountedVolumes) ? mountedVolumes : ""
                                                return vols.length > 0 ? (base + " · " + vols) : base
                                            }
                                        }
                                    }
                                }

                                Row {
                                    id: rightMeta
                                    anchors.right: parent.right
                                    anchors.rightMargin: 16
                                    anchors.verticalCenter: parent.verticalCenter
                                    spacing: 12

                                    StatusBadge {
                                        visible: isSsd >= 0
                                        anchors.verticalCenter: parent.verticalCenter
                                        text: isSsd === 1 ? "SSD" : "HDD"
                                        bgColor: page.tokens.surfaceElevated
                                        fgColor: page.tokens.textMuted
                                        borderColor: page.tokens.borderSubtle
                                    }

                                    Text {
                                        anchors.verticalCenter: parent.verticalCenter
                                        font.pixelSize: 13
                                        font.weight: Font.DemiBold
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: Format.formatSize(sizeBytes)
                                    }

                                    AppButton {
                                        anchors.verticalCenter: parent.verticalCenter
                                        tokens: page.tokens
                                        compact: true
                                        variant: rowHover.hovered ? "primary" : "secondary"
                                        text: qsTr("Choose")
                                        trailingIcon: "arrowRight"
                                        onClicked: driveRow.chooseDrive()
                                    }
                                }
                            }
                        }
                    }
                }

                // Loading / Empty / Error State
                Rectangle {
                    visible: !page.drives.enumerationComplete || page.drives.errorString.length > 0 || page.drives.count === 0
                    width: parent.width
                    height: emptyCol.implicitHeight + 40
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border

                    Column {
                        id: emptyCol
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins: 20
                        spacing: 8

                        Item {
                            anchors.horizontalCenter: parent.horizontalCenter
                            width: 32
                            height: 32

                            BusyIndicator {
                                anchors.centerIn: parent
                                width: 22
                                height: 22
                                running: !page.drives.enumerationComplete
                                visible: running
                            }

                            AppIcon {
                                anchors.centerIn: parent
                                visible: page.drives.enumerationComplete
                                name: page.drives.errorString.length > 0 ? "alert" : "drive"
                                size: 20
                                color: page.drives.errorString.length > 0 ? page.tokens.danger : page.tokens.textMuted
                            }
                        }

                        Text {
                            width: parent.width
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.body
                            color: page.drives.errorString.length > 0 ? page.tokens.danger : page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: !page.drives.enumerationComplete ? qsTr("Looking for drives…") :
                                  page.drives.errorString.length > 0 ? qsTr("Drives could not be listed. Try Refresh.") :
                                  qsTr("No drives found. Connect a USB drive and press Refresh, or open a disk image.")
                        }
                    }
                }
            }

            // Compact Single-Line Disk Image Drop Strip (replaces redundant bento card)
            Rectangle {
                width: parent.width
                height: 52
                radius: Theme.radius.card
                color: imgDropArea.containsDrag ? page.tokens.accentSoft : page.tokens.surfaceSubtle
                border.width: 1
                border.color: imgDropArea.containsDrag ? page.tokens.accent
                            : dropStripHover.hovered ? page.tokens.borderStrong
                            : page.tokens.border

                Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }

                DropArea {
                    id: imgDropArea
                    anchors.fill: parent
                    onEntered: function(drag) { drag.accepted = drag.hasUrls }
                    onDropped: function(drop) {
                        if (drop.hasUrls && drop.urls.length > 0) {
                            var url = drop.urls[0]
                            if (typeof uiSettings !== "undefined" && uiSettings && uiSettings.isLocalFile && !uiSettings.isLocalFile(url)) {
                                page.sessionError = qsTr("Drop a single disk image file, not a folder.")
                                return
                            }
                            page.sessionError = ""
                            page.openImageLocalPath(page.scan.localPath(url))
                        }
                    }
                }

                HoverHandler {
                    id: dropStripHover
                    cursorShape: Qt.PointingHandCursor
                }

                TapHandler {
                    onTapped: imageDialog.open()
                }

                Item {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 12

                    Row {
                        id: dropStripLeft
                        anchors.left: parent.left
                        anchors.right: browseStripBtn.left
                        anchors.rightMargin: 16
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 10
                        clip: true

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "disc"
                            size: 16
                            color: imgDropArea.containsDrag ? page.tokens.accent : page.tokens.textMuted
                        }

                        Text {
                            id: dropPrimaryLabel
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.min(implicitWidth, Math.max(80, dropStripLeft.width - 26))
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: Font.Medium
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: imgDropArea.containsDrag
                                  ? qsTr("Drop disk image file to start configuring recovery.")
                                  : qsTr("Drop a disk image here")
                        }

                        Text {
                            readonly property real availW: dropStripLeft.width - 36 - dropPrimaryLabel.width
                            visible: !imgDropArea.containsDrag && availW > 110
                            width: Math.max(0, availW)
                            elide: Text.ElideRight
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: "RAW · IMG · VHD · VHDX · VMDK · QCOW2 · DMG"
                        }
                    }

                    AppButton {
                        id: browseStripBtn
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        tokens: page.tokens
                        compact: true
                        variant: "secondary"
                        text: qsTr("Browse image file")
                        onClicked: imageDialog.open()
                    }
                }
            }

            // Recent Sessions (only rendered when actual sessions exist — zero filler cards)
            Column {
                width: parent.width
                visible: page.scan.recentSessions.length > 0
                spacing: 8

                Item {
                    width: parent.width
                    height: 22

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: 10
                        font.weight: Font.DemiBold
                        font.letterSpacing: 0.7
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("RECENT SESSIONS")
                    }

                    AppButton {
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        tokens: page.tokens
                        variant: "ghost"
                        compact: true
                        text: qsTr("View all")
                        trailingIcon: "chevronRight"
                        onClicked: page.StackView.view.push(Qt.resolvedUrl("SessionsPage.qml"), {scan: page.scan})
                    }
                }

                Rectangle {
                    width: parent.width
                    height: recentRowsCol.implicitHeight
                    radius: Theme.radius.card
                    color: page.tokens.surface
                    border.width: 1
                    border.color: page.tokens.border
                    clip: true

                    Column {
                        id: recentRowsCol
                        width: parent.width

                        Repeater {
                            model: Math.min(4, page.scan.recentSessions.length)

                            delegate: Item {
                                required property int index
                                readonly property var sess: page.scan.recentSessions[index]
                                width: recentRowsCol.width
                                height: 44

                                Rectangle {
                                    anchors.fill: parent
                                    color: recentHover.hovered ? page.tokens.surfaceHover : "transparent"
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

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 16
                                    anchors.rightMargin: 14
                                    spacing: 10

                                    Rectangle {
                                        width: 6
                                        height: 6
                                        radius: 3
                                        anchors.verticalCenter: parent.verticalCenter
                                        color: sess.state === "completed" ? page.tokens.success : page.tokens.warning
                                    }

                                    Text {
                                        anchors.verticalCenter: parent.verticalCenter
                                        width: Math.max(80, parent.width - 130)
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.body
                                        font.weight: Font.Medium
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: sess.label || ""
                                    }

                                    Text {
                                        anchors.verticalCenter: parent.verticalCenter
                                        width: 80
                                        horizontalAlignment: Text.AlignRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: qsTr("%1 files").arg(sess.filesFound || 0)
                                    }

                                    AppIcon {
                                        anchors.verticalCenter: parent.verticalCenter
                                        name: "chevronRight"
                                        size: 13
                                        color: page.tokens.textMuted
                                    }
                                }

                                HoverHandler {
                                    id: recentHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: page.tryOpenSession(sess.id, false)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    RemoteConnectDialog {
        id: remoteConnectDialog
        scan: page.scan
        tokens: page.tokens
        onDriveSelected: function(driveId, label, isSsd) {
            if (page.scan && page.scan.setSourceSelection) {
                page.scan.setSourceSelection(driveId, label)
            }
            page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                driveId: driveId,
                driveLabel: label,
                isSsd: isSsd,
                encryption: 0,
                scan: page.scan,
                drives: page.drives
            })
        }
    }

    Popup {
        id: sessionPasswordPopup
        anchors.centerIn: parent
        width: Math.min(parent.width - Theme.space.lg * 2, 410)
        modal: true
        focus: true
        padding: 22

        Overlay.modal: Rectangle {
            color: page.tokens.scrim
        }

        background: Rectangle {
            radius: Theme.radius.panel
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.borderStrong
        }

        function submitPassword() {
            if (sessionPassField.text.length === 0) return
            if (page.scan.openSession(page.pendingSessionId, page.pendingSessionResume, sessionPassField.text)) {
                var resume = page.pendingSessionResume
                sessionPassField.text = ""
                sessionPassError.text = ""
                sessionPasswordPopup.close()
                page.StackView.view.push(Qt.resolvedUrl(resume ? "ScanningPage.qml" : "ResultsPage.qml"), {scan: page.scan})
            } else {
                sessionPassError.text = page.scan.errorMessage || qsTr("Could not unlock this session.")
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
                id: sessionPassField
                tokens: page.tokens
                iconName: "lock"
                width: parent.width
                echoMode: TextInput.Password
                placeholderText: qsTr("Password or recovery key")
                Accessible.name: qsTr("Password for encrypted session")
                onAccepted: sessionPasswordPopup.submitPassword()
            }

            Text {
                id: sessionPassError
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
                        sessionPassField.text = ""
                        sessionPasswordPopup.close()
                    }
                }

                AppButton {
                    tokens: page.tokens
                    variant: "primary"
                    highlighted: true
                    text: qsTr("Unlock")
                    enabled: sessionPassField.text.length > 0
                    onClicked: sessionPasswordPopup.submitPassword()
                }
            }
        }
    }
}
