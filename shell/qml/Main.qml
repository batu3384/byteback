import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

ApplicationWindow {
    id: window
    width: 1240
    height: 780
    minimumWidth: 760
    minimumHeight: 540
    visible: true
    title: "Byteback " + Qt.application.version
    color: window.tokens.frame

    readonly property string themeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property bool expertMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.expertMode : false
    readonly property bool compactRail: window.width < 900
    readonly property bool isDark: Theme.resolveDark(
        window.themeMode,
        Qt.styleHints.colorScheme === Qt.ColorScheme.Dark
    )
    readonly property var tokens: Theme.palette(window.isDark)
    readonly property bool scanActive: scanController.state === ScanController.Scanning ||
                                       scanController.state === ScanController.Paused
    readonly property bool operationActive: scanActive ||
                                            scanController.recoveryRunning ||
                                            scanController.tools.imageRunning ||
                                            scanController.tools.raidSearching ||
                                            scanController.tools.repairBatchRunning
    property string activeSection: "drives"
    property bool forceClose: false

    onClosing: function(close) {
        if (window.operationActive && !window.forceClose) {
            close.accepted = false
            closeConfirmPopup.open()
        }
    }

    function syncChrome() {
        if (typeof uiSettings !== "undefined" && uiSettings && uiSettings.syncWindowChrome) {
            uiSettings.syncWindowChrome(window, window.isDark)
        }
    }

    Component.onCompleted: syncChrome()
    onIsDarkChanged: syncChrome()
    onVisibleChanged: if (visible) syncChrome()

    function setTheme(mode) {
        if (typeof uiSettings !== "undefined" && uiSettings) {
            uiSettings.themeMode = mode
        }
    }

    function openImagePath(local) {
        if (!local || local.length === 0) return
        var parts = local.replace(/\\/g, "/").split("/")
        var name = parts[parts.length - 1] || local
        if (scanController && scanController.setSourceSelection) {
            scanController.setSourceSelection(local, name)
        }
        window.activeSection = "drives"
        stack.pop(null)
        stack.push(Qt.resolvedUrl("ScanTypePage.qml"), {
            driveId: local,
            driveLabel: name,
            isSsd: 0,
            encryption: 0,
            scan: scanController,
            drives: drivesModel
        })
    }

    function navigateDrives() {
        if (window.operationActive) return
        window.activeSection = "drives"
        stack.pop(null)
    }

    function navigateSessions() {
        if (window.operationActive || window.activeSection === "sessions") return
        window.activeSection = "sessions"
        stack.pop(null)
        stack.push(Qt.resolvedUrl("SessionsPage.qml"), {scan: scanController})
    }

    function navigateMediaRepair() {
        if (window.operationActive || window.activeSection === "mediaRepair") return
        window.activeSection = "mediaRepair"
        stack.pop(null)
        stack.push(Qt.resolvedUrl("MediaRepairPage.qml"), {scan: scanController})
    }

    function navigateRaid() {
        if (window.operationActive || window.activeSection === "raid") return
        window.activeSection = "raid"
        stack.pop(null)
        stack.push(Qt.resolvedUrl("RaidPage.qml"), {scan: scanController, drives: drivesModel})
    }

    function isExpertToolSibling() {
        if (!stack.currentItem) return false
        if (stack.currentItem.objectName === "byteInspectorPage") return true
        var sec = stack.currentItem.navSection
        return sec === "driveDetails" || sec === "imaging" || sec === "byteInspector"
    }

    function navigateExpertDrive() {
        if (window.operationActive || window.activeSection === "driveDetails") return
        var swapSibling = window.isExpertToolSibling()
        window.activeSection = "driveDetails"
        var props = {scan: scanController, drives: drivesModel}
        if (swapSibling) stack.replace(Qt.resolvedUrl("ExpertDrivePage.qml"), props)
        else stack.push(Qt.resolvedUrl("ExpertDrivePage.qml"), props)
    }

    function navigateExpertImage() {
        if (window.operationActive || window.activeSection === "imaging") return
        var swapSibling = window.isExpertToolSibling()
        window.activeSection = "imaging"
        var props = {scan: scanController, drives: drivesModel}
        if (swapSibling) stack.replace(Qt.resolvedUrl("ExpertImagePage.qml"), props)
        else stack.push(Qt.resolvedUrl("ExpertImagePage.qml"), props)
    }

    function navigateByteInspector() {
        if (window.operationActive || window.activeSection === "byteInspector") return
        var swapSibling = window.isExpertToolSibling()
        window.activeSection = "byteInspector"
        var props = {scan: scanController, row: ({}), drives: drivesModel, objectName: "byteInspectorPage"}
        if (swapSibling) stack.replace(Qt.resolvedUrl("ExpertPage.qml"), props)
        else stack.push(Qt.resolvedUrl("ExpertPage.qml"), props)
    }

    DrivesModel {
        id: drivesModel
    }

    ScanController {
        id: scanController
    }

    FileDialog {
        id: globalImageDialog
        title: qsTr("Choose a disk image to search")
        nameFilters: scanController.imageNameFilters()
        onAccepted: window.openImagePath(scanController.localPath(selectedFile))
    }

    // Recessed Left Navigation Rail
    Item {
        id: sidebar
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        width: window.compactRail ? 58 : 236
        z: 10

        Behavior on width { NumberAnimation { duration: Theme.anim.normal; easing.type: Easing.OutCubic } }

        // Minimalist Brand Lockup + Subtle Read-Only Guarantee
        Item {
            id: brandArea
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            height: 60

            Row {
                anchors.left: parent.left
                anchors.leftMargin: window.compactRail ? 15 : 16
                anchors.verticalCenter: parent.verticalCenter
                spacing: 10

                Rectangle {
                    width: 28
                    height: 28
                    radius: 7
                    anchors.verticalCenter: parent.verticalCenter
                    color: window.tokens.primaryBg

                    AppIcon {
                        anchors.centerIn: parent
                        name: "brand"
                        size: 16
                        strokeWidth: 2.0
                        color: window.tokens.primaryFg
                    }
                }

                Column {
                    visible: !window.compactRail
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 1

                    Text {
                        font.pixelSize: 14
                        font.weight: Font.DemiBold
                        font.letterSpacing: -0.2
                        color: window.tokens.text
                        textFormat: Text.PlainText
                        text: "Byteback"
                    }

                    Text {
                        font.pixelSize: 10
                        font.weight: Font.Medium
                        color: window.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Read-only recovery")
                    }
                }
            }
        }

        // Navigation Items
        Flickable {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: brandArea.bottom
            anchors.bottom: sidebarFooter.top
            anchors.leftMargin: 8
            anchors.rightMargin: 8
            anchors.topMargin: 2
            anchors.bottomMargin: 8
            clip: true
            contentHeight: navColumn.implicitHeight

            Column {
                id: navColumn
                width: parent.width
                spacing: 2

                Text {
                    visible: !window.compactRail
                    width: parent.width
                    leftPadding: 10
                    topPadding: 4
                    bottomPadding: 5
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    font.letterSpacing: 0.7
                    color: window.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("RECOVERY")
                }

                // Drives
                Rectangle {
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "drives" ? window.tokens.surfaceActive
                         : navDrivesHover.hovered ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Drives")
                    ToolTip.visible: window.compactRail && navDrivesHover.hovered
                    ToolTip.text: qsTr("Drives")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "drives"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "drive"
                            size: 15
                            color: window.activeSection === "drives" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 44)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "drives" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "drives" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Drives")
                        }

                        Text {
                            visible: !window.compactRail && drivesModel.enumerationComplete
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: Font.Medium
                            color: window.tokens.textMuted
                            textFormat: Text.PlainText
                            text: String(drivesModel.count)
                        }
                    }

                    HoverHandler {
                        id: navDrivesHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateDrives()
                    }
                }

                // Open Disk Image
                Rectangle {
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: navImgHover.hovered ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Open disk image")
                    ToolTip.visible: window.compactRail && navImgHover.hovered
                    ToolTip.text: qsTr("Open disk image")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "disc"
                            size: 15
                            color: window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            color: window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Open disk image")
                        }
                    }

                    HoverHandler {
                        id: navImgHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: globalImageDialog.open()
                    }
                }

                // Recent Sessions
                Rectangle {
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "sessions" ? window.tokens.surfaceActive
                         : navSessHover.hovered ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Recent sessions")
                    ToolTip.visible: window.compactRail && navSessHover.hovered
                    ToolTip.text: qsTr("Recent sessions")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "sessions"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "clock"
                            size: 15
                            color: window.activeSection === "sessions" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 44)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "sessions" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "sessions" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Recent sessions")
                        }

                        Text {
                            visible: !window.compactRail && scanController.recentSessions.length > 0
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: Font.Medium
                            color: window.tokens.textMuted
                            textFormat: Text.PlainText
                            text: String(scanController.recentSessions.length)
                        }
                    }

                    HoverHandler {
                        id: navSessHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateSessions()
                    }
                }

                // Media Repair Studio (accessible in both Consumer & Expert modes)
                Rectangle {
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "mediaRepair" ? window.tokens.surfaceActive
                         : navRepairHover.hovered ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Media repair")
                    ToolTip.visible: window.compactRail && navRepairHover.hovered
                    ToolTip.text: qsTr("Media repair")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "mediaRepair"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "wrench"
                            size: 15
                            color: window.activeSection === "mediaRepair" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "mediaRepair" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "mediaRepair" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Media repair")
                        }
                    }

                    HoverHandler {
                        id: navRepairHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateMediaRepair()
                    }
                }

                // Expert Tools Section
                Item {
                    visible: window.expertMode
                    width: parent.width
                    height: 12
                }

                Text {
                    visible: window.expertMode && !window.compactRail
                    width: parent.width
                    leftPadding: 10
                    bottomPadding: 5
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    font.letterSpacing: 0.7
                    color: window.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("EXPERT TOOLS")
                }

                // RAID & Volumes
                Rectangle {
                    visible: window.expertMode
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "raid" ? window.tokens.surfaceActive
                         : navRaidHover.hovered ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("RAID & Volumes")
                    ToolTip.visible: window.compactRail && navRaidHover.hovered
                    ToolTip.text: qsTr("RAID & Volumes")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "raid"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "layers"
                            size: 15
                            color: window.activeSection === "raid" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "raid" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "raid" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("RAID & Volumes")
                        }
                    }

                    HoverHandler {
                        id: navRaidHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateRaid()
                    }
                }

                // Drive Details
                Rectangle {
                    visible: window.expertMode
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "driveDetails" ? window.tokens.surfaceActive
                         : (!window.operationActive && navHealthHover.hovered) ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Drive details")
                    ToolTip.visible: window.compactRail && navHealthHover.hovered
                    ToolTip.text: qsTr("Drive details")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "driveDetails"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "activity"
                            size: 15
                            color: window.activeSection === "driveDetails" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "driveDetails" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "driveDetails" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Drive details")
                        }
                    }

                    HoverHandler {
                        id: navHealthHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateExpertDrive()
                    }
                }

                // Create Disk Image
                Rectangle {
                    visible: window.expertMode
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "imaging" ? window.tokens.surfaceActive
                         : (!window.operationActive && navImagingHover.hovered) ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Create disk image")
                    ToolTip.visible: window.compactRail && navImagingHover.hovered
                    ToolTip.text: qsTr("Create disk image")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "imaging"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "copy"
                            size: 15
                            color: window.activeSection === "imaging" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "imaging" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "imaging" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Create disk image")
                        }
                    }

                    HoverHandler {
                        id: navImagingHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateExpertImage()
                    }
                }

                // Raw Byte Inspector
                Rectangle {
                    visible: window.expertMode
                    width: parent.width
                    height: 32
                    radius: Theme.radius.control
                    color: window.activeSection === "byteInspector" ? window.tokens.surfaceActive
                         : (!window.operationActive && navInspectorHover.hovered) ? window.tokens.surfaceHover : "transparent"
                    opacity: window.operationActive ? 0.45 : 1.0
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Raw byte inspector")
                    ToolTip.visible: window.compactRail && navInspectorHover.hovered
                    ToolTip.text: qsTr("Raw byte inspector")

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }

                    Rectangle {
                        visible: window.activeSection === "byteInspector"
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: window.tokens.accent
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: window.compactRail ? 13 : 10
                        anchors.rightMargin: 10
                        spacing: 9

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: "terminal"
                            size: 15
                            color: window.activeSection === "byteInspector" ? window.tokens.text : window.tokens.textMuted
                        }

                        Text {
                            visible: !window.compactRail
                            anchors.verticalCenter: parent.verticalCenter
                            width: Math.max(40, parent.width - 28)
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.body
                            font.weight: window.activeSection === "byteInspector" ? Font.DemiBold : Font.Normal
                            color: window.activeSection === "byteInspector" ? window.tokens.text : window.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: qsTr("Raw byte inspector")
                        }
                    }

                    HoverHandler {
                        id: navInspectorHover
                        cursorShape: window.operationActive ? Qt.ArrowCursor : Qt.PointingHandCursor
                    }
                    TapHandler {
                        enabled: !window.operationActive
                        onTapped: window.navigateByteInspector()
                    }
                }

                // Live Scan Mini Telemetry Card (only while scanning)
                Item {
                    visible: window.scanActive && !window.compactRail
                    width: parent.width
                    height: 12
                }

                Rectangle {
                    visible: window.scanActive && !window.compactRail
                    width: parent.width
                    height: visible ? liveScanCol.implicitHeight + 20 : 0
                    radius: Theme.radius.card
                    color: window.tokens.surface
                    border.width: 1
                    border.color: window.tokens.border

                    Column {
                        id: liveScanCol
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: 10
                        spacing: 6

                        Row {
                            width: parent.width
                            spacing: 6

                            Rectangle {
                                width: 6
                                height: 6
                                radius: 3
                                anchors.verticalCenter: parent.verticalCenter
                                color: scanController.state === ScanController.Paused
                                       ? window.tokens.warning : window.tokens.accent
                            }

                            Text {
                                width: parent.width - 44
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                font.weight: Font.DemiBold
                                color: window.tokens.text
                                textFormat: Text.PlainText
                                text: scanController.state === ScanController.Paused
                                      ? qsTr("Search paused") : qsTr("Searching…")
                            }

                            Text {
                                font.pixelSize: Theme.fontSize.micro
                                font.weight: Font.DemiBold
                                color: window.tokens.accent
                                textFormat: Text.PlainText
                                text: Math.round(scanController.progress * 100) + "%"
                            }
                        }

                        AppProgress {
                            width: parent.width
                            tokens: window.tokens
                            value: scanController.progress
                            barHeight: 4
                            indeterminate: scanController.state === ScanController.Scanning && scanController.progress <= 0
                        }

                        Text {
                            width: parent.width
                            font.pixelSize: Theme.fontSize.micro
                            color: window.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("%1 files found").arg(scanController.filesFound)
                        }
                    }
                }
            }
        }

        // Sidebar Utility Footer
        Column {
            id: sidebarFooter
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.leftMargin: 10
            anchors.rightMargin: 10
            anchors.bottomMargin: 10
            spacing: 8

            Rectangle {
                width: parent.width
                height: 1
                color: window.tokens.borderSubtle
            }

            // Expert Mode Toggle
            Item {
                width: parent.width
                height: 28

                AppSwitch {
                    id: expertSwitch
                    anchors.left: parent.left
                    anchors.verticalCenter: parent.verticalCenter
                    tokens: window.tokens
                    text: window.compactRail ? "" : qsTr("Expert mode")
                    checked: window.expertMode
                    Accessible.name: qsTr("Expert mode")
                    onToggled: if (typeof uiSettings !== "undefined" && uiSettings) uiSettings.expertMode = checked
                }
            }

            // Unified 3-Way Segmented Theme Switcher
            AppSegmented {
                visible: !window.compactRail
                width: parent.width
                tokens: window.tokens
                variant: "pill"
                compact: true
                stretch: true
                currentValue: window.themeMode
                items: [
                    { value: "system", icon: "monitor", label: qsTr("Auto") },
                    { value: "dark",   icon: "moon",    label: qsTr("Dark") },
                    { value: "light",  icon: "sun",     label: qsTr("Light") }
                ]
                onActivated: function(v) { window.setTheme(v) }
            }

            // Compact Theme Cycle (when rail is collapsed)
            AppButton {
                visible: window.compactRail
                width: parent.width
                compact: true
                variant: "ghost"
                tokens: window.tokens
                iconName: window.themeMode === "dark" ? "moon" : (window.themeMode === "light" ? "sun" : "monitor")
                Accessible.name: qsTr("Switch colour theme between Auto, Dark, and Light")
                onClicked: {
                    if (window.themeMode === "system") window.setTheme("dark")
                    else if (window.themeMode === "dark") window.setTheme("light")
                    else window.setTheme("system")
                }
            }

            // Compact About Icon (when rail is collapsed)
            AppButton {
                visible: window.compactRail
                width: parent.width
                compact: true
                variant: "ghost"
                tokens: window.tokens
                iconName: "info"
                Accessible.name: qsTr("About")
                onClicked: aboutDialog.open()
            }

            // Language + About + Version Row
            Row {
                width: parent.width
                spacing: 6

                AppButton {
                    width: window.compactRail ? parent.width : 56
                    compact: true
                    variant: "secondary"
                    tokens: window.tokens
                    iconName: window.compactRail ? "" : "globe"
                    text: scanController.language === "tr" ? "TR" : "EN"
                    Accessible.name: qsTr("Switch language between Turkish and English")
                    onClicked: scanController.toggleLanguage()
                }

                AppButton {
                    visible: !window.compactRail
                    width: parent.width - 98
                    compact: true
                    variant: "ghost"
                    tokens: window.tokens
                    iconName: "info"
                    text: qsTr("About")
                    onClicked: aboutDialog.open()
                }

                Text {
                    visible: !window.compactRail
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: Theme.fontSize.micro
                    color: window.tokens.textMuted
                    textFormat: Text.PlainText
                    text: "v" + Qt.application.version
                }
            }
        }
    }

    // Inset Rounded Workspace Sheet
    Rectangle {
        id: workspaceSheet
        anchors.left: sidebar.right
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.topMargin: 8
        anchors.rightMargin: 8
        anchors.bottomMargin: 8
        radius: Theme.radius.panel
        color: window.tokens.window
        border.width: 1
        border.color: window.tokens.border
        clip: true

        StackView {
            id: stack
            anchors.fill: parent

            onCurrentItemChanged: {
                if (currentItem && currentItem.objectName === "byteInspectorPage") {
                    window.activeSection = "byteInspector"
                } else if (currentItem && currentItem.navSection !== undefined) {
                    window.activeSection = currentItem.navSection
                } else if (depth === 1) {
                    window.activeSection = "drives"
                }
            }

            pushEnter: Transition {
                PropertyAnimation { property: "opacity"; from: 0; to: 1; duration: Theme.anim.normal; easing.type: Easing.OutCubic }
            }
            pushExit: Transition {
                PropertyAnimation { property: "opacity"; from: 1; to: 0; duration: Theme.anim.fast }
            }
            popEnter: Transition {
                PropertyAnimation { property: "opacity"; from: 0; to: 1; duration: Theme.anim.normal; easing.type: Easing.OutCubic }
            }
            popExit: Transition {
                PropertyAnimation { property: "opacity"; from: 1; to: 0; duration: Theme.anim.fast }
            }

            initialItem: DrivePage {
                drives: drivesModel
                scan: scanController
            }
        }
    }

    // About & Diagnostics Modal
    Popup {
        id: aboutDialog
        property string exportStatus: ""
        anchors.centerIn: parent
        width: Math.min(parent.width - Theme.space.lg * 2, 420)
        modal: true
        focus: true
        padding: 22

        Overlay.modal: Rectangle {
            color: window.tokens.scrim
        }

        background: Rectangle {
            radius: Theme.radius.panel
            color: window.tokens.surface
            border.width: 1
            border.color: window.tokens.borderStrong
        }

        contentItem: Column {
            spacing: Theme.space.md

            Row {
                spacing: 12

                Rectangle {
                    width: 36
                    height: 36
                    radius: 9
                    anchors.verticalCenter: parent.verticalCenter
                    color: window.tokens.primaryBg

                    AppIcon {
                        anchors.centerIn: parent
                        name: "brand"
                        size: 19
                        strokeWidth: 2.0
                        color: window.tokens.primaryFg
                    }
                }

                Column {
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 2

                    Text {
                        color: window.tokens.text
                        font.pixelSize: 15
                        font.weight: Font.DemiBold
                        textFormat: Text.PlainText
                        text: "Byteback " + Qt.application.version
                    }

                    Text {
                        color: window.tokens.textMuted
                        font.pixelSize: Theme.fontSize.caption
                        textFormat: Text.PlainText
                        text: qsTr("Read-only data recovery")
                    }
                }
            }

            Rectangle {
                width: parent.width
                height: 1
                color: window.tokens.borderSubtle
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: window.tokens.textSecondary
                textFormat: Text.PlainText
                text: qsTr("Free and open-source recovery. See the LICENSE file included with Byteback for the MIT License.")
            }

            Text {
                width: parent.width
                visible: text.length > 0
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.caption
                font.weight: Font.Medium
                color: window.tokens.accent
                textFormat: Text.PlainText
                text: aboutDialog.exportStatus
            }

            Row {
                anchors.right: parent.right
                spacing: Theme.space.sm

                AppButton {
                    tokens: window.tokens
                    variant: "secondary"
                    iconName: "download"
                    text: qsTr("Save diagnostics")
                    onClicked: {
                        aboutDialog.exportStatus = ""
                        diagnosticsFile.open()
                    }
                }

                AppButton {
                    tokens: window.tokens
                    variant: "primary"
                    text: qsTr("Close")
                    onClicked: aboutDialog.close()
                }
            }
        }
    }

    // Close Confirmation Modal
    Popup {
        id: closeConfirmPopup
        anchors.centerIn: parent
        width: Math.min(parent.width - Theme.space.lg * 2, 410)
        modal: true
        focus: true
        padding: 22

        Overlay.modal: Rectangle {
            color: window.tokens.scrim
        }

        background: Rectangle {
            radius: Theme.radius.panel
            color: window.tokens.surface
            border.width: 1
            border.color: window.tokens.borderStrong
        }

        contentItem: Column {
            spacing: Theme.space.md

            Row {
                spacing: 10

                AppIcon {
                    anchors.verticalCenter: parent.verticalCenter
                    name: "alert"
                    size: 18
                    color: window.tokens.warning
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 15
                    font.weight: Font.DemiBold
                    color: window.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Operation still running")
                }
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: window.tokens.textSecondary
                textFormat: Text.PlainText
                text: qsTr("Closing Byteback now will stop the active operation. Are you sure you want to exit?")
            }

            Row {
                anchors.right: parent.right
                spacing: Theme.space.sm

                AppButton {
                    tokens: window.tokens
                    variant: "secondary"
                    text: qsTr("Keep running")
                    onClicked: closeConfirmPopup.close()
                }

                AppButton {
                    tokens: window.tokens
                    variant: "danger"
                    text: qsTr("Stop and exit")
                    onClicked: {
                        if (window.scanActive) scanController.cancel()
                        if (scanController.recoveryRunning) scanController.stopRecovery()
                        if (scanController.tools.imageRunning) scanController.tools.stopImage()
                        window.forceClose = true
                        closeConfirmPopup.close()
                        window.close()
                    }
                }
            }
        }
    }

    FileDialog {
        id: diagnosticsFile
        title: qsTr("Save diagnostics to a new file")
        fileMode: FileDialog.SaveFile
        nameFilters: [qsTr("Text files (*.txt)")]
        defaultSuffix: "txt"
        onAccepted: aboutDialog.exportStatus = scanController.saveDiagnostics(selectedFile)
            ? qsTr("Diagnostics saved.")
            : qsTr("Could not save diagnostics. Choose a new text file on a different drive.")
    }
}
