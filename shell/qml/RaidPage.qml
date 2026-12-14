import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Theme.js" as Theme

// Multi-disk volume builder (RAID arrays, LVM2, Windows LDM).
Item {
    id: page
    required property var scan
    readonly property string navSection: "raid"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tools: page.scan.tools
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    // 0 = RAID set, 1 = LVM2 volume, 2 = Windows LDM volume
    property int volumeMode: 0
    property var members: []
    property bool layoutChecked: false
    readonly property var report: layoutChecked ? page.tools.raidReport : ({})
    readonly property var stripePresets: [4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576]
    readonly property bool hasRealMember: {
        for (var i = 0; i < page.members.length; ++i) {
            if (page.members[i] !== "missing") return true
        }
        return false
    }

    function openScanType(uri, label) {
        page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
            scan: page.scan,
            driveId: uri,
            driveLabel: label,
            isSsd: 0,
            encryption: 0
        })
    }

    function defaultOrderString(count) {
        var arr = []
        for (var i = 0; i < count; ++i) arr.push(String(i))
        return arr.join(",")
    }

    function parseOrderList(raw) {
        var parts = (raw || "").split(",")
        var out = []
        for (var i = 0; i < parts.length; ++i) {
            var v = parseInt(parts[i].trim(), 10)
            if (!isNaN(v) && v >= 0) out.push(v)
        }
        return out
    }

    function syncManualFromControls() {
        var lvl = levelBox.currentIndex
        var stripe = page.stripePresets[stripeBox.currentIndex] || 65536
        var off = parseInt(offsetField.text.trim(), 10)
        if (isNaN(off) || off < 0) off = 0
        var algo = algoBox.currentIndex
        var ord = orderField.text.trim()
        if (ord.length === 0) ord = page.defaultOrderString(page.members.length)
        var dly = parseInt(delayField.text.trim(), 10)
        if (isNaN(dly) || dly < 1) dly = 1
        var out = "level=" + lvl + ";stripe=" + stripe + ";offset=" + off + ";algorithm=" + algo + ";order=" + ord
        if (dly > 1) out += ";delay=" + dly
        if (reverseCheck.checked) out += ";reverse=1"
        manualLayout.text = out
        verifiedLayout.checked = false
    }

    function applyReportToControls() {
        if (!page.report || page.report.valid !== true) return
        if (page.report.levelIndex !== undefined && page.report.levelIndex >= 0 && page.report.levelIndex <= 10) {
            levelBox.currentIndex = page.report.levelIndex
        }
        if (page.report.stripeBytes !== undefined) {
            var idx = page.stripePresets.indexOf(Number(page.report.stripeBytes))
            if (idx >= 0) stripeBox.currentIndex = idx
        }
        if (page.report.dataOffsetSectors !== undefined) {
            offsetField.text = String(page.report.dataOffsetSectors)
        }
        if (page.report.algorithm !== undefined && page.report.algorithm >= 0 && page.report.algorithm <= 3) {
            algoBox.currentIndex = page.report.algorithm
        }
        if (page.report.zeroOrder !== undefined && String(page.report.zeroOrder).length > 0) {
            orderField.text = Array.isArray(page.report.zeroOrder)
                ? page.report.zeroOrder.join(",")
                : String(page.report.zeroOrder)
        }
    }

    function syncControlsFromManual(raw) {
        var toks = (raw || "").split(";")
        for (var i = 0; i < toks.length; ++i) {
            var kv = toks[i].split("=")
            if (kv.length !== 2) continue
            var k = kv[0].trim().toLowerCase()
            var v = kv[1].trim()
            if (k === "level") {
                var lv = parseInt(v, 10)
                if (!isNaN(lv) && lv >= 0 && lv <= 10) levelBox.currentIndex = lv
            } else if (k === "stripe") {
                var st = parseInt(v, 10)
                var sidx = page.stripePresets.indexOf(st)
                if (sidx >= 0) stripeBox.currentIndex = sidx
            } else if (k === "offset") {
                var off = parseInt(v, 10)
                if (!isNaN(off) && off >= 0) offsetField.text = String(off)
            } else if (k === "algorithm") {
                var al = parseInt(v, 10)
                if (!isNaN(al) && al >= 0 && al <= 3) algoBox.currentIndex = al
            } else if (k === "order" && v.length > 0) {
                orderField.text = v
            } else if (k === "delay") {
                var dl = parseInt(v, 10)
                if (!isNaN(dl) && dl >= 1 && dl <= 256) delayField.text = String(dl)
            } else if (k === "reverse") {
                reverseCheck.checked = (v === "1" || v.toLowerCase() === "true")
            }
        }
    }

    Connections {
        target: page.tools
        function onRaidChanged() {
            if (page.layoutChecked && page.tools.raidReport && page.tools.raidReport.valid === true) {
                page.applyReportToControls()
            }
        }
    }

    FileDialog {
        id: memberDialog
        title: page.volumeMode === 0
               ? qsTr("Choose the member images of the RAID set")
               : qsTr("Choose the disk images of the volume")
        fileMode: FileDialog.OpenFiles
        onAccepted: {
            var chosen = []
            for (var i = 0; i < selectedFiles.length; ++i)
                chosen.push(page.scan.localPath(selectedFiles[i]))
            page.members = chosen
            page.layoutChecked = false
            manualLayout.text = ""
            orderField.text = page.defaultOrderString(chosen.length)
            verifiedLayout.checked = false
            if (page.tools && page.tools.resetRaidPreview) page.tools.resetRaidPreview()
        }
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
                text: qsTr("Multi-disk volume builder")
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: page.volumeMode === 0
                      ? qsTr("Choose the images or drives of every member (2 to 64, auto-detect supports up to 16). Parity alone cannot verify the layout.")
                      : page.volumeMode === 3
                        ? qsTr("Choose the member disk images of the pool (1 to 64). Missing parity or mirror copies are rebuilt when possible.")
                        : page.volumeMode === 4
                          ? qsTr("Choose the member disk images in stripe order (2 to 32). Add missing disk slots for absent children — parity rebuilds them.")
                          : qsTr("Choose one or more member disk images (1 to 64) belonging to the logical volume group.")
            }
        }

        Flow {
            width: parent.width
            spacing: 8

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 0 ? "pill" : "secondary"
                checked: page.volumeMode === 0
                iconName: "layers"
                text: qsTr("RAID array")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 0
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 1 ? "pill" : "secondary"
                checked: page.volumeMode === 1
                iconName: "drive"
                text: qsTr("LVM2 volume")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 1
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 2 ? "pill" : "secondary"
                checked: page.volumeMode === 2
                iconName: "drive"
                text: qsTr("Windows LDM")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 2
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 3 ? "pill" : "secondary"
                checked: page.volumeMode === 3
                iconName: "drive"
                text: qsTr("Storage Spaces")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 3
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 4 ? "pill" : "secondary"
                checked: page.volumeMode === 4
                iconName: "drive"
                text: qsTr("ZFS raidz pool")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 4
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 5 ? "pill" : "secondary"
                checked: page.volumeMode === 5
                iconName: "drive"
                text: qsTr("Btrfs multi-device")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 5
            }

            AppButton {
                tokens: page.tokens
                variant: page.volumeMode === 6 ? "pill" : "secondary"
                checked: page.volumeMode === 6
                iconName: "drive"
                text: qsTr("Apple Fusion Drive")
                enabled: !page.tools.raidSearching
                onClicked: page.volumeMode = 6
            }
        }
    }

    Flickable {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.topMargin: 14
        anchors.bottomMargin: 8
        clip: true
        contentWidth: width
        contentHeight: body.implicitHeight + 24
        ScrollBar.vertical: ScrollBar {}

        Column {
            id: body
            width: Math.min(parent.width - 56, 960)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: 14

            // Member Selection Card
            Rectangle {
                width: parent.width
                height: membersCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: membersCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 12

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "disc"
                            text: qsTr("Choose member images")
                            enabled: !page.tools.raidSearching
                            onClicked: memberDialog.open()
                        }

                        AppButton {
                            visible: page.volumeMode === 0 || page.volumeMode === 4
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "plus"
                            text: qsTr("Add missing disk slot")
                            enabled: !page.tools.raidSearching && page.members.length >= 1 && page.members.length < (page.volumeMode === 4 ? 32 : 64)
                            onClicked: {
                                var next = page.members.slice()
                                next.push("missing")
                                page.members = next
                                page.layoutChecked = false
                                orderField.text = page.defaultOrderString(next.length)
                                page.syncManualFromControls()
                                if (page.tools && page.tools.resetRaidPreview) page.tools.resetRaidPreview()
                            }
                        }

                        AppField {
                            id: physDriveField
                            tokens: page.tokens
                            width: 190
                            enabled: !page.tools.raidSearching
                            placeholderText: qsTr("Drive (e.g. PhysicalDrive2)")
                            Accessible.name: qsTr("Physical drive path to add")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "drive"
                            text: qsTr("Add physical drive")
                            enabled: !page.tools.raidSearching && physDriveField.text.trim().length > 0 && page.members.length < (page.volumeMode === 4 ? 32 : 64)
                            onClicked: {
                                var next = page.members.slice()
                                next.push(physDriveField.text.trim())
                                page.members = next
                                physDriveField.text = ""
                                page.layoutChecked = false
                                orderField.text = page.defaultOrderString(next.length)
                                page.syncManualFromControls()
                                if (page.tools && page.tools.resetRaidPreview) page.tools.resetRaidPreview()
                            }
                        }

                        AppButton {
                            visible: page.volumeMode === 0
                            tokens: page.tokens
                            variant: "primary"
                            iconName: "search"
                            text: qsTr("Detect layout")
                            enabled: !page.tools.raidSearching && page.members.length >= 2 && page.members.length <= 16 && page.members.indexOf("missing") < 0
                            onClicked: {
                                page.layoutChecked = true
                                verifiedLayout.checked = false
                                manualLayout.text = ""
                                page.tools.detectRaid(page.members)
                            }
                        }

                        AppButton {
                            visible: page.volumeMode !== 0
                            tokens: page.tokens
                            variant: "primary"
                            highlighted: true
                            iconName: "play"
                            text: page.volumeMode === 1 ? qsTr("Scan LVM2 volume")
                                : page.volumeMode === 3 ? qsTr("Scan Storage Spaces pool")
                                : page.volumeMode === 4 ? qsTr("Scan raidz pool")
                                : page.volumeMode === 5 ? qsTr("Scan btrfs volume")
                                : page.volumeMode === 6 ? qsTr("Scan Apple Fusion Drive")
                                : qsTr("Scan Windows LDM")
                            enabled: page.hasRealMember && page.members.length >= ((page.volumeMode === 4 || page.volumeMode === 5 || page.volumeMode === 6) ? 2 : 1) && page.members.length <= (page.volumeMode === 6 ? 2 : (page.volumeMode === 4 ? 32 : 64))
                            onClicked: {
                                var prefix = page.volumeMode === 1 ? "lvm:" : page.volumeMode === 3 ? "ss:" : page.volumeMode === 4 ? "zfs:" : page.volumeMode === 5 ? "btrfs:" : page.volumeMode === 6 ? "fusion:" : "ldm:"
                                var label = page.volumeMode === 1 ? qsTr("LVM2 volume")
                                          : page.volumeMode === 3 ? qsTr("Storage Spaces pool")
                                          : page.volumeMode === 4 ? qsTr("ZFS raidz pool")
                                          : page.volumeMode === 5 ? qsTr("Btrfs multi-device")
                                          : page.volumeMode === 6 ? qsTr("Apple Fusion Drive")
                                          : qsTr("Windows LDM volume")
                                page.openScanType(prefix + page.members.join("|"), label)
                            }
                        }

                        BusyIndicator {
                            width: 24
                            height: 24
                            running: page.tools.raidSearching
                            visible: running
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WrapAnywhere
                        font.pixelSize: Theme.fontSize.body
                        color: page.members.length > 0 ? page.tokens.text : page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.members.length > 0
                              ? qsTr("%1 member(s): %2").arg(page.members.length).arg(page.members.join(", "))
                              : qsTr("No member images chosen")
                    }

                    Text {
                        width: parent.width
                        visible: page.layoutChecked && page.tools.raidError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.tools.raidError
                    }

                    Text {
                        width: parent.width
                        visible: page.volumeMode === 0 && page.report.valid === false
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("No RAID layout reached the confidence floor for these members.")
                    }
                }
            }

            // Detected Report Card
            Rectangle {
                width: parent.width
                visible: page.volumeMode === 0 && page.report.valid === true
                height: reportColumn.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.report.filesystemConfirmed ? page.tokens.successBorder : page.tokens.border

                Column {
                    id: reportColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: 16
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Detected layout: %1").arg(page.report.level)
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: page.report.filesystemConfirmed ? qsTr("Filesystem confirmed") : qsTr("Needs verification")
                            bgColor: page.report.filesystemConfirmed ? page.tokens.successSurface : page.tokens.warningSurface
                            fgColor: page.report.filesystemConfirmed ? page.tokens.success : page.tokens.warning
                        }
                    }

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: qsTr("Stripe size: %1 bytes  •  Confidence: %2")
                              .arg(page.report.stripeBytes)
                              .arg(Number(page.report.confidence).toFixed(2))
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Member order in the set: %1").arg((page.report.memberOrder || []).join(", "))
                    }

                    Flow {
                        width: parent.width
                        visible: (page.report.stripeCandidateValues || []).length > 0
                        spacing: 6

                        Text {
                            height: 30
                            verticalAlignment: Text.AlignVCenter
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Candidate stripe sizes:")
                        }

                        Repeater {
                            model: page.report.stripeCandidateValues || []
                            delegate: AppButton {
                                required property var modelData
                                tokens: page.tokens
                                compact: true
                                variant: "pill"
                                text: Math.round(Number(modelData) / 1024) + " KiB"
                                onClicked: {
                                    var idx = page.stripePresets.indexOf(Number(modelData))
                                    if (idx >= 0) {
                                        stripeBox.currentIndex = idx
                                        page.syncManualFromControls()
                                    }
                                }
                            }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.report.manualRequired === true
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.warning
                        textFormat: Text.PlainText
                        text: visible ? qsTr("Manual verification required. Suggested parameters: %1").arg(page.report.suggestedLayout || "") : ""
                    }
                }
            }

            // Structured Parameter Controls + Live Preview
            Rectangle {
                width: parent.width
                visible: page.volumeMode === 0 && page.members.length >= 2
                height: paramsCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: paramsCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 12

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Manual parameters & live preview")
                    }

                    Flow {
                        width: parent.width
                        spacing: 10

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Level") }
                            AppCombo {
                                id: levelBox
                                tokens: page.tokens
                                width: 124
                                model: ["RAID 0", "RAID 1", "RAID 5", "RAID 6", "RAID 10", "JBOD", "RAID 1E", "RAID 50", "RAID 60", "RAID 5E", "RAID 4"]
                                currentIndex: 2
                                Accessible.name: qsTr("RAID level")
                                onActivated: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Stripe size") }
                            AppCombo {
                                id: stripeBox
                                tokens: page.tokens
                                width: 118
                                model: ["4 KiB", "8 KiB", "16 KiB", "32 KiB", "64 KiB", "128 KiB", "256 KiB", "512 KiB", "1 MiB"]
                                currentIndex: 4
                                Accessible.name: qsTr("Stripe size")
                                onActivated: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Data offset (blocks)") }
                            AppField {
                                id: offsetField
                                tokens: page.tokens
                                width: 120
                                text: "0"
                                Accessible.name: qsTr("Data offset in 512-byte blocks")
                                onTextEdited: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Parity algorithm") }
                            AppCombo {
                                id: algoBox
                                tokens: page.tokens
                                width: 164
                                model: ["Left Asymmetric", "Left Symmetric", "Right Asymmetric", "Right Symmetric"]
                                Accessible.name: qsTr("Parity algorithm")
                                onActivated: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Member order") }
                            AppField {
                                id: orderField
                                tokens: page.tokens
                                width: 140
                                placeholderText: "0,1,2"
                                Accessible.name: qsTr("Zero-based member order")
                                onTextEdited: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Parity delay") }
                            AppField {
                                id: delayField
                                tokens: page.tokens
                                width: 84
                                text: "1"
                                Accessible.name: qsTr("Parity rotation delay (1 to 256)")
                                onTextEdited: page.syncManualFromControls()
                            }
                        }

                        Column {
                            spacing: 4
                            Text { font.pixelSize: Theme.fontSize.micro; color: page.tokens.textMuted; textFormat: Text.PlainText; text: qsTr("Direction") }
                            AppCheck {
                                id: reverseCheck
                                tokens: page.tokens
                                text: qsTr("Reverse layout")
                                onToggled: page.syncManualFromControls()
                            }
                        }
                    }

                    AppField {
                        id: manualLayout
                        tokens: page.tokens
                        width: parent.width
                        enabled: !page.tools.raidSearching
                        Accessible.name: qsTr("Manual RAID layout")
                        placeholderText: qsTr("level=2;stripe=65536;offset=0;algorithm=0;order=0,1,2")
                        onTextEdited: {
                            verifiedLayout.checked = false
                            page.syncControlsFromManual(text)
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            text: qsTr("Fill suggested layout")
                            visible: page.report.manualRequired === true && (page.report.suggestedLayout || "").length > 0
                            enabled: !page.tools.raidSearching
                            onClicked: {
                                manualLayout.text = page.report.suggestedLayout
                                page.applyReportToControls()
                                verifiedLayout.checked = false
                            }
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "eye"
                            text: qsTr("Preview start bytes")
                            enabled: !page.tools.raidSearching && !page.tools.raidPreviewLoading && page.members.length >= 2
                            onClicked: {
                                var stripe = page.stripePresets[stripeBox.currentIndex] || 65536
                                var off = parseInt(offsetField.text.trim(), 10)
                                if (isNaN(off) || off < 0) off = 0
                                var ord = page.parseOrderList(orderField.text)
                                if (ord.length !== page.members.length) {
                                    ord = page.parseOrderList(page.defaultOrderString(page.members.length))
                                }
                                page.tools.previewRaidCandidate(page.members, levelBox.currentIndex, stripe, off, algoBox.currentIndex, ord, 0)
                            }
                        }

                        BusyIndicator {
                            width: 24
                            height: 24
                            running: page.tools.raidPreviewLoading
                            visible: running
                        }

                        StatusBadge {
                            visible: page.tools.raidPreviewText.length > 0 && !page.tools.raidPreviewLoading
                            text: page.tools.raidPreviewFsConfirmed ? qsTr("Boot signature found") : qsTr("No known boot signature")
                            bgColor: page.tools.raidPreviewFsConfirmed ? page.tokens.successSurface : page.tokens.surfaceMuted
                            fgColor: page.tools.raidPreviewFsConfirmed ? page.tokens.success : page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.tools.raidPreviewError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.tools.raidPreviewError
                    }

                    Rectangle {
                        width: parent.width
                        height: 156
                        visible: page.tools.raidPreviewText.length > 0
                        radius: Theme.radius.control
                        color: page.tokens.surfaceElevated
                        border.width: 1
                        border.color: page.tokens.borderSubtle
                        clip: true

                        Flickable {
                            anchors.fill: parent
                            anchors.margins: 10
                            contentWidth: previewEdit.width
                            contentHeight: previewEdit.height
                            clip: true
                            ScrollBar.vertical: ScrollBar {}
                            ScrollBar.horizontal: ScrollBar {}

                            TextEdit {
                                id: previewEdit
                                width: Math.max(parent.width, implicitWidth)
                                readOnly: true
                                selectByMouse: true
                                font.family: "Consolas"
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.text
                                textFormat: TextEdit.PlainText
                                text: page.tools.raidPreviewText
                            }
                        }
                    }

                    AppCheck {
                        id: verifiedLayout
                        tokens: page.tokens
                        visible: manualLayout.text.trim().length > 0
                        text: qsTr("I checked these settings against the original layout")
                    }

                    AppButton {
                        tokens: page.tokens
                        variant: "primary"
                        highlighted: true
                        iconName: "play"
                        text: qsTr("Scan this RAID set")
                        enabled: page.hasRealMember && !page.tools.raidSearching && (manualLayout.text.trim().length > 0
                            ? verifiedLayout.checked : page.report.valid === true && !page.report.manualRequired)
                        onClicked: {
                            var layout = manualLayout.text.trim()
                            page.openScanType("raid:" + (layout.length > 0 ? layout + "|" : "") + page.members.join("|"),
                                              qsTr("RAID set (%1 members)").arg(page.members.length))
                        }
                    }
                }
            }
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
                enabled: !page.tools.raidSearching
                onClicked: page.StackView.view.pop()
            }
        }
    }
}
