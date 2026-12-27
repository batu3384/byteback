import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

Item {
    id: page
    required property var scan
    readonly property string navSection: "drives"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property bool isExpertMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.expertMode : false
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    property bool listViewMode: false
    property bool folderSidebarOpen: true
    property bool previewPaneOpen: true
    property bool filtersDrawerOpen: false
    property int currentRowIndex: -1
    property int lastSelectedAnchor: -1
    property int lastLiveCount: -1
    property var currentFileId: 0
    readonly property int generation: page.scan.resultsModel.generation
    readonly property var selectedRow: page.currentRowIndex >= 0 ? page.scan.resultsModel.rowAt(page.currentRowIndex) : ({})
    readonly property var counts: page.scan.resultsModel.categoryCounts
    readonly property bool scanActive: page.scan.state === ScanController.Scanning || page.scan.state === ScanController.Paused
    readonly property bool hasFolders: (page.scan.resultsModel.folderTreeNodes && page.scan.resultsModel.folderTreeNodes.length > 0) ||
                                       page.scan.resultsModel.folders.length > 0
    readonly property bool showVirtualMountControls: Boolean(
        page.isExpertMode && page.scan &&
        page.scan.virtualMountAvailable === true &&
        page.scan.mountVirtualDrive !== undefined
    )
    readonly property bool folderOverlayMode: page.width < 940
    readonly property bool showFolderSidebar: page.folderSidebarOpen && page.hasFolders
    readonly property bool showInlineFolderSidebar: page.showFolderSidebar && !page.folderOverlayMode
    readonly property bool showPreviewPane: page.previewPaneOpen
    readonly property int totalPages: Math.max(1, Math.ceil(page.scan.resultsModel.filteredCount / Math.max(1, page.scan.resultsModel.pageSize)))
    property int prevScanState: page.scan.state
    property int savedSizeIndex: 0
    property int savedDateIndex: 0
    readonly property bool hasAdvancedFilters: page.scan.resultsModel.statusFilter !== -1 ||
                                               page.scan.resultsModel.sortOrder.length > 0 ||
                                               page.scan.resultsModel.sizeMin > 0 ||
                                               page.scan.resultsModel.sizeMax > 0 ||
                                               page.scan.resultsModel.dateFrom > 0 ||
                                               page.scan.resultsModel.dateTo > 0 ||
                                               page.scan.resultsModel.includeDuplicates
                                               || page.scan.resultsModel.extensionFilter.length > 0

    function selectRow(idx) {
        page.currentRowIndex = idx
        grid.currentIndex = idx
        listView.currentIndex = idx
        var r = idx >= 0 ? page.scan.resultsModel.rowAt(idx) : ({})
        page.currentFileId = (r && r.fileId !== undefined) ? r.fileId : 0
    }

    function moveSelection(delta) {
        var total = page.listViewMode ? listView.count : grid.count
        if (total <= 0) return
        var next = page.currentRowIndex < 0
                 ? 0
                 : Math.max(0, Math.min(total - 1, page.currentRowIndex + delta))
        page.selectRow(next)
        page.lastSelectedAnchor = next
        if (page.listViewMode) {
            listView.positionViewAtIndex(next, ListView.Contain)
            listView.forceActiveFocus()
        } else {
            grid.positionViewAtIndex(next, GridView.Contain)
            grid.forceActiveFocus()
        }
    }

    function chanceLabel(tier, lang) {
        void lang
        if (tier === 2) return qsTr("Good")
        if (tier === 1) return qsTr("Fair")
        return qsTr("Low")
    }

    function chanceColor(tier) {
        if (tier === 2) return page.tokens.success
        if (tier === 1) return page.tokens.warning
        return page.tokens.danger
    }

    function chanceBg(tier) {
        if (tier === 2) return page.tokens.successSurface
        if (tier === 1) return page.tokens.warningSurface
        return page.tokens.dangerSurface
    }

    function stateLabel(rowStatus, isReconstructed, lang) {
        void lang
        if (isReconstructed) return qsTr("Reconstructed")
        return rowStatus === 1 ? qsTr("Existing") : qsTr("Deleted")
    }

    function categoryIcon(cat) {
        if (cat === "Image") return "image"
        if (cat === "Video") return "video"
        if (cat === "Audio") return "audio"
        if (cat === "Archive") return "archive"
        return "file"
    }

    function isImageRow(cat, ext) {
        if (cat === "Image") return true
        var e = (ext || "").toLowerCase()
        return e === "jpg" || e === "jpeg" || e === "png" || e === "gif" || e === "bmp" ||
               e === "webp" || e === "tif" || e === "tiff" ||
               e === "heic" || e === "heif" || e === "avif" ||
               e === "cr2" || e === "nef" || e === "arw" || e === "dng" ||
               e === "orf" || e === "rw2" || e === "raf" || e === "cr3"
    }

    function isPdfRow(ext) {
        return (ext || "").toLowerCase() === "pdf"
    }

    function isVideoRow(cat, ext) {
        if (cat === "Video") return true
        var e = (ext || "").toLowerCase()
        return e === "mp4" || e === "mov" || e === "m4v" || e === "avi" ||
               e === "wmv" || e === "mkv" || e === "mts" || e === "m2ts" ||
               e === "3gp" || e === "webm"
    }

    function statusComboIndex() {
        var s = page.scan.resultsModel.statusFilter
        if (s === 0) return 1
        if (s === 1) return 2
        if (s === 2) return 3
        return 0
    }

    function sortComboIndex() {
        var keys = ["", "confidence_desc", "size_desc", "size_asc", "name_asc", "date_desc"]
        var idx = keys.indexOf(page.scan.resultsModel.sortOrder)
        return idx >= 0 ? idx : 0
    }

    Component.onCompleted: page.scan.resultsModel.reload()

    Timer {
        interval: 2000
        repeat: true
        running: page.visible && page.scan.state === ScanController.Scanning
        onTriggered: {
            if (page.scan.filesFound === page.lastLiveCount) {
                return
            }
            page.lastLiveCount = page.scan.filesFound
            var keepId = page.currentFileId
            page.scan.resultsModel.refreshLive()
            if (keepId > 0) {
                page.currentRowIndex = page.scan.resultsModel.indexOfFileId(keepId)
            }
        }
    }

    Timer {
        id: searchDebounce
        interval: 200
        repeat: false
        onTriggered: page.scan.resultsModel.searchQuery = searchBox.text
    }

    Timer {
        id: extensionDebounce
        interval: 300
        repeat: false
        onTriggered: page.scan.resultsModel.extensionFilter = extensionBox.text
    }

    Shortcut {
        sequence: StandardKey.Find
        enabled: page.visible
        onActivated: {
            searchBox.forceActiveFocus()
            searchBox.selectAll()
        }
    }

    Shortcut {
        sequence: StandardKey.SelectAll
        enabled: page.visible && !searchBox.activeFocus && page.scan.resultsModel.filteredCount > 0
        onActivated: page.scan.resultsModel.selectAllMatching()
    }

    Shortcut {
        sequence: "Escape"
        enabled: page.visible
        onActivated: {
            if (page.filtersDrawerOpen) {
                page.filtersDrawerOpen = false
            } else if (page.scan.resultsModel.selectedCount > 0) {
                page.scan.resultsModel.clearSelection()
            }
        }
    }

    Connections {
        target: page.scan
        function onStateChanged() {
            if (page.prevScanState === ScanController.Scanning &&
                page.scan.state !== ScanController.Scanning) {
                page.scan.resultsModel.reload()
            }
            page.prevScanState = page.scan.state
        }
    }

    Connections {
        target: page.scan.resultsModel
        function onPageChanged() {
            page.selectRow(-1)
            page.lastSelectedAnchor = -1
        }
        function onFilterChanged() {
            if (!searchDebounce.running && searchBox.text !== page.scan.resultsModel.searchQuery) {
                searchBox.text = page.scan.resultsModel.searchQuery
            }
            if (!extensionDebounce.running && extensionBox.text !== page.scan.resultsModel.extensionFilter) {
                extensionBox.text = page.scan.resultsModel.extensionFilter
            }
            statusCombo.currentIndex = page.statusComboIndex()
            sortCombo.currentIndex = page.sortComboIndex()
            dupBox.checked = page.scan.resultsModel.includeDuplicates
            if (page.scan.resultsModel.sizeMin === 0 && page.scan.resultsModel.sizeMax === 0) {
                page.savedSizeIndex = 0
                sizeCombo.currentIndex = 0
            }
            if (page.scan.resultsModel.dateFrom === 0 && page.scan.resultsModel.dateTo === 0) {
                page.savedDateIndex = 0
                dateCombo.currentIndex = 0
            }
        }
    }

    // Compact Top Header + Single Action Toolbar + Collapsible Filter Drawer
    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 16
        spacing: 10

        // Row 1: StepBar + Summary + Expert Quick Buttons (responsive wrap at narrow widths)
        Flow {
            width: parent.width
            spacing: 8

            StepBar {
                currentStep: 2
                tokens: page.tokens
            }

            Row {
                spacing: 6

                StatusBadge {
                    anchors.verticalCenter: parent.verticalCenter
                    text: qsTr("%1 shown of %2 · %3 selected")
                          .arg(page.scan.resultsModel.filteredCount)
                          .arg(page.scan.resultsModel.totalCount)
                          .arg(page.scan.resultsModel.selectedCount)
                    bgColor: page.tokens.surfaceElevated
                    fgColor: page.tokens.textMuted
                    borderColor: page.tokens.borderSubtle
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    visible: page.scan.resultsModel.selectedCount > 0 && page.scan.selectedTotalBytes > 0
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: Format.formatSize(page.scan.selectedTotalBytes)
                }

                AppButton {
                    visible: page.isExpertMode
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "code"
                    text: qsTr("Expert view")
                    enabled: page.currentRowIndex >= 0 || (page.scan && (page.scan.sourceId || "").length > 0)
                    onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertPage.qml"), {
                        scan: page.scan,
                        row: page.selectedRow
                    })
                }

                AppButton {
                    visible: page.isExpertMode
                    tokens: page.tokens
                    compact: true
                    variant: "ghost"
                    iconName: "activity"
                    text: qsTr("Drive details")
                    onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertDrivePage.qml"), {scan: page.scan})
                }

                AppButton {
                    visible: page.isExpertMode
                    tokens: page.tokens
                    compact: true
                    variant: "ghost"
                    iconName: "table"
                    text: qsTr("Table view")
                    onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertResultsPage.qml"), {scan: page.scan})
                }
            }
        }

        // Row 2: Unified Search + View + Selection Toolbar
        Flow {
            width: parent.width
            spacing: 8

            AppField {
                id: searchBox
                tokens: page.tokens
                iconName: "search"
                width: Math.min(300, Math.max(180, parent.width * 0.30))
                placeholderText: qsTr("Filter by name or folder…")
                Accessible.name: qsTr("Filter files by name or folder")
                text: page.scan.resultsModel.searchQuery
                onTextEdited: searchDebounce.restart()
                onAccepted: {
                    searchDebounce.stop()
                    page.scan.resultsModel.searchQuery = text
                }
            }

            AppButton {
                tokens: page.tokens
                variant: (page.filtersDrawerOpen || page.hasAdvancedFilters) ? "pill" : "secondary"
                checked: page.filtersDrawerOpen || page.hasAdvancedFilters
                iconName: "sliders"
                text: page.hasAdvancedFilters ? qsTr("Filters •") : qsTr("Filters")
                onClicked: page.filtersDrawerOpen = !page.filtersDrawerOpen
            }

            AppButton {
                visible: page.hasFolders
                tokens: page.tokens
                variant: page.folderSidebarOpen ? "pill" : "secondary"
                checked: page.folderSidebarOpen
                iconName: "folder"
                text: qsTr("Folders")
                onClicked: page.folderSidebarOpen = !page.folderSidebarOpen
            }

            AppButton {
                tokens: page.tokens
                variant: page.previewPaneOpen ? "pill" : "secondary"
                checked: page.previewPaneOpen
                iconName: "eye"
                text: qsTr("Preview")
                onClicked: page.previewPaneOpen = !page.previewPaneOpen
            }

            AppCombo {
                id: mountLetterCombo
                visible: page.showVirtualMountControls && !page.scan.virtualMountActive
                tokens: page.tokens
                compact: true
                width: 72
                model: (page.scan && page.scan.availableMountLetters && page.scan.availableMountLetters.length > 0)
                       ? page.scan.availableMountLetters : ["Z:"]
                Accessible.name: qsTr("Drive letter for virtual mount")
            }

            AppButton {
                visible: page.showVirtualMountControls
                tokens: page.tokens
                variant: (page.scan && page.scan.virtualMountActive) ? "primary" : "secondary"
                iconName: "drive"
                enabled: !page.scanActive && !(page.scan && page.scan.virtualMountBusy)
                text: (page.scan && page.scan.virtualMountActive)
                      ? qsTr("Unmount %1").arg(page.scan.virtualMountPoint)
                      : ((page.scan && page.scan.virtualMountBusy) ? qsTr("Mounting…") : qsTr("Mount as drive"))
                onClicked: {
                    if (!page.scan) return
                    if (page.scan.virtualMountActive) page.scan.unmountVirtualDrive()
                    else page.scan.mountVirtualDrive(mountLetterCombo.currentText || "AUTO")
                }
            }

            Text {
                visible: page.showVirtualMountControls && page.scan.virtualMountStatus && page.scan.virtualMountStatus.length > 0
                height: 36
                verticalAlignment: Text.AlignVCenter
                width: Math.min(320, parent.width)
                elide: Text.ElideRight
                font.pixelSize: Theme.fontSize.caption
                color: (page.scan && page.scan.virtualMountActive) ? page.tokens.success : page.tokens.warning
                textFormat: Text.PlainText
                text: (page.scan && page.scan.virtualMountStatus) ? page.scan.virtualMountStatus : ""
            }

            // Segmented Grid / List Switch
            Rectangle {
                height: 36
                width: 76
                radius: Theme.radius.control
                color: page.tokens.surfaceMuted
                border.width: 1
                border.color: page.tokens.borderSubtle

                Row {
                    anchors.fill: parent
                    anchors.margins: 3
                    spacing: 2

                    Rectangle {
                        width: 34; height: parent.height
                        radius: 6
                        color: !page.listViewMode ? page.tokens.surface : "transparent"
                        border.width: !page.listViewMode ? 1 : 0
                        border.color: page.tokens.border

                        AppIcon {
                            anchors.centerIn: parent
                            name: "grid"
                            size: 15
                            color: !page.listViewMode ? page.tokens.accent : page.tokens.textMuted
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: page.listViewMode = false
                        }
                    }

                    Rectangle {
                        width: 34; height: parent.height
                        radius: 6
                        color: page.listViewMode ? page.tokens.surface : "transparent"
                        border.width: page.listViewMode ? 1 : 0
                        border.color: page.tokens.border

                        AppIcon {
                            anchors.centerIn: parent
                            name: "list"
                            size: 15
                            color: page.listViewMode ? page.tokens.accent : page.tokens.textMuted
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: page.listViewMode = true
                        }
                    }
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "secondary"
                text: qsTr("Select matching")
                enabled: page.scan.resultsModel.filteredCount > 0
                onClicked: page.scan.resultsModel.selectAllMatching()
            }

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                text: qsTr("Clear")
                enabled: page.scan.resultsModel.selectedCount > 0
                onClicked: page.scan.resultsModel.clearSelection()
            }
        }

        // Row 3: Sleek Category Tab Strip (clean underline tabs — zero pill spam)
        Rectangle {
            width: parent.width
            height: 34
            color: "transparent"

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: page.tokens.borderSubtle
            }

            Flickable {
                anchors.fill: parent
                contentWidth: tabRow.implicitWidth
                clip: true

                Row {
                    id: tabRow
                    height: parent.height
                    spacing: 2

                    Repeater {
                        model: [
                            { key: "",         icon: "layers",  label: qsTr("All"),       countKey: "total" },
                            { key: "Image",    icon: "image",   label: qsTr("Images"),    countKey: "image" },
                            { key: "Document", icon: "file",    label: qsTr("Documents"), countKey: "document" },
                            { key: "Video",    icon: "video",   label: qsTr("Video"),     countKey: "video" },
                            { key: "Audio",    icon: "audio",   label: qsTr("Audio"),     countKey: "audio" },
                            { key: "Archive",  icon: "archive", label: qsTr("Archives"),  countKey: "archive" },
                            { key: "Other",    icon: "file",    label: qsTr("Other"),     countKey: "other" }
                        ]

                        delegate: Item {
                            required property var modelData
                            readonly property bool active: page.scan.resultsModel.categoryFilter === modelData.key
                            width: catTabContent.implicitWidth + 18
                            height: parent.height

                            Rectangle {
                                anchors.fill: parent
                                anchors.bottomMargin: 2
                                radius: 6
                                color: catHover.hovered && !active ? page.tokens.surfaceHover : "transparent"
                            }

                            Row {
                                id: catTabContent
                                anchors.centerIn: parent
                                spacing: 5

                                AppIcon {
                                    anchors.verticalCenter: parent.verticalCenter
                                    name: modelData.icon
                                    size: 13
                                    color: active ? page.tokens.text : page.tokens.textMuted
                                }

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: Theme.fontSize.caption
                                    font.weight: active ? Font.DemiBold : Font.Normal
                                    color: active ? page.tokens.text : page.tokens.textSecondary
                                    textFormat: Text.PlainText
                                    text: modelData.label
                                }

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    font.pixelSize: Theme.fontSize.micro
                                    color: active ? page.tokens.textSecondary : page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: String(page.counts[modelData.countKey] || 0)
                                }
                            }

                            Rectangle {
                                visible: active
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.bottom: parent.bottom
                                anchors.leftMargin: 6
                                anchors.rightMargin: 6
                                height: 2
                                radius: 1
                                color: page.tokens.accent
                            }

                            HoverHandler {
                                id: catHover
                                cursorShape: Qt.PointingHandCursor
                            }
                            TapHandler {
                                onTapped: page.scan.resultsModel.categoryFilter = modelData.key
                            }
                        }
                    }
                }
            }
        }

        // Collapsible Advanced Filter Drawer (Zero Clutter by Default)
        Rectangle {
            width: parent.width
            visible: page.filtersDrawerOpen
            height: visible ? filterFlow.implicitHeight + 20 : 0
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Flow {
                id: filterFlow
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 10
                spacing: 8

                AppCombo {
                    id: statusCombo
                    tokens: page.tokens
                    compact: true
                    width: 138
                    Accessible.name: qsTr("File state filter")
                    model: [qsTr("All states"), qsTr("Deleted"), qsTr("Existing"), qsTr("Reconstructed")]
                    onModelChanged: currentIndex = page.statusComboIndex()
                    Component.onCompleted: currentIndex = page.statusComboIndex()
                    onActivated: {
                        var map = [-1, 0, 1, 2]
                        page.scan.resultsModel.statusFilter = map[currentIndex]
                    }
                }

                AppCombo {
                    id: sizeCombo
                    tokens: page.tokens
                    compact: true
                    width: 130
                    Accessible.name: qsTr("File size filter")
                    model: [qsTr("All sizes"), qsTr("< 1 MB"), qsTr("1–10 MB"), qsTr("10–100 MB"), qsTr("> 100 MB")]
                    onModelChanged: currentIndex = page.savedSizeIndex
                    onActivated: {
                        page.savedSizeIndex = currentIndex
                        var mb = 1024 * 1024
                        if (currentIndex === 0) {
                            page.scan.resultsModel.sizeMin = 0
                            page.scan.resultsModel.sizeMax = 0
                        } else if (currentIndex === 1) {
                            page.scan.resultsModel.sizeMin = 0
                            page.scan.resultsModel.sizeMax = mb
                        } else if (currentIndex === 2) {
                            page.scan.resultsModel.sizeMin = mb
                            page.scan.resultsModel.sizeMax = 10 * mb
                        } else if (currentIndex === 3) {
                            page.scan.resultsModel.sizeMin = 10 * mb
                            page.scan.resultsModel.sizeMax = 100 * mb
                        } else {
                            page.scan.resultsModel.sizeMin = 100 * mb
                            page.scan.resultsModel.sizeMax = 0
                        }
                    }
                }

                AppCombo {
                    id: dateCombo
                    tokens: page.tokens
                    compact: true
                    width: 138
                    Accessible.name: qsTr("Modified date filter")
                    model: [qsTr("Any time"), qsTr("Last 7 days"), qsTr("Last 30 days"), qsTr("Last year")]
                    onModelChanged: currentIndex = page.savedDateIndex
                    onActivated: {
                        page.savedDateIndex = currentIndex
                        var nowSec = Math.floor(Date.now() / 1000)
                        if (currentIndex === 0) {
                            page.scan.resultsModel.dateFrom = 0
                            page.scan.resultsModel.dateTo = 0
                        } else if (currentIndex === 1) {
                            page.scan.resultsModel.dateFrom = nowSec - 7 * 86400
                            page.scan.resultsModel.dateTo = 0
                        } else if (currentIndex === 2) {
                            page.scan.resultsModel.dateFrom = nowSec - 30 * 86400
                            page.scan.resultsModel.dateTo = 0
                        } else {
                            page.scan.resultsModel.dateFrom = nowSec - 365 * 86400
                            page.scan.resultsModel.dateTo = 0
                        }
                    }
                }

                AppCombo {
                    id: sortCombo
                    tokens: page.tokens
                    compact: true
                    width: 152
                    Accessible.name: qsTr("Sort order")
                    model: [qsTr("Default order"), qsTr("Best chance"), qsTr("Largest first"), qsTr("Smallest first"), qsTr("Name A–Z"), qsTr("Newest first")]
                    onModelChanged: currentIndex = page.sortComboIndex()
                    Component.onCompleted: currentIndex = page.sortComboIndex()
                    onActivated: {
                        var keys = ["", "confidence_desc", "size_desc", "size_asc", "name_asc", "date_desc"]
                        page.scan.resultsModel.sortOrder = keys[currentIndex]
                    }
                }

                AppCheck {
                    id: dupBox
                    tokens: page.tokens
                    text: qsTr("Show duplicates")
                    Component.onCompleted: checked = page.scan.resultsModel.includeDuplicates
                    onToggled: page.scan.resultsModel.includeDuplicates = checked
                }

                AppField {
                    id: extensionBox
                    tokens: page.tokens
                    width: 132
                    placeholderText: qsTr("jpg, png…")
                    Accessible.name: qsTr("Filter by file extensions")
                    text: page.scan.resultsModel.extensionFilter
                    onTextEdited: extensionDebounce.restart()
                    onAccepted: {
                        extensionDebounce.stop()
                        page.scan.resultsModel.extensionFilter = text
                    }
                }

                AppCheck {
                    tokens: page.tokens
                    checked: page.scan && page.scan.hideKnownOs === true
                    text: qsTr("Hide known system files")
                    onToggled: if (page.scan) page.scan.hideKnownOs = checked
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: "ghost"
                    iconName: "x"
                    text: qsTr("Reset filters")
                    visible: page.scan.resultsModel.searchQuery.length > 0 ||
                             page.scan.resultsModel.categoryFilter.length > 0 ||
                             page.hasAdvancedFilters ||
                             page.scan.resultsModel.folderPrefix.length > 0
                    onClicked: {
                        searchDebounce.stop()
                        extensionDebounce.stop()
                        page.savedSizeIndex = 0
                        page.savedDateIndex = 0
                        sizeCombo.currentIndex = 0
                        dateCombo.currentIndex = 0
                        page.scan.resultsModel.resetFilters()
                    }
                }
            }
        }

        // Load Error Notice
        Row {
            id: loadErrorNotice
            visible: page.scan.resultsModel.loadFailed
            spacing: Theme.space.sm

            AppIcon {
                anchors.verticalCenter: parent.verticalCenter
                name: "alert"
                size: 16
                color: page.tokens.danger
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                font.pixelSize: Theme.fontSize.body
                color: page.tokens.danger
                textFormat: Text.PlainText
                text: qsTr("Could not load this page of files.")
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                text: qsTr("Try again")
                onClicked: page.scan.resultsModel.reload()
            }
        }
    }

    // Left Pane: Explorer Folder Tree (inline when wide, overlay drawer when narrow)
    Rectangle {
        id: folderSidebar
        visible: page.showFolderSidebar
        z: page.folderOverlayMode ? 20 : 0
        anchors.left: parent.left
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.leftMargin: Theme.space.lg
        anchors.topMargin: 12
        anchors.bottomMargin: 12
        width: visible ? (page.folderOverlayMode ? Math.min(268, parent.width - 48) : Math.min(260, Math.max(220, parent.width * 0.22))) : 0
        radius: Theme.radius.panel
        color: page.tokens.surface
        border.width: 1
        border.color: page.folderOverlayMode ? page.tokens.borderStrong : page.tokens.border
        clip: true

        Column {
            anchors.fill: parent
            anchors.margins: 10
            spacing: 6

            Item {
                width: parent.width
                height: 22

                Text {
                    anchors.left: parent.left
                    anchors.leftMargin: 6
                    anchors.right: treeActionsRow.left
                    anchors.rightMargin: 4
                    anchors.verticalCenter: parent.verticalCenter
                    elide: Text.ElideRight
                    font.pixelSize: 10
                    font.bold: true
                    font.letterSpacing: 0.7
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("FOLDERS")
                }

                Row {
                    id: treeActionsRow
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 2

                    Rectangle {
                        width: expandAllLabel.implicitWidth + 8
                        height: 20
                        radius: 4
                        color: expandAllHover.containsMouse ? page.tokens.surfaceHover : "transparent"

                        Text {
                            id: expandAllLabel
                            anchors.centerIn: parent
                            font.pixelSize: 10
                            color: expandAllHover.containsMouse ? page.tokens.text : page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Expand")
                        }

                        MouseArea {
                            id: expandAllHover
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            Accessible.role: Accessible.Button
                            Accessible.name: qsTr("Expand all folders")
                            onClicked: page.scan.resultsModel.setAllFoldersExpanded(true)
                        }
                    }

                    Rectangle {
                        width: collapseAllLabel.implicitWidth + 8
                        height: 20
                        radius: 4
                        color: collapseAllHover.containsMouse ? page.tokens.surfaceHover : "transparent"

                        Text {
                            id: collapseAllLabel
                            anchors.centerIn: parent
                            font.pixelSize: 10
                            color: collapseAllHover.containsMouse ? page.tokens.text : page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: qsTr("Collapse")
                        }

                        MouseArea {
                            id: collapseAllHover
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            Accessible.role: Accessible.Button
                            Accessible.name: qsTr("Collapse all folders")
                            onClicked: page.scan.resultsModel.setAllFoldersExpanded(false)
                        }
                    }
                }
            }

            Rectangle {
                width: parent.width
                height: 30
                radius: Theme.radius.control
                color: page.scan.resultsModel.folderPrefix.length === 0 ? page.tokens.surfaceActive : "transparent"

                Rectangle {
                    visible: page.scan.resultsModel.folderPrefix.length === 0
                    width: 2
                    height: 14
                    radius: 1
                    anchors.left: parent.left
                    anchors.leftMargin: 2
                    anchors.verticalCenter: parent.verticalCenter
                    color: page.tokens.accent
                }

                Row {
                    anchors.fill: parent
                    anchors.leftMargin: 9
                    anchors.rightMargin: 8
                    spacing: 7

                    AppIcon {
                        anchors.verticalCenter: parent.verticalCenter
                        name: "folder"
                        size: 13
                        color: page.scan.resultsModel.folderPrefix.length === 0 ? page.tokens.text : page.tokens.textMuted
                    }

                    Text {
                        width: parent.width - 24
                        anchors.verticalCenter: parent.verticalCenter
                        elide: Text.ElideRight
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: page.scan.resultsModel.folderPrefix.length === 0 ? Font.DemiBold : Font.Normal
                        color: page.scan.resultsModel.folderPrefix.length === 0 ? page.tokens.text : page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: qsTr("All folders (%1)").arg(page.scan.resultsModel.totalCount)
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: page.scan.resultsModel.folderPrefix = ""
                }
            }

            ListView {
                id: folderList
                width: parent.width
                height: Math.max(40, parent.height - 64)
                clip: true
                spacing: 2
                model: page.scan.resultsModel.folderTreeNodes
                ScrollBar.vertical: ScrollBar {}

                delegate: Rectangle {
                    required property var modelData
                    readonly property bool activeFolder: page.scan.resultsModel.folderPrefix === modelData.path
                    readonly property int indentPx: Math.min(modelData.depth || 0, 6) * 14
                    readonly property int folderCheckState: modelData.checkState !== undefined ? modelData.checkState : 0
                    readonly property bool isVirtualRoot: modelData.isVirtualRoot === true
                    readonly property bool rowHovered: folderHover.containsMouse || discloseHover.containsMouse || checkHover.containsMouse
                    width: folderList.width
                    height: 28
                    radius: Theme.radius.control
                    color: activeFolder ? page.tokens.surfaceActive : (rowHovered ? page.tokens.surfaceHover : "transparent")

                    Rectangle {
                        visible: activeFolder
                        width: 2
                        height: 14
                        radius: 1
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: page.tokens.accent
                    }

                    MouseArea {
                        id: folderHover
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: page.scan.resultsModel.folderPrefix = activeFolder ? "" : modelData.path
                    }

                    Row {
                        anchors.fill: parent
                        anchors.leftMargin: 6 + indentPx
                        anchors.rightMargin: 8
                        spacing: 5

                        Item {
                            width: 16
                            height: parent.height

                            Text {
                                anchors.centerIn: parent
                                visible: modelData.hasChildren === true
                                text: modelData.expanded ? "▾" : "▸"
                                font.pixelSize: 11
                                color: discloseHover.containsMouse ? page.tokens.text : page.tokens.textMuted
                                textFormat: Text.PlainText
                            }

                            MouseArea {
                                id: discloseHover
                                anchors.fill: parent
                                visible: modelData.hasChildren === true
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                Accessible.role: Accessible.Button
                                Accessible.name: qsTr("Expand or collapse folder")
                                onClicked: page.scan.resultsModel.toggleFolderExpanded(modelData.path)
                            }
                        }

                        Rectangle {
                            width: 14
                            height: 14
                            anchors.verticalCenter: parent.verticalCenter
                            radius: 3
                            color: folderCheckState === 2 ? page.tokens.accent
                                 : folderCheckState === 1 ? page.tokens.accentSoft
                                 : "transparent"
                            border.width: 1.5
                            border.color: (folderCheckState === 2 || folderCheckState === 1)
                                          ? page.tokens.accent
                                          : page.tokens.textMuted

                            Text {
                                anchors.centerIn: parent
                                visible: folderCheckState === 2
                                text: "✓"
                                font.pixelSize: 10
                                font.bold: true
                                color: page.tokens.onAccent
                                textFormat: Text.PlainText
                            }

                            Text {
                                anchors.centerIn: parent
                                visible: folderCheckState === 1
                                text: "–"
                                font.pixelSize: 10
                                font.bold: true
                                color: page.tokens.accent
                                textFormat: Text.PlainText
                            }

                            MouseArea {
                                id: checkHover
                                anchors.fill: parent
                                anchors.margins: -3
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                Accessible.name: qsTr("Select all files in this folder")
                                onClicked: {
                                    var next = (folderCheckState !== 2)
                                    page.scan.resultsModel.selectFolder(modelData.path, next)
                                }
                            }
                        }

                        AppIcon {
                            anchors.verticalCenter: parent.verticalCenter
                            name: isVirtualRoot ? "layers" : "folder"
                            size: 13
                            color: activeFolder ? page.tokens.text
                                 : isVirtualRoot ? page.tokens.accent
                                 : page.tokens.textMuted
                        }

                        Text {
                            width: Math.max(32, parent.width - 58)
                            anchors.verticalCenter: parent.verticalCenter
                            elide: Text.ElideMiddle
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: activeFolder ? Font.DemiBold : Font.Normal
                            color: activeFolder ? page.tokens.text : page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: (modelData.name || modelData.path) + " (" + modelData.fileCount + ")"
                        }
                    }
                }
            }
        }
    }

    // Center Pane: File Grid View
    GridView {
        id: grid
        visible: !page.listViewMode
        anchors.left: page.showInlineFolderSidebar ? folderSidebar.right : parent.left
        anchors.right: page.showPreviewPane ? pane.left : parent.right
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.leftMargin: page.showInlineFolderSidebar ? 12 : Theme.space.lg
        anchors.rightMargin: page.showPreviewPane ? 12 : Theme.space.lg
        anchors.topMargin: 12
        anchors.bottomMargin: 12
        clip: true
        focus: !page.listViewMode
        readonly property int columnsCount: Math.max(1, Math.floor(width / 188))
        cellWidth: Math.floor(width / columnsCount)
        cellHeight: 212
        model: page.scan.resultsModel
        ScrollBar.vertical: ScrollBar {}

        Keys.onLeftPressed: function(event) { page.moveSelection(-1); event.accepted = true }
        Keys.onRightPressed: function(event) { page.moveSelection(1); event.accepted = true }
        Keys.onUpPressed: function(event) { page.moveSelection(-grid.columnsCount); event.accepted = true }
        Keys.onDownPressed: function(event) { page.moveSelection(grid.columnsCount); event.accepted = true }
        Keys.onSpacePressed: function(event) {
            if (page.currentRowIndex >= 0) {
                page.scan.resultsModel.toggleSelected(page.currentRowIndex)
                event.accepted = true
            }
        }

        delegate: Rectangle {
            id: tileCard
            width: grid.cellWidth - 10
            height: grid.cellHeight - 10
            radius: Theme.radius.card
            color: page.currentRowIndex === index ? page.tokens.surfaceActive
                 : tileHover.containsMouse ? page.tokens.surfaceHover
                 : page.tokens.surface
            border.width: (page.currentRowIndex === index || activeFocus) ? 2 : 1
            border.color: (page.currentRowIndex === index || activeFocus) ? page.tokens.focus
                        : tileHover.containsMouse ? page.tokens.borderStrong
                        : page.tokens.border
            activeFocusOnTab: true
            Accessible.role: Accessible.ListItem
            Accessible.name: name

            Keys.onLeftPressed: function(event) { page.moveSelection(-1); event.accepted = true }
            Keys.onRightPressed: function(event) { page.moveSelection(1); event.accepted = true }
            Keys.onUpPressed: function(event) { page.moveSelection(-grid.columnsCount); event.accepted = true }
            Keys.onDownPressed: function(event) { page.moveSelection(grid.columnsCount); event.accepted = true }
            Keys.onReturnPressed: function(event) { page.selectRow(index); event.accepted = true }
            Keys.onSpacePressed: function(event) { page.scan.resultsModel.toggleSelected(index); event.accepted = true }

            Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
            Behavior on border.color { ColorAnimation { duration: Theme.anim.fast } }

            // Thumbnail / Vector File-Type Stage
            Rectangle {
                id: thumbFrame
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 8
                height: 118
                radius: Theme.radius.control
                color: page.tokens.placeholder
                clip: true

                readonly property bool isImageThumb: page.isImageRow(category, extension)
                readonly property bool isPdfThumb: !isImageThumb && page.isPdfRow(extension)
                readonly property bool isVideoThumb: !isImageThumb && !isPdfThumb && page.isVideoRow(category, extension) && sizeBytes > 0
                readonly property bool hasThumb: isImageThumb || isPdfThumb || isVideoThumb

                Image {
                    id: thumb
                    anchors.fill: parent
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                    sourceSize.width: 220
                    sourceSize.height: 220
                    visible: thumbFrame.hasThumb
                    source: thumbFrame.isImageThumb
                            ? ("image://preview/" + fileId + "/" + page.generation + "/" + page.scan.sessionToken)
                            : thumbFrame.isPdfThumb
                              ? ("image://preview-pdf/" + fileId + "/0/" + page.scan.sessionToken)
                              : thumbFrame.isVideoThumb
                                ? ("image://preview-video/" + fileId + "/" + sizeBytes + "/10/" + page.scan.sessionToken)
                                : ""
                }

                Rectangle {
                    visible: thumbFrame.isVideoThumb && thumb.status === Image.Ready
                    anchors.left: parent.left
                    anchors.bottom: parent.bottom
                    anchors.margins: 6
                    width: 24
                    height: 24
                    radius: 12
                    color: page.tokens.primaryBg
                    opacity: 0.88
                    border.width: 1
                    border.color: page.tokens.borderStrong

                    AppIcon {
                        anchors.centerIn: parent
                        anchors.horizontalCenterOffset: 1
                        name: "play"
                        size: 11
                        color: page.tokens.primaryFg
                    }
                }

                Column {
                    anchors.centerIn: parent
                    visible: !thumb.visible || thumb.status !== Image.Ready
                    spacing: 6

                    AppIcon {
                        anchors.horizontalCenter: parent.horizontalCenter
                        name: page.categoryIcon(category)
                        size: 28
                        color: page.tokens.textMuted
                    }

                    StatusBadge {
                        anchors.horizontalCenter: parent.horizontalCenter
                        text: extension.length > 0 ? extension.toUpperCase() : (category.length > 0 ? category : qsTr("FILE"))
                        bgColor: page.tokens.surface
                        fgColor: page.tokens.textMuted
                    }
                }
            }

            // Card Bottom Metadata
            Column {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: thumbFrame.bottom
                anchors.margins: 10
                anchors.topMargin: 8
                spacing: 5

                Text {
                    width: parent.width
                    elide: Text.ElideMiddle
                    font.pixelSize: Theme.fontSize.caption
                    font.weight: Font.DemiBold
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: name
                }

                Item {
                    width: parent.width
                    height: 18

                    Row {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 5

                        Rectangle {
                            width: 7
                            height: 7
                            radius: 4
                            anchors.verticalCenter: parent.verticalCenter
                            color: page.chanceColor(confidenceTier)
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.chanceLabel(confidenceTier, page.scan.language)
                        }
                    }

                    Text {
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: Format.formatSize(sizeBytes)
                    }
                }
            }

            MouseArea {
                id: tileHover
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: function(mouse) {
                    tileCard.forceActiveFocus()
                    if ((mouse.modifiers & Qt.ShiftModifier) && page.lastSelectedAnchor >= 0) {
                        page.scan.resultsModel.selectRange(page.lastSelectedAnchor, index)
                    }
                    page.lastSelectedAnchor = index
                    page.selectRow(index)
                }
            }

            AppCheck {
                id: tileCheck
                tokens: page.tokens
                anchors.top: parent.top
                anchors.right: parent.right
                anchors.margins: 10
                Accessible.name: qsTr("Select %1").arg(name)
                onToggled: {
                    page.lastSelectedAnchor = index
                    page.scan.resultsModel.toggleSelected(index)
                }
                Binding {
                    target: tileCheck
                    property: "checked"
                    value: selected
                }
            }
        }
    }

    // Center Pane: File List View
    ListView {
        id: listView
        visible: page.listViewMode
        anchors.fill: grid
        clip: true
        spacing: 4
        focus: page.listViewMode
        model: page.scan.resultsModel
        ScrollBar.vertical: ScrollBar {}

        Keys.onUpPressed: function(event) { page.moveSelection(-1); event.accepted = true }
        Keys.onDownPressed: function(event) { page.moveSelection(1); event.accepted = true }
        Keys.onSpacePressed: function(event) {
            if (page.currentRowIndex >= 0) {
                page.scan.resultsModel.toggleSelected(page.currentRowIndex)
                event.accepted = true
            }
        }

        delegate: Rectangle {
            id: listCard
            width: listView.width
            height: 56
            radius: Theme.radius.control
            clip: true
            color: page.currentRowIndex === index ? page.tokens.surfaceActive
                 : rowHover.containsMouse ? page.tokens.surfaceHover
                 : page.tokens.surface
            border.width: (page.currentRowIndex === index || activeFocus) ? 2 : 1
            border.color: (page.currentRowIndex === index || activeFocus) ? page.tokens.focus
                        : rowHover.containsMouse ? page.tokens.borderStrong
                        : page.tokens.borderSubtle
            activeFocusOnTab: true
            Accessible.role: Accessible.ListItem
            Accessible.name: name

            Keys.onUpPressed: function(event) { page.moveSelection(-1); event.accepted = true }
            Keys.onDownPressed: function(event) { page.moveSelection(1); event.accepted = true }
            Keys.onReturnPressed: function(event) { page.selectRow(index); event.accepted = true }
            Keys.onSpacePressed: function(event) { page.scan.resultsModel.toggleSelected(index); event.accepted = true }

            MouseArea {
                id: rowHover
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: function(mouse) {
                    listCard.forceActiveFocus()
                    if ((mouse.modifiers & Qt.ShiftModifier) && page.lastSelectedAnchor >= 0) {
                        page.scan.resultsModel.selectRange(page.lastSelectedAnchor, index)
                    }
                    page.lastSelectedAnchor = index
                    page.selectRow(index)
                }
            }

            Row {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 12
                spacing: 10

                AppCheck {
                    id: listCheck
                    tokens: page.tokens
                    anchors.verticalCenter: parent.verticalCenter
                    Accessible.name: qsTr("Select %1").arg(name)
                    onToggled: {
                        page.lastSelectedAnchor = index
                        page.scan.resultsModel.toggleSelected(index)
                    }
                    Binding {
                        target: listCheck
                        property: "checked"
                        value: selected
                    }
                }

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
                        name: page.categoryIcon(category)
                        size: 15
                        color: page.tokens.textSecondary
                    }
                }

                Column {
                    anchors.verticalCenter: parent.verticalCenter
                    width: Math.max(80, parent.width - listCheck.width - 34 - listSizeLbl.width - listBadge.width - 44)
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
                        elide: Text.ElideMiddle
                        font.pixelSize: Theme.fontSize.micro
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: path
                    }
                }

                Text {
                    id: listSizeLbl
                    anchors.verticalCenter: parent.verticalCenter
                    width: 74
                    horizontalAlignment: Text.AlignRight
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textSecondary
                    textFormat: Text.PlainText
                    text: Format.formatSize(sizeBytes)
                }

                StatusBadge {
                    id: listBadge
                    anchors.verticalCenter: parent.verticalCenter
                    text: page.chanceLabel(confidenceTier, page.scan.language) + " · " + page.stateLabel(status, reconstructed, page.scan.language)
                    bgColor: page.chanceBg(confidenceTier)
                    fgColor: page.chanceColor(confidenceTier)
                }
            }
        }
    }

    // Right Pane: Preview & Inspector
    PreviewPane {
        id: pane
        visible: page.showPreviewPane
        anchors.top: heading.bottom
        anchors.right: parent.right
        anchors.bottom: footerBar.top
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 12
        anchors.bottomMargin: 12
        width: visible ? Math.min(316, Math.max(240, parent.width * 0.27)) : 0
        row: page.selectedRow
        generation: page.generation
        scan: page.scan
    }

    // Empty Results Message
    Column {
        anchors.centerIn: grid
        width: Math.min(360, grid.width - 32)
        visible: grid.count === 0
        spacing: 10

        AppIcon {
            anchors.horizontalCenter: parent.horizontalCenter
            name: "search"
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
            text: page.scan.state === ScanController.Completed && page.scan.resultsModel.totalCount === 0
                  ? qsTr("No recoverable files were found on this drive.")
                  : page.scan.resultsModel.totalCount > 0
                    ? qsTr("No files match the current filter.")
                    : qsTr("Files will appear here as they are found.")
        }
    }

    // Anchored Bottom Action Bar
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
            spacing: 8

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                iconName: "chevronLeft"
                text: qsTr("Previous")
                enabled: page.scan.resultsModel.hasPrev
                onClicked: page.scan.resultsModel.prevPage()
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                font.pixelSize: Theme.fontSize.caption
                font.weight: Font.Medium
                color: page.tokens.textMuted
                textFormat: Text.PlainText
                text: qsTr("Page %1 of %2").arg(page.scan.resultsModel.pageIndex + 1).arg(page.totalPages)
            }

            AppButton {
                tokens: page.tokens
                compact: true
                variant: "secondary"
                text: qsTr("Next")
                trailingIcon: "chevronRight"
                enabled: page.scan.resultsModel.hasNext
                onClicked: page.scan.resultsModel.nextPage()
            }
        }

        Row {
            anchors.right: parent.right
            anchors.rightMargin: Theme.space.lg
            anchors.verticalCenter: parent.verticalCenter
            spacing: 10

            AppButton {
                visible: page.scan.openedSessionResumable && !page.scanActive
                tokens: page.tokens
                variant: "secondary"
                iconName: "play"
                text: qsTr("Resume search")
                onClicked: {
                    if (page.scan.resumeOpenedSession()) {
                        page.StackView.view.replace(Qt.resolvedUrl("ScanningPage.qml"), {scan: page.scan})
                    }
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "ghost"
                iconName: "chevronLeft"
                text: page.scanActive ? qsTr("Back to scan") : qsTr("Back to start")
                onClicked: {
                    if (page.scanActive) page.StackView.view.pop()
                    else page.StackView.view.pop(null)
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                highlighted: true
                iconName: "download"
                text: page.scan.resultsModel.selectedCount > 0
                      ? qsTr("Recover selected (%1)").arg(page.scan.resultsModel.selectedCount)
                      : qsTr("Recover selected")
                enabled: page.scan.resultsModel.selectedCount > 0
                onClicked: page.StackView.view.push(Qt.resolvedUrl("RecoveryPage.qml"), {scan: page.scan})
            }
        }
    }
}
