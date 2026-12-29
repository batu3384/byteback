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
                                               page.scan.resultsModel.includeDuplicates ||
                                               page.scan.resultsModel.extensionFilter.length > 0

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

    // Disciplined Top Header + Unified Command Toolbar + Collapsible Filter Drawer
    Column {
        id: heading
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 16
        spacing: 10

        // Row 1: Breadcrumb + Inline Metrics + View & Expert Controls
        Item {
            width: parent.width
            implicitHeight: Math.max(leftHeaderFlow.implicitHeight, rightHeaderRow.implicitHeight)

            Flow {
                id: leftHeaderFlow
                anchors.left: parent.left
                anchors.right: rightHeaderRow.left
                anchors.rightMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                spacing: 10

                StepBar {
                    currentStep: 2
                    tokens: page.tokens
                }

                Text {
                    height: 24
                    verticalAlignment: Text.AlignVCenter
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("%1 shown of %2 · %3 selected")
                          .arg(page.scan.resultsModel.filteredCount)
                          .arg(page.scan.resultsModel.totalCount)
                          .arg(page.scan.resultsModel.selectedCount) +
                          (page.scan.resultsModel.selectedCount > 0 && page.scan.selectedTotalBytes > 0
                           ? (" (" + Format.formatSize(page.scan.selectedTotalBytes) + ")") : "")
                }
            }

            Row {
                id: rightHeaderRow
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                spacing: 6

                AppButton {
                    visible: page.isExpertMode
                    tokens: page.tokens
                    compact: true
                    variant: "ghost"
                    iconName: "terminal"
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

                Rectangle {
                    visible: page.isExpertMode
                    width: 1
                    height: 16
                    anchors.verticalCenter: parent.verticalCenter
                    color: page.tokens.borderSubtle
                }

                AppButton {
                    visible: page.hasFolders
                    tokens: page.tokens
                    compact: true
                    variant: page.folderSidebarOpen ? "secondary" : "ghost"
                    iconName: "panelLeft"
                    Accessible.name: qsTr("Folders")
                    ToolTip.visible: hovered
                    ToolTip.text: qsTr("Folders")
                    onClicked: page.folderSidebarOpen = !page.folderSidebarOpen
                }

                AppButton {
                    tokens: page.tokens
                    compact: true
                    variant: page.previewPaneOpen ? "secondary" : "ghost"
                    iconName: "panelRight"
                    Accessible.name: qsTr("Preview")
                    ToolTip.visible: hovered
                    ToolTip.text: qsTr("Preview")
                    onClicked: page.previewPaneOpen = !page.previewPaneOpen
                }

                AppSegmented {
                    tokens: page.tokens
                    variant: "pill"
                    compact: true
                    stretch: false
                    currentValue: page.listViewMode ? "list" : "grid"
                    items: [
                        { value: "grid", icon: "grid", label: "" },
                        { value: "list", icon: "list", label: "" }
                    ]
                    onActivated: function(v) { page.listViewMode = (v === "list") }
                }
            }
        }

        // Row 2: Search, Filters & Selection Controls
        Flow {
            width: parent.width
            spacing: 6

            AppField {
                id: searchBox
                tokens: page.tokens
                iconName: "search"
                width: Math.min(310, Math.max(180, parent.width * 0.30))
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
                variant: page.filtersDrawerOpen ? "pill" : "secondary"
                checked: page.filtersDrawerOpen
                badgeDot: page.hasAdvancedFilters
                iconName: "sliders"
                text: qsTr("Filters")
                onClicked: page.filtersDrawerOpen = !page.filtersDrawerOpen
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
                visible: page.scan.resultsModel.selectedCount > 0
                onClicked: page.scan.resultsModel.clearSelection()
            }

            AppCombo {
                id: mountLetterCombo
                visible: page.showVirtualMountControls && !page.scan.virtualMountActive
                tokens: page.tokens
                compact: true
                width: 68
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
                height: 32
                verticalAlignment: Text.AlignVCenter
                width: Math.min(300, parent.width)
                elide: Text.ElideRight
                font.pixelSize: Theme.fontSize.caption
                color: (page.scan && page.scan.virtualMountActive) ? page.tokens.success : page.tokens.warning
                textFormat: Text.PlainText
                text: (page.scan && page.scan.virtualMountStatus) ? page.scan.virtualMountStatus : ""
            }
        }

        // Row 3: Clean Underline Category Tabs
        AppSegmented {
            width: parent.width
            tokens: page.tokens
            variant: "underline"
            currentValue: page.scan.resultsModel.categoryFilter
            items: [
                { value: "",         icon: "layers",  label: qsTr("All"),       count: page.counts["total"] || 0 },
                { value: "Image",    icon: "image",   label: qsTr("Images"),    count: page.counts["image"] || 0 },
                { value: "Document", icon: "file",    label: qsTr("Documents"), count: page.counts["document"] || 0 },
                { value: "Video",    icon: "video",   label: qsTr("Video"),     count: page.counts["video"] || 0 },
                { value: "Audio",    icon: "audio",   label: qsTr("Audio"),     count: page.counts["audio"] || 0 },
                { value: "Archive",  icon: "archive", label: qsTr("Archives"),  count: page.counts["archive"] || 0 },
                { value: "Other",    icon: "file",    label: qsTr("Other"),     count: page.counts["other"] || 0 }
            ]
            onActivated: function(v) { page.scan.resultsModel.categoryFilter = v }
        }

        // Collapsible Advanced Filter Drawer
        Rectangle {
            width: parent.width
            visible: page.filtersDrawerOpen
            height: visible ? filterFlow.implicitHeight + 18 : 0
            radius: Theme.radius.card
            color: page.tokens.surface
            border.width: 1
            border.color: page.tokens.border

            Flow {
                id: filterFlow
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 9
                spacing: 8

                AppCombo {
                    id: statusCombo
                    tokens: page.tokens
                    compact: true
                    width: 136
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
                    width: 126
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
                    width: 134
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
                    width: 148
                    Accessible.name: qsTr("Sort order")
                    model: [qsTr("Default order"), qsTr("Best chance"), qsTr("Largest first"), qsTr("Smallest first"), qsTr("Name A–Z"), qsTr("Newest first")]
                    onModelChanged: currentIndex = page.sortComboIndex()
                    Component.onCompleted: currentIndex = page.sortComboIndex()
                    onActivated: {
                        var keys = ["", "confidence_desc", "size_desc", "size_asc", "name_asc", "date_desc"]
                        page.scan.resultsModel.sortOrder = keys[currentIndex]
                    }
                }

                AppField {
                    id: extensionBox
                    tokens: page.tokens
                    compact: true
                    width: 124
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
                    id: dupBox
                    tokens: page.tokens
                    text: qsTr("Show duplicates")
                    Component.onCompleted: checked = page.scan.resultsModel.includeDuplicates
                    onToggled: page.scan.resultsModel.includeDuplicates = checked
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

        AppNotice {
            width: parent.width
            visible: page.scan.resultsModel.loadFailed
            tokens: page.tokens
            tone: "danger"
            text: qsTr("Could not load this page of files.")
            actionText: qsTr("Try again")
            onActionClicked: page.scan.resultsModel.reload()
        }
    }

    // Left Pane: Explorer Folder Tree
    Rectangle {
        id: folderSidebar
        visible: page.showFolderSidebar
        z: page.folderOverlayMode ? 20 : 0
        anchors.left: parent.left
        anchors.top: heading.bottom
        anchors.bottom: footerBar.top
        anchors.leftMargin: Theme.space.lg
        anchors.topMargin: 10
        anchors.bottomMargin: 10
        width: visible ? (page.folderOverlayMode ? Math.min(264, parent.width - 48) : Math.min(254, Math.max(214, parent.width * 0.21))) : 0
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.folderOverlayMode ? page.tokens.borderStrong : page.tokens.border
        clip: true

        Column {
            anchors.fill: parent
            anchors.margins: 8
            spacing: 5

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
                    font.weight: Font.DemiBold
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
                height: 28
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
                height: Math.max(40, parent.height - 60)
                clip: true
                spacing: 1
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
                    height: 27
                    radius: 6
                    color: activeFolder ? page.tokens.surfaceActive : (rowHovered ? page.tokens.surfaceHover : "transparent")

                    Rectangle {
                        visible: activeFolder
                        width: 2
                        height: 13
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
                            width: 14
                            height: parent.height

                            AppIcon {
                                anchors.centerIn: parent
                                visible: modelData.hasChildren === true
                                name: modelData.expanded ? "chevronDown" : "chevronRight"
                                size: 11
                                color: discloseHover.containsMouse ? page.tokens.text : page.tokens.textMuted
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
                            color: folderCheckState === 2 ? page.tokens.primaryBg
                                 : folderCheckState === 1 ? page.tokens.accentSoft
                                 : "transparent"
                            border.width: folderCheckState === 2 ? 0 : 1.2
                            border.color: folderCheckState === 1 ? page.tokens.accent : page.tokens.borderStrong

                            AppIcon {
                                anchors.centerIn: parent
                                visible: folderCheckState === 2
                                name: "check"
                                size: 9
                                strokeWidth: 2.6
                                color: page.tokens.primaryFg
                            }

                            AppIcon {
                                anchors.centerIn: parent
                                visible: folderCheckState === 1
                                name: "minus"
                                size: 9
                                strokeWidth: 2.4
                                color: page.tokens.accent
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
                            width: Math.max(32, parent.width - 54)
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
        anchors.leftMargin: page.showInlineFolderSidebar ? 10 : Theme.space.lg
        anchors.rightMargin: page.showPreviewPane ? 10 : Theme.space.lg
        anchors.topMargin: 10
        anchors.bottomMargin: 10
        clip: true
        focus: !page.listViewMode
        readonly property int columnsCount: Math.max(1, Math.floor(width / 184))
        cellWidth: Math.floor(width / columnsCount)
        cellHeight: 204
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
            border.width: 1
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

            // Thumbnail Stage
            Rectangle {
                id: thumbFrame
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 7
                height: 116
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
                    cache: true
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
                    width: 22
                    height: 22
                    radius: 11
                    color: page.tokens.primaryBg
                    opacity: 0.88

                    AppIcon {
                        anchors.centerIn: parent
                        anchors.horizontalCenterOffset: 1
                        name: "play"
                        size: 10
                        color: page.tokens.primaryFg
                    }
                }

                Column {
                    anchors.centerIn: parent
                    visible: !thumb.visible || thumb.status !== Image.Ready
                    spacing: 5

                    AppIcon {
                        anchors.horizontalCenter: parent.horizontalCenter
                        name: page.categoryIcon(category)
                        size: 24
                        color: page.tokens.textMuted
                    }

                    Text {
                        anchors.horizontalCenter: parent.horizontalCenter
                        font.pixelSize: 10
                        font.weight: Font.DemiBold
                        font.letterSpacing: 0.5
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: extension.length > 0 ? extension.toUpperCase() : (category.length > 0 ? category : qsTr("FILE"))
                    }
                }
            }

            // Tile Metadata
            Column {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: thumbFrame.bottom
                anchors.margins: 10
                anchors.topMargin: 8
                spacing: 4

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
                    height: 16

                    Row {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 5

                        Rectangle {
                            width: 6
                            height: 6
                            radius: 3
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

            // Subtle checkbox backing so checkboxes stay crisp over bright photos without double borders
            Rectangle {
                anchors.top: parent.top
                anchors.right: parent.right
                anchors.margins: 10
                width: 22
                height: 22
                radius: 6
                color: page.tokens.surface
                opacity: (selected || tileHover.containsMouse || tileCheck.hovered || tileCard.activeFocus) ? 0.94 : 0.78

                AppCheck {
                    id: tileCheck
                    tokens: page.tokens
                    anchors.centerIn: parent
                    padding: 0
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
    }

    // Center Pane: Precision File List Table (single bordered surface + hairline rows)
    Rectangle {
        visible: page.listViewMode
        anchors.fill: grid
        radius: Theme.radius.card
        color: page.tokens.surface
        border.width: 1
        border.color: page.tokens.border
        clip: true

        ListView {
            id: listView
            anchors.fill: parent
            clip: true
            spacing: 0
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

            delegate: Item {
                id: listCard
                width: listView.width
                height: 46
                activeFocusOnTab: true
                Accessible.role: Accessible.ListItem
                Accessible.name: name

                Keys.onUpPressed: function(event) { page.moveSelection(-1); event.accepted = true }
                Keys.onDownPressed: function(event) { page.moveSelection(1); event.accepted = true }
                Keys.onReturnPressed: function(event) { page.selectRow(index); event.accepted = true }
                Keys.onSpacePressed: function(event) { page.scan.resultsModel.toggleSelected(index); event.accepted = true }

                Rectangle {
                    anchors.fill: parent
                    color: page.currentRowIndex === index ? page.tokens.surfaceActive
                         : rowHover.containsMouse ? page.tokens.surfaceHover
                         : "transparent"

                    Behavior on color { ColorAnimation { duration: Theme.anim.fast } }
                }

                Rectangle {
                    visible: page.currentRowIndex === index
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 2
                    color: page.tokens.accent
                }

                Rectangle {
                    visible: index > 0
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.leftMargin: 12
                    anchors.rightMargin: 12
                    height: 1
                    color: page.tokens.borderSubtle
                }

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
                    anchors.rightMargin: 14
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

                    AppIcon {
                        anchors.verticalCenter: parent.verticalCenter
                        name: page.categoryIcon(category)
                        size: 15
                        color: page.tokens.textMuted
                    }

                    Column {
                        anchors.verticalCenter: parent.verticalCenter
                        width: Math.max(80, parent.width - listCheck.width - 15 - listSizeLbl.width - listStateRow.implicitWidth - 48)
                        spacing: 1

                        Text {
                            width: parent.width
                            elide: Text.ElideMiddle
                            font.pixelSize: Theme.fontSize.body
                            font.weight: Font.Medium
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
                        width: 72
                        horizontalAlignment: Text.AlignRight
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: Format.formatSize(sizeBytes)
                    }

                    Row {
                        id: listStateRow
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 5

                        Rectangle {
                            width: 6
                            height: 6
                            radius: 3
                            anchors.verticalCenter: parent.verticalCenter
                            color: page.chanceColor(confidenceTier)
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textMuted
                            textFormat: Text.PlainText
                            text: page.chanceLabel(confidenceTier, page.scan.language) + " · " + page.stateLabel(status, reconstructed, page.scan.language)
                        }
                    }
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
        anchors.topMargin: 10
        anchors.bottomMargin: 10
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
        spacing: 8

        AppIcon {
            anchors.horizontalCenter: parent.horizontalCenter
            name: "search"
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
            spacing: 8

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
