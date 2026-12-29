import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import "Format.js" as Format
import "Theme.js" as Theme

// Expert view of the scanned drive. Technical terms are allowed on this page.
Item {
    id: page
    required property var scan
    property var drives: null
    property string sourceOverride: ""
    readonly property string navSection: "driveDetails"

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(page.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property string effectiveSource: page.sourceOverride.length > 0 ? page.sourceOverride : (page.scan.sourceId || "")
    readonly property var parts: page.scan.partitions
    readonly property var health: page.scan.health
    readonly property var healthAttributes: page.health.attributes || []
    readonly property bool healthLoaded: page.health.model !== undefined || page.health.error !== undefined || page.health.valid !== undefined
    readonly property bool healthFailed: page.health.error !== undefined || page.health.valid === false
    readonly property string healthStatus: (page.health.health || "").toString()
    property string customSigError: ""
    property string repairCorruptPath: ""
    property string repairRefPath: ""
    property string repairOutPath: ""
    property string efsPfxPath: ""
    property string pendingRestoreVersionPath: ""
    property var driveOptions: []
    property string utilExportStatus: ""
    property bool utilExportError: false
    property string mobileFilterMode: "all"
    property string mobileSearchQuery: ""
    property int activeTab: 0 // 0 = Health & Partitions, 1 = Forensics & Snapshots, 2 = Repair & Vault, 3 = Disk & Mobile Tools
    readonly property var mobileData: page.parseMobileJson(page.scan.tools ? page.scan.tools.mobileArtifactsJson : "")
    readonly property var mobileFilteredRows: page.filterMobileRows(page.mobileData.rows, page.mobileFilterMode, page.mobileSearchQuery)
    readonly property var duplicatesData: page.parseDuplicatesJson(page.scan.tools ? page.scan.tools.duplicatesJson : "")
    readonly property var spaceData: page.parseSpaceJson(page.scan.tools ? page.scan.tools.spaceJson : "")
    readonly property real totalSectors: {
        var end = 0
        for (var i = 0; i < page.parts.length; ++i)
            end = Math.max(end, page.parts[i].startSector + page.parts[i].sizeSectors)
        return end
    }
    readonly property var healthRows: page.healthLoaded && !page.healthFailed ? [
        [qsTr("Model"), page.health.model || qsTr("Unknown")],
        [qsTr("Health"), page.health.health || qsTr("Unknown")],
        [qsTr("Temperature"), page.health.temperatureC > 0 ? (page.health.temperatureC + " °C") : qsTr("Unknown")],
        [qsTr("Power-on hours"), page.health.powerOnHours],
        [qsTr("Reallocated sectors"), page.health.reallocatedSectors],
        [qsTr("Pending sectors"), page.health.pendingSectors],
        [qsTr("Solid state"), page.health.isSsd === 1 ? qsTr("Yes") : (page.health.isSsd === 0 ? qsTr("No") : qsTr("Unknown"))],
        [qsTr("NVMe endurance used"), page.health.isNvme ? (page.health.percentageUsed >= 0 ? (page.health.percentageUsed + " %") : qsTr("Unknown")) : qsTr("Not an NVMe drive")],
        [qsTr("NVMe critical warning"), page.health.isNvme ? page.formatHex(page.health.criticalWarning, 2) : qsTr("Not an NVMe drive")],
        [qsTr("NVMe available spare"), page.health.isNvme ? (page.health.availableSpare >= 0 ? (page.health.availableSpare + " %" + (page.health.availableSpareThreshold >= 0 ? (" / " + page.health.availableSpareThreshold + " %") : "")) : qsTr("Unknown")) : qsTr("Not an NVMe drive")],
        [qsTr("NVMe unsafe shutdowns"), page.health.isNvme ? page.health.unsafeShutdowns : qsTr("Not an NVMe drive")],
        [qsTr("NVMe media errors"), page.health.isNvme ? page.health.mediaErrors : qsTr("Not an NVMe drive")],
        [qsTr("Total bytes written"), Format.formatSize(page.health.totalBytesWritten || 0)]
    ] : []

    function formatHex(value, width) {
        var s = Number(value).toString(16).toUpperCase()
        while (s.length < width) s = "0" + s
        return "0x" + s
    }

    function smartNameWidth(width) {
        return Math.max(70, width - 368)
    }

    function healthBadgeBg() {
        var s = page.healthStatus.toLowerCase()
        if (s.indexOf("good") >= 0 || s.indexOf("ok") >= 0 || s.indexOf("healthy") >= 0) return page.tokens.successSurface
        if (s.indexOf("warn") >= 0 || s.indexOf("caution") >= 0) return page.tokens.warningSurface
        if (s.indexOf("bad") >= 0 || s.indexOf("fail") >= 0 || s.indexOf("critical") >= 0) return page.tokens.dangerSurface
        return page.tokens.surfaceMuted
    }

    function healthBadgeFg() {
        var s = page.healthStatus.toLowerCase()
        if (s.indexOf("good") >= 0 || s.indexOf("ok") >= 0 || s.indexOf("healthy") >= 0) return page.tokens.success
        if (s.indexOf("warn") >= 0 || s.indexOf("caution") >= 0) return page.tokens.warning
        if (s.indexOf("bad") >= 0 || s.indexOf("fail") >= 0 || s.indexOf("critical") >= 0) return page.tokens.danger
        return page.tokens.textMuted
    }

    function findSourceOptionIndex() {
        var cur = page.effectiveSource
        if (cur.length === 0) return -1
        for (var i = 0; i < page.driveOptions.length; ++i) {
            if (page.driveOptions[i].driveId === cur) return i
        }
        return -1
    }

    function rebuildDriveOptions() {
        var list = []
        if (typeof driveMirror !== "undefined" && driveMirror) {
            for (var i = 0; i < driveMirror.count; ++i) {
                var it = driveMirror.itemAt(i)
                if (it && it.rowDriveId.length > 0) {
                    var display = it.rowLabel.length > 0 ? it.rowLabel : it.rowDriveId
                    if (it.rowVolumes.length > 0) {
                        display += " (" + it.rowVolumes + ")"
                    }
                    if (it.rowSizeBytes > 0) {
                        display += " · " + Format.formatSize(it.rowSizeBytes)
                    }
                    list.push({
                        driveId: it.rowDriveId,
                        label: it.rowLabel.length > 0 ? it.rowLabel : it.rowDriveId,
                        display: display
                    })
                }
            }
        }
        var cur = page.effectiveSource
        if (cur.length > 0) {
            var found = false
            for (var j = 0; j < list.length; ++j) {
                if (list[j].driveId === cur) {
                    found = true
                    break
                }
            }
            if (!found) {
                var parts = cur.replace(/\\/g, "/").split("/")
                var shortName = parts[parts.length - 1] || cur
                list.unshift({
                    driveId: cur,
                    label: shortName,
                    display: shortName
                })
            }
        }
        page.driveOptions = list
        if (typeof sourceCombo !== "undefined" && sourceCombo) {
            sourceCombo.currentIndex = page.findSourceOptionIndex()
        }
    }

    function selectSource(src, label) {
        var trimmed = (src || "").trim()
        if (trimmed.length === 0) return
        page.sourceOverride = trimmed
        if (page.scan && page.scan.state === ScanController.Idle && page.scan.setSourceSelection) {
            page.scan.setSourceSelection(trimmed, label || "")
        }
        page.rebuildDriveOptions()
        if (page.scan && page.scan.loadDriveInfoFor) {
            page.scan.loadDriveInfoFor(page.effectiveSource)
        } else if (page.scan) {
            page.scan.loadDriveInfo()
        }
    }

    function exportUtilityCsv(jsonText, kind, fileUrl) {
        var local = page.scan.localPath(fileUrl)
        if (local.length === 0) return
        var err = page.scan.exportJsonTableCsv
                  ? page.scan.exportJsonTableCsv(jsonText, kind, local)
                  : qsTr("CSV export is unavailable.")
        if (err && err.length > 0) {
            page.utilExportError = true
            page.utilExportStatus = err
        } else {
            page.utilExportError = false
            page.utilExportStatus = qsTr("Exported CSV to %1").arg(local)
        }
    }

    function formatMobileTimestamp(ts, kind) {
        var n = Number(ts)
        if (!isFinite(n) || n <= 0) return ""
        var ms = 0
        var isApple = (kind === "ios_sms" || kind === "ios_calls" || kind === "whatsapp_ios")
        if (isApple) {
            var appleSecs = n > 1e12 ? (n / 1e9) : n
            ms = (appleSecs + 978307200) * 1000
        } else if (n > 1e11) {
            ms = n
        } else {
            ms = n * 1000
        }
        var d = new Date(ms)
        if (isNaN(d.getTime()) || d.getUTCFullYear() < 1980 || d.getUTCFullYear() > 2100) {
            return String(ts)
        }
        return d.toISOString().replace("T", " ").substring(0, 19) + " UTC"
    }

    function parseMobileJson(raw) {
        if (!raw || raw.length === 0) {
            return { valid: false, kind: "", liveCount: 0, deletedCount: 0, rows: [] }
        }
        try {
            var m = JSON.parse(raw)
            var kind = m.kind || "sqlite"
            var rows = []
            var live = Array.isArray(m.live) ? m.live : []
            for (var i = 0; i < live.length; ++i) {
                var item = live[i] || {}
                var contact = item.contact || item.address ||
                              ((item.first || "") + " " + (item.last || "")).trim()
                if (!contact || contact.length === 0) contact = qsTr("(no contact)")
                var body = item.text || item.value || ""
                if (body.length === 0 && item.type === "call") {
                    body = qsTr("Duration %1 s · %2")
                           .arg(Math.round(Number(item.duration) || 0))
                           .arg(item.answered ? qsTr("Answered") : qsTr("Missed"))
                }
                var meta = ""
                if (item.outgoing !== undefined) {
                    meta = item.outgoing ? qsTr("Outgoing") : qsTr("Incoming")
                } else if (item.type) {
                    meta = String(item.type)
                }
                rows.push({
                    isDeleted: false,
                    statusLabel: qsTr("Live"),
                    source: item.source || item.type || kind,
                    contact: contact,
                    meta: meta,
                    body: body,
                    timestampText: page.formatMobileTimestamp(item.timestamp, kind)
                })
            }
            var del = Array.isArray(m.deleted) ? m.deleted : []
            for (var j = 0; j < del.length; ++j) {
                var ditem = del[j] || {}
                var dsrc = ditem.source || "carved"
                var pageMeta = qsTr("Page %1 · +0x%2")
                               .arg(ditem.page !== undefined ? ditem.page : 0)
                               .arg((Number(ditem.offset) || 0).toString(16))
                var dcontact = (ditem.contact && String(ditem.contact).length > 0) ? String(ditem.contact) : pageMeta
                var dmeta = (ditem.contact && String(ditem.contact).length > 0) ? pageMeta : ""
                var dbody = ditem.text || ""
                if (dbody.length === 0 && Array.isArray(ditem.fields)) {
                    dbody = ditem.fields.join(" | ")
                }
                rows.push({
                    isDeleted: true,
                    statusLabel: qsTr("Deleted · %1").arg(dsrc),
                    source: dsrc,
                    contact: dcontact,
                    meta: dmeta,
                    body: dbody,
                    timestampText: ditem.timestamp ? page.formatMobileTimestamp(ditem.timestamp, kind) : ""
                })
            }
            return {
                valid: true,
                kind: kind,
                liveCount: m.liveCount !== undefined ? Number(m.liveCount) : live.length,
                deletedCount: m.deletedCount !== undefined ? Number(m.deletedCount) : del.length,
                rows: rows
            }
        } catch (e) {
            return { valid: false, kind: "", liveCount: 0, deletedCount: 0, rows: [] }
        }
    }

    function filterMobileRows(rows, mode, query) {
        if (!Array.isArray(rows) || rows.length === 0) return []
        var q = (query || "").trim().toLowerCase()
        var out = []
        for (var i = 0; i < rows.length; ++i) {
            var r = rows[i]
            if (mode === "live" && r.isDeleted) continue
            if (mode === "deleted" && !r.isDeleted) continue
            if (q.length > 0) {
                var hay = ((r.contact || "") + " " + (r.body || "") + " " + (r.source || "") + " " +
                           (r.meta || "") + " " + (r.timestampText || "")).toLowerCase()
                if (hay.indexOf(q) < 0) continue
            }
            out.push(r)
        }
        return out
    }

    function parseDuplicatesJson(raw) {
        if (!raw || raw.length === 0) {
            return { valid: false, totalGroups: 0, totalDuplicateFiles: 0, totalWastedBytes: 0, groups: [] }
        }
        try {
            var d = JSON.parse(raw)
            var rawGroups = Array.isArray(d.groups) ? d.groups : []
            var groups = []
            for (var i = 0; i < rawGroups.length; ++i) {
                var g = rawGroups[i] || {}
                var hash = g.sha256 || g.hash || ""
                var files = Array.isArray(g.files) ? g.files : (Array.isArray(g.paths) ? g.paths : [])
                var sz = Number(g.size) || 0
                var wasted = g.wastedBytes !== undefined ? Number(g.wastedBytes) : (files.length > 1 ? sz * (files.length - 1) : 0)
                groups.push({
                    sha256: hash,
                    hashPrefix: hash.length > 16 ? hash.substring(0, 16) : hash,
                    size: sz,
                    wastedBytes: wasted,
                    files: files
                })
            }
            return {
                valid: true,
                totalGroups: d.totalGroups !== undefined ? Number(d.totalGroups) : groups.length,
                totalDuplicateFiles: Number(d.totalDuplicateFiles) || 0,
                totalWastedBytes: Number(d.totalWastedBytes) || 0,
                groups: groups
            }
        } catch (e) {
            return { valid: false, totalGroups: 0, totalDuplicateFiles: 0, totalWastedBytes: 0, groups: [] }
        }
    }

    function parseSpaceJson(raw) {
        if (!raw || raw.length === 0) {
            return { valid: false, root: "", totalBytes: 0, fileCount: 0, entries: [] }
        }
        try {
            var sp = JSON.parse(raw)
            var totalBytes = Number(sp.totalBytes) || 0
            var entries = []
            var folders = Array.isArray(sp.folders) ? sp.folders : []
            if (folders.length > 0) {
                if (totalBytes <= 0) {
                    for (var s = 0; s < folders.length; ++s) {
                        totalBytes += Number((folders[s] || {}).bytes) || 0
                    }
                }
                for (var i = 0; i < folders.length; ++i) {
                    var f = folders[i] || {}
                    var b = Number(f.bytes) || 0
                    var pct = f.percent !== undefined
                              ? Number(f.percent)
                              : (totalBytes > 0 ? (b * 100.0 / totalBytes) : 0)
                    entries.push({
                        name: f.path || f.name || "(root)",
                        bytes: b,
                        files: Number(f.files) || 0,
                        percent: Math.max(0, Math.min(100, pct))
                    })
                }
            } else if (Array.isArray(sp.byExtension)) {
                var exts = sp.byExtension
                if (totalBytes <= 0) {
                    for (var t = 0; t < exts.length; ++t) {
                        totalBytes += Number((exts[t] || {}).bytes) || 0
                    }
                }
                for (var k = 0; k < exts.length; ++k) {
                    var e = exts[k] || {}
                    var eb = Number(e.bytes) || 0
                    var epct = totalBytes > 0 ? (eb * 100.0 / totalBytes) : 0
                    entries.push({
                        name: e.ext || "(none)",
                        bytes: eb,
                        files: 0,
                        percent: Math.max(0, Math.min(100, epct))
                    })
                }
            }
            return {
                valid: true,
                root: sp.root || "",
                totalBytes: totalBytes,
                fileCount: Number(sp.fileCount) || 0,
                entries: entries
            }
        } catch (e) {
            return { valid: false, root: "", totalBytes: 0, fileCount: 0, entries: [] }
        }
    }

    onEffectiveSourceChanged: page.rebuildDriveOptions()

    Component.onCompleted: {
        page.rebuildDriveOptions()
        if (page.effectiveSource.length > 0) {
            if (page.scan.loadDriveInfoFor) page.scan.loadDriveInfoFor(page.effectiveSource)
            else page.scan.loadDriveInfo()
        }
        if (page.scan.refreshForensicTelemetry) page.scan.refreshForensicTelemetry()
    }

    // Hidden mirror translating DrivesModel roles into plain JS objects for AppCombo.
    Item {
        visible: false
        width: 0
        height: 0

        Repeater {
            id: driveMirror
            model: page.drives || null
            onItemAdded: Qt.callLater(page.rebuildDriveOptions)
            onItemRemoved: Qt.callLater(page.rebuildDriveOptions)
            onCountChanged: Qt.callLater(page.rebuildDriveOptions)
            delegate: Item {
                readonly property var srcObj: (typeof modelData !== "undefined" && modelData && typeof modelData === "object") ? modelData : model
                readonly property string rowDriveId: srcObj && srcObj.driveId !== undefined ? String(srcObj.driveId) : ""
                readonly property string rowLabel: srcObj && srcObj.label !== undefined ? String(srcObj.label) : ""
                readonly property real rowSizeBytes: srcObj && srcObj.sizeBytes !== undefined ? Number(srcObj.sizeBytes) : 0
                readonly property string rowVolumes: srcObj && srcObj.mountedVolumes !== undefined ? String(srcObj.mountedVolumes) : ""
            }
        }
    }

    Connections {
        target: page.drives
        function onEnumerationCompleteChanged() {
            Qt.callLater(page.rebuildDriveOptions)
        }
    }

    FileDialog {
        id: inspectImageDialog
        title: qsTr("Choose a disk image to inspect")
        nameFilters: page.scan.imageNameFilters ? page.scan.imageNameFilters() : [qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0) {
                var parts = p.replace(/\\/g, "/").split("/")
                var label = parts[parts.length - 1] || p
                page.selectSource(p, label)
            }
        }
    }

    FileDialog {
        id: mobileCsvDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Export mobile SQLite artifacts to CSV")
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan.tools) {
                page.exportUtilityCsv(page.scan.tools.mobileArtifactsJson, "mobile", selectedFile)
            }
        }
    }

    FileDialog {
        id: duplicatesCsvDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Export duplicate files to CSV")
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan.tools) {
                page.exportUtilityCsv(page.scan.tools.duplicatesJson, "duplicates", selectedFile)
            }
        }
    }

    FileDialog {
        id: spaceCsvDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Export disk space analysis to CSV")
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan.tools) {
                page.exportUtilityCsv(page.scan.tools.spaceJson, "space", selectedFile)
            }
        }
    }

    FileDialog {
        id: customSigDialog
        title: qsTr("Choose a custom signature JSON file")
        nameFilters: [qsTr("JSON signature files (*.json)"), qsTr("All files (*)")]
        onAccepted: {
            if (page.scan && page.scan.loadCustomSignatures) {
                page.customSigError = page.scan.loadCustomSignatures(selectedFile)
            }
        }
    }

    FileDialog {
        id: nsrlDialog
        title: qsTr("Choose a NIST NSRL RDS hash database")
        nameFilters: [qsTr("NSRL databases (*.txt *.csv *.sqlite *.db)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) page.scan.tools.loadNsrlDb(p)
        }
    }

    FileDialog {
        id: efsPfxDialog
        title: qsTr("Choose an NTFS EFS certificate (.PFX / .P12)")
        nameFilters: [qsTr("PKCS#12 certificates (*.pfx *.p12)"), qsTr("All files (*)")]
        onAccepted: {
            page.efsPfxPath = page.scan.localPath(selectedFile)
        }
    }

    FileDialog {
        id: repairCorruptDialog
        title: qsTr("Choose a corrupt photo or video file")
        nameFilters: [qsTr("Media files (*.jpg *.jpeg *.png *.tif *.tiff *.dng *.cr2 *.nef *.arw *.mp4 *.mov *.m4v *.braw *.insv)"), qsTr("All files (*)")]
        onAccepted: page.repairCorruptPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: repairRefDialog
        title: qsTr("Choose a healthy reference clip or photo from the same camera (optional)")
        nameFilters: [qsTr("Media files (*.jpg *.jpeg *.mp4 *.mov *.m4v)"), qsTr("All files (*)")]
        onAccepted: page.repairRefPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: repairOutDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save repaired media file as")
        nameFilters: [qsTr("All files (*)")]
        onAccepted: page.repairOutPath = page.scan.localPath(selectedFile)
    }

    FileDialog {
        id: winPeIsoDialog
        fileMode: FileDialog.SaveFile
        title: qsTr("Save bootable WinPE rescue ISO as")
        nameFilters: [qsTr("ISO disk image (*.iso)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) page.scan.tools.launchWinPeBuilder(p, false)
        }
    }

    FolderDialog {
        id: vaultFolderDialog
        title: qsTr("Choose a folder to protect in Recovery Vault")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && typeof healthVault !== "undefined" && healthVault) {
                healthVault.addVaultFolder(p)
            }
        }
    }

    FolderDialog {
        id: vaultRestoreDialog
        title: qsTr("Choose destination folder to restore Vault version")
        onAccepted: {
            var dest = page.scan.localPath(selectedFolder)
            if (dest.length > 0 && page.pendingRestoreVersionPath.length > 0 &&
                typeof healthVault !== "undefined" && healthVault) {
                healthVault.restoreVaultVersion(page.pendingRestoreVersionPath, dest)
                page.pendingRestoreVersionPath = ""
            }
        }
    }

    FileDialog {
        id: mobileDbDialog
        title: qsTr("Choose a mobile SQLite database (sms.db, AddressBook, WhatsApp)")
        nameFilters: [qsTr("SQLite databases (*.db *.sqlite *.sqlitedb *.storedata)"), qsTr("All files (*)")]
        onAccepted: {
            var p = page.scan.localPath(selectedFile)
            if (p.length > 0 && page.scan.tools) {
                page.mobileFilterMode = "all"
                page.mobileSearchQuery = ""
                mobileSearchField.text = ""
                page.utilExportStatus = ""
                page.scan.tools.extractMobileArtifacts(p)
            }
        }
    }

    FolderDialog {
        id: dupFolderDialog
        title: qsTr("Choose a folder to scan for duplicate files")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && page.scan.tools) {
                page.utilExportStatus = ""
                page.scan.tools.findDuplicates(p)
            }
        }
    }

    FolderDialog {
        id: spaceFolderDialog
        title: qsTr("Choose a folder to analyze disk space usage")
        onAccepted: {
            var p = page.scan.localPath(selectedFolder)
            if (p.length > 0 && page.scan.tools) {
                page.utilExportStatus = ""
                page.scan.tools.analyzeFolderSpace(p)
            }
        }
    }

    // Pinned Workspace Header + Source Picker + 4-Tab Navigation
    Column {
        id: topBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 20
        spacing: 12

        Item {
            width: parent.width
            implicitHeight: Math.max(titleRow.implicitHeight, sourceInlineFlow.implicitHeight)

            Row {
                id: titleRow
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                spacing: 8

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: 21
                    font.weight: Font.DemiBold
                    font.letterSpacing: -0.3
                    color: page.tokens.text
                    textFormat: Text.PlainText
                    text: qsTr("Drive details")
                }

                BusyIndicator {
                    anchors.verticalCenter: parent.verticalCenter
                    width: 18
                    height: 18
                    running: page.scan.driveInfoLoading
                    visible: running
                }
            }

            Flow {
                id: sourceInlineFlow
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                width: Math.min(parent.width - titleRow.implicitWidth - 16, 520)
                layoutDirection: Qt.RightToLeft
                spacing: 6

                AppButton {
                    id: inspectImgBtn
                    tokens: page.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "disc"
                    text: qsTr("Inspect disk image…")
                    enabled: !page.scan.driveInfoLoading
                    onClicked: inspectImageDialog.open()
                }

                AppCombo {
                    id: sourceCombo
                    tokens: page.tokens
                    compact: true
                    width: Math.min(320, Math.max(180, sourceInlineFlow.width - inspectImgBtn.implicitWidth - 8))
                    model: page.driveOptions
                    textRole: "display"
                    displayText: currentIndex >= 0 ? currentText : qsTr("Select a drive…")
                    enabled: !page.scan.driveInfoLoading && page.driveOptions.length > 0
                    Accessible.name: qsTr("Drive or image source selector")
                    onModelChanged: currentIndex = page.findSourceOptionIndex()
                    onActivated: function(idx) {
                        var opt = page.driveOptions[idx]
                        if (opt && opt.driveId) {
                            page.selectSource(opt.driveId, opt.label)
                        }
                    }
                }
            }
        }

        AppSegmented {
            width: parent.width
            tokens: page.tokens
            variant: "underline"
            currentValue: page.activeTab
            items: [
                { value: 0, icon: "activity", label: qsTr("Health & Partitions") },
                { value: 1, icon: "shield",   label: qsTr("Forensics & Snapshots") },
                { value: 2, icon: "wrench",   label: qsTr("Repair & Vault") },
                { value: 3, icon: "database", label: qsTr("Disk & Mobile Tools") }
            ]
            onActivated: function(v) {
                page.activeTab = v
                scroller.contentY = 0
            }
        }
    }

    Flickable {
        id: scroller
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: topBar.bottom
        anchors.bottom: footerBar.top
        anchors.leftMargin: Theme.space.lg
        anchors.rightMargin: Theme.space.lg
        anchors.topMargin: 12
        anchors.bottomMargin: 8
        contentWidth: width
        contentHeight: mainTabHost.implicitHeight + 24
        clip: true
        ScrollBar.vertical: ScrollBar {
            id: vbar
            policy: ScrollBar.AsNeeded
            contentItem: Rectangle {
                implicitWidth: 6
                radius: 3
                color: vbar.pressed ? page.tokens.borderStrong : page.tokens.border
                opacity: vbar.active ? 0.9 : 0.45
            }
            background: Rectangle { color: "transparent" }
        }

        Column {
            id: mainTabHost
            width: Math.max(200, scroller.width - (vbar.visible ? 12 : 0))
            spacing: Theme.space.md

            // TAB 0: Health & Partitions
            Column {
                width: parent.width
                visible: page.activeTab === 0
                spacing: 14

                Text {
                    width: parent.width
                    visible: page.effectiveSource.length === 0 && !page.scan.driveInfoLoading
                    wrapMode: Text.WordWrap
                    font.pixelSize: Theme.fontSize.caption
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("Choose a drive or disk image above to inspect SMART health, partitions, lost partitions, or VSS snapshots before scanning.")
                }

                Text {
                    width: parent.width
                    visible: page.scan.driveInfoLoading
                    font.pixelSize: Theme.fontSize.body
                    color: page.tokens.textMuted
                    textFormat: Text.PlainText
                    text: qsTr("Reading the partition table and SMART health...")
                }

            // Visual Partition Map (restrained architectural blocks, zero neon slabs)
            Rectangle {
                id: diskMap
                width: parent.width
                height: 46
                radius: Theme.radius.card
                color: page.tokens.surfaceSubtle
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Repeater {
                    model: page.parts
                    delegate: Rectangle {
                        required property var modelData
                        readonly property real unit: (diskMap.width - 8) / Math.max(1, page.totalSectors)
                        x: 4 + modelData.startSector * unit
                        width: Math.max(6, modelData.sizeSectors * unit - 2)
                        y: 4
                        height: diskMap.height - 8
                        radius: 6
                        color: modelData.active ? page.tokens.accentSoft : page.tokens.surfaceElevated
                        border.width: 1
                        border.color: modelData.active ? page.tokens.accentBorder : page.tokens.borderStrong
                        clip: true

                        Rectangle {
                            visible: modelData.active
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            height: 2
                            color: page.tokens.accent
                        }

                        Text {
                            anchors.centerIn: parent
                            width: parent.width - 10
                            visible: parent.width >= 48
                            horizontalAlignment: Text.AlignHCenter
                            elide: Text.ElideRight
                            font.pixelSize: Theme.fontSize.micro
                            font.weight: Font.DemiBold
                            color: modelData.active ? page.tokens.accent : page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: "P" + modelData.number + (modelData.type ? " · " + modelData.type : "")
                        }
                    }
                }
            }

            Text {
                width: parent.width
                visible: !page.scan.driveInfoLoading
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSize.heading
                font.bold: true
                color: page.scan.partitionError.length > 0 ? page.tokens.danger : page.tokens.text
                textFormat: Text.PlainText
                text: page.scan.partitionError.length > 0 ? page.scan.partitionError :
                      (page.parts.length === 0 ? qsTr("No partition table found on this source") :
                       qsTr("%1 partition(s)").arg(page.parts.length))
            }

            Rectangle {
                visible: page.parts.length > 0
                width: parent.width
                height: visible ? partRowsCol.implicitHeight : 0
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border
                clip: true

                Column {
                    id: partRowsCol
                    width: parent.width

                    Repeater {
                        model: page.parts
                        delegate: Item {
                            required property var modelData
                            required property int index
                            width: partRowsCol.width
                            height: 54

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

                            Column {
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.leftMargin: 16
                                anchors.rightMargin: 16
                                spacing: 2

                                Row {
                                    width: parent.width
                                    spacing: 8

                                    Text {
                                        width: Math.min(implicitWidth, Math.max(80, parent.width - (activeBadge.visible ? activeBadge.implicitWidth + 8 : 0)))
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.body
                                        font.weight: Font.DemiBold
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: qsTr("Partition %1  %2").arg(modelData.number).arg(modelData.type) +
                                              (modelData.label.length > 0 ? "  " + modelData.label : "")
                                    }

                                    StatusBadge {
                                        id: activeBadge
                                        anchors.verticalCenter: parent.verticalCenter
                                        visible: modelData.active
                                        text: qsTr("Active")
                                        dotColor: page.tokens.accent
                                        bgColor: page.tokens.surfaceElevated
                                        fgColor: page.tokens.text
                                        borderColor: page.tokens.borderSubtle
                                    }
                                }

                                Text {
                                    width: parent.width
                                    elide: Text.ElideRight
                                    font.pixelSize: Theme.fontSize.caption
                                    color: page.tokens.textMuted
                                    textFormat: Text.PlainText
                                    text: qsTr("Starts at sector %1, %2").arg(Number(modelData.startSector).toFixed(0)).arg(Format.formatSize(modelData.sizeSectors * 512))
                                }
                            }
                        }
                    }
                }
            }

            // Lost Partitions Card
            Rectangle {
                width: parent.width
                height: lostCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: lostCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 10

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Lost partitions")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Reads the whole source to find partitions the table no longer lists. This can take hours on a large drive.")
                    }

                    Row {
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            iconName: "search"
                            text: qsTr("Search whole source")
                            Accessible.name: qsTr("Search whole source for lost partitions")
                            enabled: page.scan.tools && !page.scan.tools.lostSearching && page.effectiveSource.length > 0
                            onClicked: page.scan.tools.findLostPartitions(page.effectiveSource)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "danger"
                            iconName: "stop"
                            text: qsTr("Stop search")
                            enabled: page.scan.tools.lostSearching
                            onClicked: page.scan.tools.stopLostSearch()
                        }
                    }

                    AppProgress {
                        width: parent.width
                        visible: page.scan.tools.lostSearching
                        tokens: page.tokens
                        from: 0; to: 100
                        value: page.scan.tools.lostProgress
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostSearching
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Searching %1 %").arg(page.scan.tools.lostProgress)
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.lostError
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.lostPartitions.length > 0
                        font.pixelSize: Theme.fontSize.body
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("%1 lost partition(s) found").arg(page.scan.tools.lostPartitions.length)
                    }

                    Repeater {
                        model: page.scan.tools.lostPartitions
                        delegate: Text {
                            required property var modelData
                            width: parent.width
                            wrapMode: Text.WordWrap
                            font.pixelSize: Theme.fontSize.caption
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Lost partition %1  %2  starts at sector %3, %4")
                                  .arg(modelData.number).arg(modelData.type)
                                  .arg(modelData.startSector).arg(Format.formatSize(modelData.sizeSectors * 512))
                        }
                    }
                }
            }

            // SMART Health Card
            Rectangle {
                width: parent.width
                height: healthColumn.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: healthColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("SMART health")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            visible: page.healthLoaded && !page.healthFailed && page.healthStatus.length > 0
                            text: page.healthStatus
                            bgColor: page.healthBadgeBg()
                            fgColor: page.healthBadgeFg()
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.healthFailed
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.body
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.healthFailed ? page.health.error : ""
                    }

                    Grid {
                        width: parent.width
                        columns: width >= 540 ? 2 : 1
                        spacing: 6

                        Repeater {
                            model: page.healthRows
                            delegate: Rectangle {
                                required property var modelData
                                width: (parent.width - parent.spacing * (parent.columns - 1)) / parent.columns
                                height: 34
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 10
                                    spacing: 8

                                    Text {
                                        width: parent.width * 0.5
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.textMuted
                                        textFormat: Text.PlainText
                                        text: modelData[0]
                                    }

                                    Text {
                                        width: parent.width * 0.5 - 8
                                        anchors.verticalCenter: parent.verticalCenter
                                        horizontalAlignment: Text.AlignRight
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        font.weight: Font.DemiBold
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData[1])
                                    }
                                }
                            }
                        }
                    }

                    Column {
                        id: smartAttrTable
                        width: parent.width
                        visible: page.healthAttributes.length > 0
                        height: visible ? implicitHeight : 0
                        spacing: 4

                        Text {
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("SMART attributes")
                        }

                        Row {
                            x: 8
                            width: parent.width - 16
                            spacing: 6

                            Text {
                                width: 34
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("ID")
                            }
                            Text {
                                width: page.smartNameWidth(parent.width)
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Attribute")
                            }
                            Text {
                                width: 100
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Value / worst / threshold")
                            }
                            Text {
                                width: 100
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Raw")
                            }
                            Text {
                                width: 110
                                elide: Text.ElideRight
                                font.pixelSize: Theme.fontSize.micro
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("Flags")
                            }
                        }

                        Repeater {
                            model: page.healthAttributes
                            delegate: Rectangle {
                                required property var modelData
                                width: smartAttrTable.width
                                height: 30
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 8
                                    anchors.rightMargin: 8
                                    spacing: 6

                                    Text {
                                        width: 34
                                        anchors.verticalCenter: parent.verticalCenter
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.idHex
                                    }
                                    Text {
                                        width: page.smartNameWidth(parent.width)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.name
                                    }
                                    Text {
                                        width: 100
                                        anchors.verticalCenter: parent.verticalCenter
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: modelData.value + " / " + modelData.worst + " / " + modelData.threshold
                                    }
                                    Text {
                                        width: 100
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData.rawValue)
                                    }
                                    Text {
                                        width: 110
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: (modelData.preFailure ? qsTr("Pre-failure") : qsTr("Advisory")) + " · " + page.formatHex(modelData.flags, 4)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Scan Bad-Sector Telemetry Card
            Rectangle {
                width: parent.width
                height: badSecCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.scan.scanBadSectorCount > 0 ? page.tokens.warningBorder : page.tokens.border

                Column {
                    id: badSecCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Scan bad-sector map")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 bad sector(s)").arg(page.scan.scanBadSectorCount)
                            bgColor: page.scan.scanBadSectorCount > 0 ? page.tokens.warningSurface : page.tokens.successSurface
                            fgColor: page.scan.scanBadSectorCount > 0 ? page.tokens.warning : page.tokens.success
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.scan.scanBadSectorLbas.length > 0
                              ? qsTr("Sample unreadable LBAs: %1").arg(page.scan.scanBadSectorLbas.slice(0, 24).join(", "))
                              : qsTr("No unreadable sectors recorded during the active scan.")
                    }
                }
            }
            } // end Tab 0

            // TAB 1: Forensics & Snapshots
            Column {
                width: parent.width
                visible: page.activeTab === 1
                spacing: 14

            // NTFS USN Journal Timeline Card
            Rectangle {
                width: parent.width
                height: timelineCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: timelineCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Filesystem journal timeline")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 event(s)").arg(page.scan.timelineEvents.length)
                            bgColor: page.tokens.surfaceMuted
                            fgColor: page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.timelineEvents.length === 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("No NTFS USN journal timeline events were recorded for this session.")
                    }

                    Repeater {
                        model: page.scan.timelineEvents.slice(0, 40)
                        delegate: Text {
                            required property var modelData
                            width: timelineCol.width
                            elide: Text.ElideMiddle
                            font.family: "Consolas"
                            font.pixelSize: Theme.fontSize.micro
                            color: page.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: (modelData.timestamp > 0 ? new Date(modelData.timestamp * 1000).toISOString() : "—") +
                                  "  [" + (modelData.action || "event") + "]  " + (modelData.filename || "")
                        }
                    }
                }
            }

            // Custom File Signature Catalog Card
            Rectangle {
                width: parent.width
                height: sigCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: sigCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("File signature catalog")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 formats · %2 signatures")
                                  .arg(page.scan.uniqueSignatureFormats || 0)
                                  .arg(page.scan.activeSignatureCount || 0)
                            bgColor: page.tokens.surfaceElevated
                            fgColor: page.tokens.accent
                            borderColor: page.tokens.borderSubtle
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: page.scan.customSignaturePath && page.scan.customSignaturePath.length > 0
                              ? qsTr("Custom overlay active: %1").arg(page.scan.customSignaturePath)
                              : qsTr("Load an additional JSON signature file to carve proprietary or custom binary formats.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "code"
                            text: qsTr("Load custom signatures (.json)")
                            onClicked: customSigDialog.open()
                        }

                        AppButton {
                            visible: page.scan.customSignaturePath && page.scan.customSignaturePath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear overlay")
                            onClicked: {
                                page.customSigError = ""
                                page.scan.clearCustomSignatures()
                            }
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.customSigError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.customSigError
                    }
                }
            }

            // Volume Shadow Copies (Live + Offline Raw VSS) Card
            Rectangle {
                width: parent.width
                height: vssCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: vssCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Row {
                        spacing: 8

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Volume Shadow Copies (VSS)")
                        }

                        StatusBadge {
                            anchors.verticalCenter: parent.verticalCenter
                            text: qsTr("%1 snapshot(s)").arg(page.scan.tools.vssSnapshots.length)
                            bgColor: page.tokens.surfaceMuted
                            fgColor: page.tokens.textMuted
                        }
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Enumerates live Windows VSS snapshots and offline raw on-disk VSS shadow stores from disk images.")
                    }

                    AppButton {
                        tokens: page.tokens
                        variant: "secondary"
                        compact: true
                        iconName: "layers"
                        text: page.scan.tools.vssLoading ? qsTr("Scanning VSS…") : qsTr("Discover VSS snapshots")
                        enabled: page.scan.tools && !page.scan.tools.vssLoading && page.effectiveSource.length > 0
                        onClicked: page.scan.tools.loadVssSnapshots(page.effectiveSource)
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.vssError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.vssError
                    }

                    Repeater {
                        model: page.scan.tools.vssSnapshots
                        delegate: Rectangle {
                            required property var modelData
                            width: vssCol.width
                            height: 36
                            radius: 6
                            color: page.tokens.surfaceElevated

                            Row {
                                anchors.fill: parent
                                anchors.leftMargin: 10
                                anchors.rightMargin: 8
                                spacing: 8

                                Text {
                                    width: Math.max(80, parent.width - 130)
                                    anchors.verticalCenter: parent.verticalCenter
                                    elide: Text.ElideMiddle
                                    font.family: "Consolas"
                                    font.pixelSize: Theme.fontSize.micro
                                    color: page.tokens.textSecondary
                                    textFormat: Text.PlainText
                                    text: (modelData.offlineRaw ? "[RAW-VSS] " : "[LIVE-VSS] ") +
                                          "#" + modelData.index + "  " + modelData.id + "  " +
                                          Format.formatSize(modelData.sizeBytes || 0) + "  " + modelData.devicePath
                                }

                                AppButton {
                                    anchors.verticalCenter: parent.verticalCenter
                                    tokens: page.tokens
                                    variant: "secondary"
                                    compact: true
                                    iconName: "play"
                                    text: qsTr("Scan snapshot")
                                    enabled: (modelData.devicePath || "").length > 0
                                    onClicked: {
                                        var lbl = (modelData.offlineRaw ? "RAW-VSS #" : "VSS #") + modelData.index
                                        page.StackView.view.push(Qt.resolvedUrl("ScanTypePage.qml"), {
                                            scan: page.scan,
                                            driveId: modelData.devicePath,
                                            driveLabel: lbl,
                                            isSsd: 0,
                                            encryption: 0
                                        })
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // NSRL Hash Filter & NTFS EFS Certificate Card
            Rectangle {
                width: parent.width
                height: forensicAuthCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: forensicAuthCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 10

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("NSRL hash filter & NTFS EFS decryption")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "shield"
                            text: page.scan.tools && page.scan.tools.nsrlLoading ? qsTr("Loading NSRL…") : qsTr("Load NSRL hash set")
                            enabled: page.scan.tools && !page.scan.tools.nsrlLoading
                            onClicked: nsrlDialog.open()
                        }

                        AppButton {
                            visible: page.scan.tools && page.scan.tools.nsrlPath.length > 0
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            iconName: "x"
                            text: qsTr("Clear NSRL")
                            enabled: page.scan.tools && !page.scan.tools.nsrlLoading
                            onClicked: page.scan.tools.clearNsrlDb()
                        }

                        BusyIndicator {
                            width: 22
                            height: 22
                            running: page.scan.tools && page.scan.tools.nsrlLoading
                            visible: running
                        }

                        StatusBadge {
                            visible: page.scan.tools && page.scan.tools.nsrlCount > 0
                            text: qsTr("%1 known-good hashes").arg(page.scan.tools ? page.scan.tools.nsrlCount : 0)
                            bgColor: page.tokens.successSurface
                            fgColor: page.tokens.success
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.nsrlError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools ? page.scan.tools.nsrlError : ""
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "lock"
                            text: page.efsPfxPath.length > 0 ? qsTr("Change .PFX") : qsTr("Select EFS .PFX certificate")
                            enabled: page.scan.tools && !page.scan.tools.efsLoading
                            onClicked: efsPfxDialog.open()
                        }

                        AppField {
                            id: efsPasswordField
                            tokens: page.tokens
                            width: 180
                            echoMode: TextInput.Password
                            placeholderText: qsTr(".PFX password")
                            enabled: page.scan.tools && !page.scan.tools.efsLoading
                            Accessible.name: qsTr("EFS certificate password")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            text: page.scan.tools && page.scan.tools.efsLoading ? qsTr("Loading EFS…") : qsTr("Load EFS key")
                            enabled: page.scan.tools && !page.scan.tools.efsLoading && page.efsPfxPath.length > 0
                            onClicked: page.scan.tools.loadEfsPfx(page.efsPfxPath, efsPasswordField.text)
                        }

                        AppButton {
                            visible: page.scan.tools && page.scan.tools.efsLoaded
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Clear EFS")
                            enabled: page.scan.tools && !page.scan.tools.efsLoading
                            onClicked: {
                                page.efsPfxPath = ""
                                efsPasswordField.text = ""
                                page.scan.tools.clearEfsPfx()
                            }
                        }

                        BusyIndicator {
                            width: 22
                            height: 22
                            running: page.scan.tools && page.scan.tools.efsLoading
                            visible: running
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.efsStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.scan.tools.efsLoaded ? page.tokens.success : page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.efsStatus
                    }
                }
            }
            } // end Tab 1

            // TAB 2: Repair & Vault
            Column {
                width: parent.width
                visible: page.activeTab === 2
                spacing: 14

            // Standalone Corrupt Photo / Video Repair Card
            Rectangle {
                width: parent.width
                height: mediaRepairCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: mediaRepairCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 8

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Standalone corrupt photo & video repair")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Repairs unplayable MP4/MOV/BRAW/INSV clips and damaged JPEG/PNG/TIFF/RAW images. Optionally provide a healthy sample from the same camera.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairCorruptPath.length > 0 ? qsTr("Corrupt file selected") : qsTr("1. Corrupt file")
                            onClicked: repairCorruptDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairRefPath.length > 0 ? qsTr("Reference selected") : qsTr("2. Healthy sample (optional)")
                            onClicked: repairRefDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            text: page.repairOutPath.length > 0 ? qsTr("Output selected") : qsTr("3. Output path")
                            onClicked: repairOutDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "primary"
                            compact: true
                            iconName: "wrench"
                            text: page.scan.tools.repairRunning ? qsTr("Repairing…") : qsTr("Repair file")
                            enabled: !page.scan.tools.repairRunning && page.repairCorruptPath.length > 0 && page.repairOutPath.length > 0
                            onClicked: page.scan.tools.repairMediaFile(page.repairCorruptPath, page.repairRefPath, page.repairOutPath)
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.repairMessage.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.scan.tools.repairOk ? page.tokens.success : page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools.repairMessage
                    }
                }
            }

            // WinPE Bootable Rescue Media & Background SMART / Recovery Vault Protection Card
            Rectangle {
                width: parent.width
                height: protectCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: protectCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 10

                    Flow {
                        width: parent.width
                        spacing: 8

                        Text {
                            font.pixelSize: Theme.fontSize.heading
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("WinPE rescue media, SMART monitor & Recovery Vault")
                        }

                        StatusBadge {
                            visible: typeof healthVault !== "undefined" && healthVault && healthVault.vaultUsedBytes !== undefined
                            text: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultUsedBytes !== undefined)
                                  ? qsTr("Vault: %1 / %2")
                                        .arg(Format.formatSize(healthVault.vaultUsedBytes))
                                        .arg(Format.formatSize(healthVault.maxVaultBytes || 0))
                                  : ""
                            bgColor: page.tokens.surfaceElevated
                            fgColor: page.tokens.accent
                            borderColor: page.tokens.borderSubtle
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "disc"
                            text: qsTr("Build WinPE rescue ISO")
                            onClicked: winPeIsoDialog.open()
                        }

                        AppField {
                            id: winPeUsbField
                            tokens: page.tokens
                            width: 110
                            placeholderText: qsTr("USB (e.g. E:)")
                            Accessible.name: qsTr("WinPE USB drive letter")
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "drive"
                            text: qsTr("Build WinPE USB")
                            enabled: winPeUsbField.text.trim().length > 0
                            onClicked: if (page.scan.tools) page.scan.tools.launchWinPeBuilder(winPeUsbField.text.trim(), true)
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.smartMonitorEnabled : false
                            text: qsTr("Background SMART alerts")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.smartMonitorEnabled = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultEnabled : false
                            text: qsTr("Recovery Vault guard")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.vaultEnabled = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.runAtLogin : false
                            text: qsTr("Start Vault & SMART monitor at Windows login")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.runAtLogin = checked
                        }

                        AppCheck {
                            tokens: page.tokens
                            checked: (typeof healthVault !== "undefined" && healthVault) ? healthVault.explorerContextMenu : false
                            text: qsTr("Add Explorer folder right-click menu")
                            onToggled: if (typeof healthVault !== "undefined" && healthVault) healthVault.explorerContextMenu = checked
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Protect folder")
                            onClicked: vaultFolderDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Open vault (%1)").arg((typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultFileCount : 0)
                            onClicked: if (typeof healthVault !== "undefined" && healthVault) healthVault.openVaultFolder()
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools.winPeStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: page.scan.tools.winPeStatus
                    }

                    Text {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultLastEvent.length > 0)
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultLastEvent : ""
                    }

                    Column {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultFolders.length > 0)
                        spacing: 4

                        Text {
                            width: parent.width
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Protected folders")
                        }

                        Repeater {
                            model: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultFolders : []
                            delegate: Rectangle {
                                required property var modelData
                                width: protectCol.width
                                height: 32
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    spacing: 8

                                    Text {
                                        width: Math.max(80, parent.width - 90)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideMiddle
                                        font.pixelSize: Theme.fontSize.caption
                                        color: page.tokens.text
                                        textFormat: Text.PlainText
                                        text: String(modelData)
                                    }

                                    AppButton {
                                        anchors.verticalCenter: parent.verticalCenter
                                        tokens: page.tokens
                                        variant: "ghost"
                                        compact: true
                                        text: qsTr("Remove")
                                        onClicked: if (typeof healthVault !== "undefined" && healthVault) healthVault.removeVaultFolder(String(modelData))
                                    }
                                }
                            }
                        }
                    }

                    Column {
                        width: parent.width
                        visible: (typeof healthVault !== "undefined" && healthVault && healthVault.vaultVersions.length > 0)
                        spacing: 4

                        Text {
                            width: parent.width
                            font.pixelSize: Theme.fontSize.caption
                            font.bold: true
                            color: page.tokens.text
                            textFormat: Text.PlainText
                            text: qsTr("Recent immutable Vault versions")
                        }

                        Repeater {
                            model: (typeof healthVault !== "undefined" && healthVault) ? healthVault.vaultVersions.slice(0, 20) : []
                            delegate: Rectangle {
                                required property var modelData
                                width: protectCol.width
                                height: 32
                                radius: 6
                                color: page.tokens.surfaceElevated

                                Row {
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    spacing: 8

                                    Text {
                                        width: Math.max(80, parent.width - 96)
                                        anchors.verticalCenter: parent.verticalCenter
                                        elide: Text.ElideMiddle
                                        font.family: "Consolas"
                                        font.pixelSize: Theme.fontSize.micro
                                        color: page.tokens.textSecondary
                                        textFormat: Text.PlainText
                                        text: (modelData.savedAt || "") + "  " + (modelData.fileName || "") +
                                              "  (" + Format.formatSize(modelData.sizeBytes || 0) + ")"
                                    }

                                    AppButton {
                                        anchors.verticalCenter: parent.verticalCenter
                                        tokens: page.tokens
                                        variant: "secondary"
                                        compact: true
                                        text: qsTr("Restore")
                                        enabled: (modelData.versionPath || "").length > 0
                                        onClicked: {
                                            page.pendingRestoreVersionPath = modelData.versionPath
                                            vaultRestoreDialog.open()
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Flow {
                        width: parent.width
                        spacing: 8
                        visible: page.scan.tools !== null

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "shield"
                            text: qsTr("Install Windows Service (Session 0)")
                            onClicked: if (page.scan.tools) page.scan.tools.manageWindowsVaultService(true)
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "ghost"
                            compact: true
                            text: qsTr("Remove Windows Service")
                            onClicked: if (page.scan.tools) page.scan.tools.manageWindowsVaultService(false)
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.vaultServiceStatus.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.accent
                        textFormat: Text.PlainText
                        text: page.scan.tools ? page.scan.tools.vaultServiceStatus : ""
                    }
                }
            }
            } // end Tab 2

            // TAB 3: Disk & Mobile Tools
            Column {
                width: parent.width
                visible: page.activeTab === 3
                spacing: 14

            // Forensic & Maintenance Utilities (SQLite Mobile Artifacts, Duplicate Finder, Disk Space Analyzer)
            Rectangle {
                width: parent.width
                height: utilCol.implicitHeight + 32
                radius: Theme.radius.card
                color: page.tokens.surface
                border.width: 1
                border.color: page.tokens.border

                Column {
                    id: utilCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 16
                    spacing: 10

                    Text {
                        width: parent.width
                        font.pixelSize: Theme.fontSize.heading
                        font.bold: true
                        color: page.tokens.text
                        textFormat: Text.PlainText
                        text: qsTr("Forensic & disk utilities")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("Extract live and deleted records from iOS/Android SQLite databases (SMS, Contacts, Calls, WhatsApp), find exact duplicate files by SHA-256, or inspect folder space usage.")
                    }

                    Flow {
                        width: parent.width
                        spacing: 8

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "database"
                            text: qsTr("Mobile SQLite forensics…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: mobileDbDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "copy"
                            text: qsTr("Find duplicate files…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: dupFolderDialog.open()
                        }

                        AppButton {
                            tokens: page.tokens
                            variant: "secondary"
                            compact: true
                            iconName: "folder"
                            text: qsTr("Analyze disk space…")
                            enabled: page.scan.tools && !page.scan.tools.utilityBusy
                            onClicked: spaceFolderDialog.open()
                        }

                        BusyIndicator {
                            width: 22
                            height: 22
                            running: page.scan.tools && page.scan.tools.utilityBusy
                            visible: running
                        }
                    }

                    Text {
                        width: parent.width
                        visible: page.scan.tools && page.scan.tools.utilityError.length > 0
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: page.tokens.danger
                        textFormat: Text.PlainText
                        text: page.scan.tools ? page.scan.tools.utilityError : ""
                    }

                    // CSV Export Status Banner
                    Rectangle {
                        width: parent.width
                        visible: page.utilExportStatus.length > 0
                        height: utilExportRow.implicitHeight + 14
                        radius: Theme.radius.control
                        color: page.utilExportError ? page.tokens.dangerSurface : page.tokens.successSurface
                        border.width: 1
                        border.color: page.utilExportError ? page.tokens.dangerBorder : page.tokens.successBorder

                        Row {
                            id: utilExportRow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: 10
                            anchors.rightMargin: 8
                            spacing: 8

                            Text {
                                width: Math.max(80, parent.width - dismissExportBtn.implicitWidth - 8)
                                anchors.verticalCenter: parent.verticalCenter
                                wrapMode: Text.WordWrap
                                font.pixelSize: Theme.fontSize.caption
                                color: page.utilExportError ? page.tokens.danger : page.tokens.success
                                textFormat: Text.PlainText
                                text: page.utilExportStatus
                            }

                            AppButton {
                                id: dismissExportBtn
                                anchors.verticalCenter: parent.verticalCenter
                                tokens: page.tokens
                                variant: "ghost"
                                compact: true
                                iconName: "x"
                                Accessible.name: qsTr("Dismiss export status")
                                onClicked: page.utilExportStatus = ""
                            }
                        }
                    }

                    // 1. Mobile SQLite Forensics Interactive Table
                    Rectangle {
                        width: parent.width
                        visible: page.mobileData.valid
                        height: visible ? (mobilePanelCol.implicitHeight + 24) : 0
                        radius: Theme.radius.control
                        color: page.tokens.surfaceElevated
                        border.width: 1
                        border.color: page.tokens.borderSubtle

                        Column {
                            id: mobilePanelCol
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: 12
                            spacing: 8

                            Flow {
                                width: parent.width
                                spacing: 8

                                Text {
                                    height: 30
                                    verticalAlignment: Text.AlignVCenter
                                    font.pixelSize: Theme.fontSize.body
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: qsTr("Mobile SQLite: %1").arg(page.mobileData.kind)
                                }

                                StatusBadge {
                                    text: qsTr("%1 live").arg(page.mobileData.liveCount)
                                    bgColor: page.tokens.successSurface
                                    fgColor: page.tokens.success
                                    borderColor: page.tokens.successBorder
                                }

                                StatusBadge {
                                    text: qsTr("%1 deleted / WAL").arg(page.mobileData.deletedCount)
                                    bgColor: page.tokens.warningSurface
                                    fgColor: page.tokens.warning
                                    borderColor: page.tokens.warningBorder
                                }

                                AppButton {
                                    tokens: page.tokens
                                    variant: "secondary"
                                    compact: true
                                    iconName: "download"
                                    text: qsTr("Export CSV…")
                                    onClicked: mobileCsvDialog.open()
                                }
                            }

                            Flow {
                                width: parent.width
                                spacing: 6

                                AppButton {
                                    tokens: page.tokens
                                    compact: true
                                    variant: page.mobileFilterMode === "all" ? "pill" : "secondary"
                                    checked: page.mobileFilterMode === "all"
                                    text: qsTr("All (%1)").arg(page.mobileData.rows.length)
                                    onClicked: page.mobileFilterMode = "all"
                                }

                                AppButton {
                                    tokens: page.tokens
                                    compact: true
                                    variant: page.mobileFilterMode === "live" ? "pill" : "secondary"
                                    checked: page.mobileFilterMode === "live"
                                    text: qsTr("Live")
                                    onClicked: page.mobileFilterMode = "live"
                                }

                                AppButton {
                                    tokens: page.tokens
                                    compact: true
                                    variant: page.mobileFilterMode === "deleted" ? "pill" : "secondary"
                                    checked: page.mobileFilterMode === "deleted"
                                    text: qsTr("Deleted / WAL")
                                    onClicked: page.mobileFilterMode = "deleted"
                                }

                                AppField {
                                    id: mobileSearchField
                                    tokens: page.tokens
                                    iconName: "search"
                                    width: Math.min(260, Math.max(160, parent.width - 280))
                                    height: 30
                                    placeholderText: qsTr("Search contact or message…")
                                    Accessible.name: qsTr("Search mobile SQLite records")
                                    onTextChanged: page.mobileSearchQuery = text
                                }
                            }

                            Text {
                                width: parent.width
                                visible: page.mobileFilteredRows.length === 0
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("No SQLite records match the current filter.")
                            }

                            ListView {
                                id: mobileListView
                                width: parent.width
                                height: 260
                                visible: page.mobileFilteredRows.length > 0
                                clip: true
                                spacing: 5
                                boundsBehavior: Flickable.StopAtBounds
                                model: page.mobileFilteredRows
                                ScrollBar.vertical: ScrollBar {}

                                delegate: Rectangle {
                                    required property var modelData
                                    width: Math.max(120, mobileListView.width - 12)
                                    height: mobileRowCol.implicitHeight + 14
                                    radius: 6
                                    color: page.tokens.surface
                                    border.width: 1
                                    border.color: page.tokens.borderSubtle

                                    Column {
                                        id: mobileRowCol
                                        anchors.left: parent.left
                                        anchors.right: parent.right
                                        anchors.verticalCenter: parent.verticalCenter
                                        anchors.leftMargin: 10
                                        anchors.rightMargin: 10
                                        spacing: 4

                                        Row {
                                            width: parent.width
                                            spacing: 8

                                            StatusBadge {
                                                id: mobStatusBadge
                                                anchors.verticalCenter: parent.verticalCenter
                                                text: modelData.statusLabel || ""
                                                bgColor: modelData.isDeleted ? page.tokens.warningSurface : page.tokens.successSurface
                                                fgColor: modelData.isDeleted ? page.tokens.warning : page.tokens.success
                                            }

                                            Text {
                                                anchors.verticalCenter: parent.verticalCenter
                                                width: Math.max(60, parent.width - mobStatusBadge.implicitWidth - (mobTsText.visible ? mobTsText.implicitWidth + 8 : 0) - 8)
                                                elide: Text.ElideRight
                                                font.pixelSize: Theme.fontSize.caption
                                                font.weight: Font.DemiBold
                                                color: page.tokens.text
                                                textFormat: Text.PlainText
                                                text: (modelData.contact || "") + (modelData.meta && modelData.meta.length > 0 ? (" · " + modelData.meta) : "")
                                            }

                                            Text {
                                                id: mobTsText
                                                visible: (modelData.timestampText || "").length > 0
                                                anchors.verticalCenter: parent.verticalCenter
                                                font.family: "Consolas"
                                                font.pixelSize: Theme.fontSize.micro
                                                color: page.tokens.textMuted
                                                textFormat: Text.PlainText
                                                text: modelData.timestampText || ""
                                            }
                                        }

                                        Text {
                                            width: parent.width
                                            visible: (modelData.body || "").length > 0
                                            wrapMode: Text.WordWrap
                                            maximumLineCount: 3
                                            elide: Text.ElideRight
                                            font.pixelSize: Theme.fontSize.caption
                                            color: page.tokens.textSecondary
                                            textFormat: Text.PlainText
                                            text: modelData.body || ""
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2. Duplicate Files Interactive Group List
                    Rectangle {
                        width: parent.width
                        visible: page.duplicatesData.valid
                        height: visible ? (dupPanelCol.implicitHeight + 24) : 0
                        radius: Theme.radius.control
                        color: page.tokens.surfaceElevated
                        border.width: 1
                        border.color: page.tokens.borderSubtle

                        Column {
                            id: dupPanelCol
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: 12
                            spacing: 8

                            Flow {
                                width: parent.width
                                spacing: 8

                                Text {
                                    height: 30
                                    verticalAlignment: Text.AlignVCenter
                                    font.pixelSize: Theme.fontSize.body
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: qsTr("Duplicate files")
                                }

                                StatusBadge {
                                    text: qsTr("%1 group(s)").arg(page.duplicatesData.totalGroups)
                                    bgColor: page.tokens.surfaceMuted
                                    fgColor: page.tokens.textSecondary
                                }

                                StatusBadge {
                                    text: qsTr("%1 wasted").arg(Format.formatSize(page.duplicatesData.totalWastedBytes))
                                    bgColor: page.duplicatesData.totalWastedBytes > 0 ? page.tokens.warningSurface : page.tokens.successSurface
                                    fgColor: page.duplicatesData.totalWastedBytes > 0 ? page.tokens.warning : page.tokens.success
                                }

                                AppButton {
                                    tokens: page.tokens
                                    variant: "secondary"
                                    compact: true
                                    iconName: "download"
                                    text: qsTr("Export CSV…")
                                    onClicked: duplicatesCsvDialog.open()
                                }
                            }

                            Text {
                                width: parent.width
                                visible: page.duplicatesData.groups.length === 0
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("No duplicate files were found in the selected folder.")
                            }

                            ListView {
                                id: dupListView
                                width: parent.width
                                height: 240
                                visible: page.duplicatesData.groups.length > 0
                                clip: true
                                spacing: 6
                                boundsBehavior: Flickable.StopAtBounds
                                model: page.duplicatesData.groups
                                ScrollBar.vertical: ScrollBar {}

                                delegate: Rectangle {
                                    required property var modelData
                                    width: Math.max(120, dupListView.width - 12)
                                    height: dupGroupCol.implicitHeight + 14
                                    radius: 6
                                    color: page.tokens.surface
                                    border.width: 1
                                    border.color: page.tokens.borderSubtle

                                    Column {
                                        id: dupGroupCol
                                        anchors.left: parent.left
                                        anchors.right: parent.right
                                        anchors.verticalCenter: parent.verticalCenter
                                        anchors.leftMargin: 10
                                        anchors.rightMargin: 10
                                        spacing: 4

                                        Flow {
                                            width: parent.width
                                            spacing: 8

                                            Text {
                                                height: 20
                                                verticalAlignment: Text.AlignVCenter
                                                font.family: "Consolas"
                                                font.pixelSize: Theme.fontSize.micro
                                                font.weight: Font.DemiBold
                                                color: page.tokens.text
                                                textFormat: Text.PlainText
                                                text: "SHA-256 " + (modelData.hashPrefix || "—")
                                            }

                                            Text {
                                                height: 20
                                                verticalAlignment: Text.AlignVCenter
                                                font.pixelSize: Theme.fontSize.micro
                                                color: page.tokens.textMuted
                                                textFormat: Text.PlainText
                                                text: Format.formatSize(modelData.size || 0)
                                            }

                                            StatusBadge {
                                                text: qsTr("%1 copies").arg((modelData.files || []).length)
                                                bgColor: page.tokens.accentSoft
                                                fgColor: page.tokens.accent
                                            }

                                            Text {
                                                height: 20
                                                verticalAlignment: Text.AlignVCenter
                                                font.pixelSize: Theme.fontSize.micro
                                                color: page.tokens.warning
                                                textFormat: Text.PlainText
                                                text: qsTr("%1 reclaimable").arg(Format.formatSize(modelData.wastedBytes || 0))
                                            }
                                        }

                                        Repeater {
                                            model: modelData.files || []
                                            delegate: Text {
                                                required property var modelData
                                                width: dupGroupCol.width
                                                elide: Text.ElideMiddle
                                                font.family: "Consolas"
                                                font.pixelSize: Theme.fontSize.micro
                                                color: page.tokens.textSecondary
                                                textFormat: Text.PlainText
                                                text: String(modelData)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 3. Disk Space Analyzer Interactive Breakdown
                    Rectangle {
                        width: parent.width
                        visible: page.spaceData.valid
                        height: visible ? (spacePanelCol.implicitHeight + 24) : 0
                        radius: Theme.radius.control
                        color: page.tokens.surfaceElevated
                        border.width: 1
                        border.color: page.tokens.borderSubtle

                        Column {
                            id: spacePanelCol
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: 12
                            spacing: 8

                            Flow {
                                width: parent.width
                                spacing: 8

                                Text {
                                    height: 30
                                    verticalAlignment: Text.AlignVCenter
                                    font.pixelSize: Theme.fontSize.body
                                    font.bold: true
                                    color: page.tokens.text
                                    textFormat: Text.PlainText
                                    text: qsTr("Disk space breakdown")
                                }

                                StatusBadge {
                                    text: Format.formatSize(page.spaceData.totalBytes)
                                    bgColor: page.tokens.accentSoft
                                    fgColor: page.tokens.accent
                                }

                                StatusBadge {
                                    text: qsTr("%1 file(s)").arg(page.spaceData.fileCount)
                                    bgColor: page.tokens.surfaceMuted
                                    fgColor: page.tokens.textSecondary
                                }

                                AppButton {
                                    tokens: page.tokens
                                    variant: "secondary"
                                    compact: true
                                    iconName: "download"
                                    text: qsTr("Export CSV…")
                                    onClicked: spaceCsvDialog.open()
                                }
                            }

                            Text {
                                width: parent.width
                                visible: page.spaceData.entries.length === 0
                                font.pixelSize: Theme.fontSize.caption
                                color: page.tokens.textMuted
                                textFormat: Text.PlainText
                                text: qsTr("No files were found in the selected folder.")
                            }

                            ListView {
                                id: spaceListView
                                width: parent.width
                                height: 240
                                visible: page.spaceData.entries.length > 0
                                clip: true
                                spacing: 5
                                boundsBehavior: Flickable.StopAtBounds
                                model: page.spaceData.entries
                                ScrollBar.vertical: ScrollBar {}

                                delegate: Rectangle {
                                    required property var modelData
                                    width: Math.max(120, spaceListView.width - 12)
                                    height: spaceRowCol.implicitHeight + 14
                                    radius: 6
                                    color: page.tokens.surface
                                    border.width: 1
                                    border.color: page.tokens.borderSubtle

                                    Column {
                                        id: spaceRowCol
                                        anchors.left: parent.left
                                        anchors.right: parent.right
                                        anchors.verticalCenter: parent.verticalCenter
                                        anchors.leftMargin: 10
                                        anchors.rightMargin: 10
                                        spacing: 5

                                        Row {
                                            width: parent.width
                                            spacing: 8

                                            Text {
                                                width: Math.max(80, parent.width - spaceMetaText.implicitWidth - 8)
                                                anchors.verticalCenter: parent.verticalCenter
                                                elide: Text.ElideMiddle
                                                font.pixelSize: Theme.fontSize.caption
                                                font.weight: Font.DemiBold
                                                color: page.tokens.text
                                                textFormat: Text.PlainText
                                                text: modelData.name || ""
                                            }

                                            Text {
                                                id: spaceMetaText
                                                anchors.verticalCenter: parent.verticalCenter
                                                font.family: "Consolas"
                                                font.pixelSize: Theme.fontSize.micro
                                                color: page.tokens.textSecondary
                                                textFormat: Text.PlainText
                                                text: (modelData.files > 0 ? (qsTr("%1 files · ").arg(modelData.files)) : "") +
                                                      Format.formatSize(modelData.bytes || 0) + " (" +
                                                      (Number(modelData.percent) || 0).toFixed(1) + "%)"
                                            }
                                        }

                                        AppProgress {
                                            width: parent.width
                                            barHeight: 6
                                            tokens: page.tokens
                                            from: 0
                                            to: 100
                                            value: Number(modelData.percent) || 0
                                            fillColor: page.tokens.accent
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            } // end Tab 3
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

            AppButton {
                tokens: page.tokens
                variant: "secondary"
                iconName: "refresh"
                text: qsTr("Reload")
                enabled: !page.scan.driveInfoLoading && page.effectiveSource.length > 0
                onClicked: {
                    if (page.effectiveSource.length > 0 && page.scan.loadDriveInfoFor) {
                        page.scan.loadDriveInfoFor(page.effectiveSource)
                    } else {
                        page.scan.loadDriveInfo()
                    }
                    if (page.scan.refreshForensicTelemetry) page.scan.refreshForensicTelemetry()
                }
            }

            AppButton {
                tokens: page.tokens
                variant: "primary"
                highlighted: true
                iconName: "copy"
                text: qsTr("Create disk image")
                onClicked: page.StackView.view.push(Qt.resolvedUrl("ExpertImagePage.qml"), {scan: page.scan})
            }
        }
    }
}
