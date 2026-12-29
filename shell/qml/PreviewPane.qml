import QtQuick
import QtQuick.Controls
import "Format.js" as Format
import "Theme.js" as Theme

Rectangle {
    id: pane
    required property var row
    required property int generation
    property var scan: null

    readonly property string activeThemeMode: (typeof uiSettings !== "undefined" && uiSettings) ? uiSettings.themeMode : "system"
    readonly property var tokens: Theme.palette(
        Theme.resolveDark(pane.activeThemeMode, Qt.styleHints.colorScheme === Qt.ColorScheme.Dark)
    )
    readonly property bool hasSelection: pane.row && pane.row.fileId !== undefined

    function isImageFile() {
        if (!pane.hasSelection) return false
        if (pane.row.category === "Image") return true
        var e = (pane.row.extension || "").toLowerCase()
        return e === "jpg" || e === "jpeg" || e === "png" || e === "gif" || e === "bmp" ||
               e === "webp" || e === "tif" || e === "tiff" || e === "heic" || e === "heif" || e === "avif" ||
               e === "cr2" || e === "nef" || e === "arw" || e === "dng" ||
               e === "orf" || e === "rw2" || e === "raf" || e === "cr3"
    }

    function isTextFile() {
        if (!pane.hasSelection) return false
        var e = (pane.row.extension || "").toLowerCase()
        return e === "txt" || e === "log" || e === "csv" || e === "json" ||
               e === "xml" || e === "md" || e === "ini" || e === "cfg" ||
               e === "html" || e === "htm" || e === "js" || e === "py" || e === "cpp" || e === "h" ||
               e === "doc" || e === "xls" || e === "ppt" ||
               e === "docx" || e === "xlsx" || e === "pptx" || e === "odt" || e === "ods" || e === "odp" ||
               e === "zip" || e === "tar" || e === "7z" || e === "jar" || e === "apk" || e === "epub" || e === "cbz"
    }

    function isAudioFile() {
        if (!pane.hasSelection) return false
        if (pane.row.category === "Audio") return true
        var e = (pane.row.extension || "").toLowerCase()
        return e === "mp3" || e === "wav" || e === "m4a" || e === "wma" ||
               e === "aac" || e === "flac" || e === "ogg"
    }

    function isPdfFile() {
        if (!pane.hasSelection) return false
        return (pane.row.extension || "").toLowerCase() === "pdf"
    }

    function isVideoFile() {
        if (!pane.hasSelection) return false
        if (pane.row.category === "Video") return true
        var e = (pane.row.extension || "").toLowerCase()
        return e === "mp4" || e === "mov" || e === "m4v" || e === "avi" ||
               e === "wmv" || e === "mkv" || e === "mts" || e === "m2ts" ||
               e === "3gp" || e === "webm"
    }

    function formatDurationMs(ms) {
        var totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000))
        var mins = Math.floor(totalSec / 60)
        var secs = totalSec % 60
        return mins + ":" + (secs < 10 ? "0" + secs : String(secs))
    }

    function requestTextPreview() {
        if (pane.hasSelection && !pane.showImage && !pane.showPdf && pane.isTextFile() && pane.scan && pane.scan.loadTextPreviewAsync) {
            pane.scan.loadTextPreviewAsync(pane.row.fileId)
        }
        if (pane.hasSelection && pane.isPdfFile() && pane.scan && pane.scan.loadPdfPageCountAsync) {
            pane.scan.loadPdfPageCountAsync(pane.row.fileId)
        }
    }

    property int pdfPage: 0
    property int videoSeekPct: 0
    property bool videoPlaying: false
    readonly property bool showPdf: pane.isPdfFile()
    readonly property int pdfPageCount: (pane.showPdf && pane.scan && pane.scan.pdfPageCount) ? pane.scan.pdfPageCount : 0
    readonly property bool showVideo: !pane.showPdf && pane.isVideoFile()
    readonly property bool showAudio: !pane.showPdf && !pane.showVideo && pane.isAudioFile()
    readonly property bool showImage: pane.isImageFile() && !pane.showPdf && !pane.showVideo && !pane.showAudio
    readonly property bool showText: pane.hasSelection && !pane.showImage && !pane.showAudio && pane.isTextFile()
    readonly property bool audioPlaying: (pane.scan && pane.scan.audioPlaying === true)
    readonly property string audioError: (pane.scan && pane.scan.audioError) ? pane.scan.audioError : ""
    readonly property real audioPositionMs: (pane.scan && typeof pane.scan.audioPositionMs !== "undefined") ? Number(pane.scan.audioPositionMs) : 0
    readonly property real audioDurationMs: (pane.scan && typeof pane.scan.audioDurationMs !== "undefined") ? Number(pane.scan.audioDurationMs) : 0
    readonly property real audioProgress: (pane.scan && typeof pane.scan.audioProgress !== "undefined") ? Number(pane.scan.audioProgress) : 0
    readonly property bool showAudioProgress: pane.audioPlaying || pane.audioDurationMs > 0
    readonly property bool textLoading: pane.showText && pane.scan && pane.scan.textPreviewLoading === true
    readonly property string textSnippet: (pane.showText && pane.scan && pane.scan.textPreview) ? pane.scan.textPreview : ""

    onPdfPageCountChanged: {
        if (pane.pdfPageCount > 0 && pane.pdfPage >= pane.pdfPageCount) {
            pane.pdfPage = pane.pdfPageCount - 1
        }
    }

    onRowChanged: {
        pane.pdfPage = 0
        pane.videoSeekPct = 0
        pane.videoPlaying = false
        if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
        pane.requestTextPreview()
    }
    onVisibleChanged: {
        if (!visible) {
            pane.videoPlaying = false
            if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
        }
    }
    Component.onDestruction: {
        pane.videoPlaying = false
        if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
    }
    Component.onCompleted: pane.requestTextPreview()

    Timer {
        id: videoPlayTimer
        interval: 250
        repeat: true
        running: pane.videoPlaying && pane.showVideo && pane.visible
        onTriggered: {
            if (videoImage.status === Image.Loading) return
            var next = pane.videoSeekPct + 2
            if (next > 98) {
                pane.videoPlaying = false
                pane.videoSeekPct = 0
                if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
            } else {
                pane.videoSeekPct = next
            }
        }
    }

    radius: Theme.radius.card
    color: pane.tokens.surface
    border.width: 1
    border.color: pane.tokens.border

    // Empty Inspector State
    Column {
        anchors.centerIn: parent
        width: parent.width - 36
        visible: !pane.hasSelection
        spacing: 8

        AppIcon {
            anchors.horizontalCenter: parent.horizontalCenter
            name: "eye"
            size: 22
            color: pane.tokens.textMuted
        }

        Text {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            font.pixelSize: Theme.fontSize.caption
            color: pane.tokens.textMuted
            textFormat: Text.PlainText
            text: qsTr("Select a file to see its preview.")
        }
    }

    Flickable {
        anchors.fill: parent
        anchors.margins: 12
        visible: pane.hasSelection
        clip: true
        contentHeight: previewCol.implicitHeight + 8
        ScrollBar.vertical: ScrollBar {}

        Column {
            id: previewCol
            width: parent.width
            spacing: 12

            // Framed Preview Stage
            Rectangle {
                id: previewStage
                width: parent.width
                height: Math.min(220, width)
                radius: Theme.radius.control + 1
                color: pane.tokens.placeholder
                border.width: 1
                border.color: pane.tokens.borderSubtle
                clip: true

                readonly property bool zoomable: (pane.showImage && large.status === Image.Ready) ||
                                                 (pane.showPdf && pdfImage.status === Image.Ready) ||
                                                 (pane.showVideo && videoImage.status === Image.Ready)

                Image {
                    id: large
                    anchors.fill: parent
                    anchors.margins: 6
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                    sourceSize.width: 1024
                    sourceSize.height: 1024
                    visible: pane.showImage
                    source: visible ? ("image://preview/" + pane.row.fileId + "/" + pane.generation + "/" + (pane.scan ? pane.scan.sessionToken : 0)) : ""
                    Accessible.role: Accessible.Graphic
                    Accessible.name: pane.hasSelection ? qsTr("Preview of %1").arg(pane.row.name) : ""
                }

                Image {
                    id: pdfImage
                    anchors.fill: parent
                    anchors.margins: 6
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                    sourceSize.width: 1024
                    sourceSize.height: 1024
                    visible: pane.showPdf
                    source: visible ? ("image://preview-pdf/" + pane.row.fileId + "/" + pane.pdfPage + "/" + (pane.scan ? pane.scan.sessionToken : 0)) : ""
                    Accessible.role: Accessible.Graphic
                    Accessible.name: pane.hasSelection ? qsTr("Preview of %1").arg(pane.row.name) : ""
                }

                Image {
                    id: videoImage
                    anchors.fill: parent
                    anchors.margins: 6
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                    sourceSize.width: 1024
                    sourceSize.height: 1024
                    visible: pane.showVideo
                    source: visible ? ("image://preview-video/" + pane.row.fileId + "/" + pane.row.sizeBytes + "/" + pane.videoSeekPct + "/" + (pane.scan ? pane.scan.sessionToken : 0)) : ""
                    Accessible.role: Accessible.Graphic
                    Accessible.name: pane.hasSelection ? qsTr("Preview of %1").arg(pane.row.name) : ""
                }

                BusyIndicator {
                    anchors.centerIn: parent
                    running: (pane.showImage && large.status === Image.Loading) ||
                             (pane.showPdf && pdfImage.status === Image.Loading) ||
                             (pane.showVideo && videoImage.status === Image.Loading) || pane.textLoading
                    visible: running
                }

                Flickable {
                    anchors.fill: parent
                    anchors.margins: 8
                    visible: pane.showText && !pane.textLoading && pane.textSnippet.length > 0
                    clip: true
                    contentWidth: width
                    contentHeight: textSnippetEdit.implicitHeight
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                    TextEdit {
                        id: textSnippetEdit
                        width: parent.width
                        readOnly: true
                        selectByMouse: true
                        wrapMode: TextEdit.WrapAnywhere
                        font.family: "Consolas"
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.text
                        textFormat: TextEdit.PlainText
                        text: pane.textSnippet
                    }
                }

                MouseArea {
                    id: stageMouse
                    anchors.fill: parent
                    hoverEnabled: true
                    visible: previewStage.zoomable
                    cursorShape: Qt.PointingHandCursor
                    onClicked: zoomPopup.open()
                }

                Rectangle {
                    visible: previewStage.zoomable
                    opacity: stageMouse.containsMouse ? 0.96 : 0.72
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    anchors.margins: 8
                    width: 26
                    height: 26
                    radius: 6
                    color: pane.tokens.scrim

                    Behavior on opacity { NumberAnimation { duration: Theme.anim.fast } }

                    AppIcon {
                        anchors.centerIn: parent
                        name: "zoomIn"
                        size: 13
                        color: "#FFFFFF"
                    }
                }

                // Inline Audio Player Stage
                Column {
                    anchors.centerIn: parent
                    width: parent.width - 24
                    spacing: 10
                    visible: pane.showAudio

                    AppIcon {
                        anchors.horizontalCenter: parent.horizontalCenter
                        name: "audio"
                        size: 28
                        color: pane.tokens.accent
                    }

                    AppButton {
                        anchors.horizontalCenter: parent.horizontalCenter
                        tokens: pane.tokens
                        variant: pane.audioPlaying ? "danger" : "primary"
                        compact: true
                        iconName: pane.audioPlaying ? "stop" : "play"
                        text: pane.audioPlaying ? qsTr("Stop audio") : qsTr("Play preview")
                        onClicked: {
                            if (!pane.scan) return
                            if (pane.audioPlaying) pane.scan.stopAudioPreview()
                            else pane.scan.playAudioPreview(pane.row.fileId, pane.row.extension || "mp3")
                        }
                    }

                    Column {
                        width: parent.width
                        visible: pane.showAudioProgress
                        spacing: 4

                        AppProgress {
                            width: parent.width
                            tokens: pane.tokens
                            barHeight: 5
                            value: pane.audioProgress
                            indeterminate: pane.audioPlaying && pane.audioDurationMs <= 0
                        }

                        Text {
                            width: parent.width
                            horizontalAlignment: Text.AlignHCenter
                            font.pixelSize: Theme.fontSize.micro
                            color: pane.tokens.textSecondary
                            textFormat: Text.PlainText
                            text: pane.formatDurationMs(pane.audioPositionMs) + " / " +
                                  (pane.audioDurationMs > 0 ? pane.formatDurationMs(pane.audioDurationMs) : "--:--")
                        }
                    }

                    Text {
                        width: parent.width
                        visible: pane.audioError.length > 0
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.danger
                        textFormat: Text.PlainText
                        text: pane.audioError
                    }
                }

                Column {
                    anchors.centerIn: parent
                    width: parent.width - 24
                    spacing: 6
                    visible: (pane.showImage && large.status === Image.Error) ||
                             (pane.showPdf && pdfImage.status === Image.Error) ||
                             (pane.showVideo && videoImage.status === Image.Error) ||
                             (!pane.showImage && !pane.showPdf && !pane.showVideo && !pane.showAudio && !pane.textLoading && pane.textSnippet.length === 0)

                    AppIcon {
                        anchors.horizontalCenter: parent.horizontalCenter
                        name: "file"
                        size: 24
                        color: pane.tokens.textMuted
                    }

                    Text {
                        width: parent.width
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                        font.pixelSize: Theme.fontSize.caption
                        color: pane.tokens.textMuted
                        textFormat: Text.PlainText
                        text: pane.showPdf
                              ? qsTr("This PDF cannot be previewed. It may be damaged or locked with a password.")
                              : qsTr("No preview is available for this file.")
                    }
                }
            }

            // Video Frame Scrubber & Playback Controls
            Column {
                width: parent.width
                spacing: 8
                visible: pane.showVideo

                Slider {
                    id: videoScrubSlider
                    width: parent.width
                    height: 20
                    from: 0
                    to: 100
                    stepSize: 1
                    live: true
                    hoverEnabled: true
                    Accessible.name: qsTr("Video position")

                    Binding {
                        target: videoScrubSlider
                        property: "value"
                        value: pane.videoSeekPct
                        when: !videoScrubSlider.pressed
                    }

                    onMoved: {
                        pane.videoPlaying = false
                        if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
                        var pct = Math.round(value)
                        if (pane.videoSeekPct !== pct) pane.videoSeekPct = pct
                    }

                    HoverHandler { cursorShape: Qt.PointingHandCursor }

                    background: Rectangle {
                        x: videoScrubSlider.leftPadding
                        y: videoScrubSlider.topPadding + videoScrubSlider.availableHeight / 2 - height / 2
                        implicitWidth: 160
                        implicitHeight: 5
                        width: videoScrubSlider.availableWidth
                        height: implicitHeight
                        radius: Theme.radius.pill
                        color: pane.tokens.surfaceMuted

                        Rectangle {
                            width: videoScrubSlider.visualPosition * parent.width
                            height: parent.height
                            radius: Theme.radius.pill
                            color: pane.tokens.accent
                        }
                    }

                    handle: Rectangle {
                        x: videoScrubSlider.leftPadding + videoScrubSlider.visualPosition * (videoScrubSlider.availableWidth - width)
                        y: videoScrubSlider.topPadding + videoScrubSlider.availableHeight / 2 - height / 2
                        implicitWidth: 12
                        implicitHeight: 12
                        radius: Theme.radius.pill
                        color: videoScrubSlider.pressed ? pane.tokens.accentPressed : pane.tokens.surface
                        border.width: 2
                        border.color: (videoScrubSlider.hovered || videoScrubSlider.pressed || videoScrubSlider.visualFocus)
                                      ? pane.tokens.accent
                                      : pane.tokens.borderStrong
                    }
                }

                Item {
                    width: parent.width
                    height: 15

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.textMuted
                        textFormat: Text.PlainText
                        text: pane.videoSeekPct + "%"
                    }

                    Text {
                        visible: pane.showAudioProgress
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: pane.formatDurationMs(pane.audioPositionMs) + " / " +
                              (pane.audioDurationMs > 0 ? pane.formatDurationMs(pane.audioDurationMs) : "--:--")
                    }
                }

                AppProgress {
                    width: parent.width
                    visible: pane.showAudioProgress
                    tokens: pane.tokens
                    barHeight: 4
                    value: pane.audioProgress
                    indeterminate: pane.audioPlaying && pane.audioDurationMs <= 0
                }

                Row {
                    width: parent.width
                    spacing: 6

                    AppButton {
                        id: videoPlayBtn
                        tokens: pane.tokens
                        compact: true
                        variant: pane.videoPlaying ? "danger" : "primary"
                        iconName: pane.videoPlaying ? "pause" : "play"
                        text: pane.videoPlaying ? qsTr("Pause") : qsTr("Play")
                        onClicked: {
                            pane.videoPlaying = !pane.videoPlaying
                            if (pane.scan) {
                                if (pane.videoPlaying && pane.scan.playAudioPreview) {
                                    pane.scan.playAudioPreview(pane.row.fileId, pane.row.extension || "mp4")
                                } else if (!pane.videoPlaying && pane.scan.stopAudioPreview) {
                                    pane.scan.stopAudioPreview()
                                }
                            }
                        }
                    }

                    AppSegmented {
                        width: Math.max(100, parent.width - videoPlayBtn.width - 6)
                        tokens: pane.tokens
                        variant: "pill"
                        compact: true
                        stretch: true
                        currentValue: pane.videoSeekPct
                        items: [
                            { value: 0,  label: "0%" },
                            { value: 25, label: "25%" },
                            { value: 50, label: "50%" },
                            { value: 75, label: "75%" }
                        ]
                        onActivated: function(v) {
                            pane.videoPlaying = false
                            if (pane.scan && pane.scan.stopAudioPreview) pane.scan.stopAudioPreview()
                            pane.videoSeekPct = v
                        }
                    }
                }
            }

            // PDF Page Navigation (crisp vector chevrons)
            Row {
                width: parent.width
                spacing: 8
                visible: pane.showPdf && pane.pdfPageCount > 1

                AppButton {
                    tokens: pane.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "chevronLeft"
                    enabled: pane.pdfPage > 0
                    onClicked: pane.pdfPage = Math.max(0, pane.pdfPage - 1)
                    Accessible.name: qsTr("Previous page")
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    font.pixelSize: Theme.fontSize.caption
                    color: pane.tokens.textSecondary
                    textFormat: Text.PlainText
                    text: qsTr("Page %1 of %2").arg(pane.pdfPage + 1).arg(pane.pdfPageCount)
                }

                AppButton {
                    tokens: pane.tokens
                    compact: true
                    variant: "secondary"
                    iconName: "chevronRight"
                    enabled: pane.pdfPage < pane.pdfPageCount - 1
                    onClicked: pane.pdfPage = Math.min(pane.pdfPageCount - 1, pane.pdfPage + 1)
                    Accessible.name: qsTr("Next page")
                }
            }

            // File Title & Restrained Status Tags
            Column {
                width: parent.width
                spacing: 6

                Text {
                    width: parent.width
                    elide: Text.ElideMiddle
                    font.pixelSize: 14
                    font.weight: Font.DemiBold
                    color: pane.tokens.text
                    textFormat: Text.PlainText
                    text: pane.hasSelection ? pane.row.name : ""
                }

                Flow {
                    width: parent.width
                    spacing: 6

                    StatusBadge {
                        text: pane.hasSelection
                              ? (pane.row.confidenceTier === 2 ? qsTr("Good chance")
                                 : pane.row.confidenceTier === 1 ? qsTr("Fair chance") : qsTr("Low chance"))
                              : ""
                        dotColor: pane.hasSelection && pane.row.confidenceTier === 2 ? pane.tokens.success
                                : pane.hasSelection && pane.row.confidenceTier === 1 ? pane.tokens.warning
                                : pane.tokens.danger
                        bgColor: pane.tokens.surfaceElevated
                        fgColor: pane.tokens.text
                        borderColor: pane.tokens.borderSubtle
                    }

                    StatusBadge {
                        text: pane.hasSelection
                              ? (pane.row.reconstructed ? qsTr("Reconstructed")
                                 : (pane.row.status === 1 ? qsTr("Existing") : qsTr("Deleted")))
                              : ""
                        bgColor: pane.tokens.surfaceElevated
                        fgColor: pane.tokens.textMuted
                        borderColor: pane.tokens.borderSubtle
                    }
                }
            }

            Rectangle {
                width: parent.width
                height: 1
                color: pane.tokens.borderSubtle
            }

            // Crisp Key-Value Metadata Inspector
            Column {
                width: parent.width
                spacing: 8

                Item {
                    width: parent.width
                    height: 18

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("SIZE")
                    }

                    Text {
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        font.weight: Font.DemiBold
                        color: pane.tokens.text
                        textFormat: Text.PlainText
                        text: pane.hasSelection ? Format.formatSize(pane.row.sizeBytes) : ""
                    }
                }

                Item {
                    width: parent.width
                    height: 18
                    visible: pane.hasSelection && ((pane.row.category && pane.row.category.length > 0) || (pane.row.modifiedAt && pane.row.modifiedAt > 0))

                    Text {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("DETAILS")
                    }

                    Text {
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        font.pixelSize: Theme.fontSize.caption
                        color: pane.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: {
                            if (!pane.hasSelection) return ""
                            var parts = []
                            if (pane.row.category && pane.row.category.length > 0) parts.push(pane.row.category)
                            if (pane.row.modifiedAt && pane.row.modifiedAt > 0) {
                                parts.push(new Date(pane.row.modifiedAt * 1000).toLocaleDateString())
                            }
                            return parts.join(" · ")
                        }
                    }
                }

                Column {
                    width: parent.width
                    spacing: 3

                    Text {
                        font.pixelSize: Theme.fontSize.micro
                        color: pane.tokens.textMuted
                        textFormat: Text.PlainText
                        text: qsTr("LOCATION")
                    }

                    Text {
                        width: parent.width
                        wrapMode: Text.WrapAnywhere
                        font.pixelSize: Theme.fontSize.caption
                        color: pane.tokens.textSecondary
                        textFormat: Text.PlainText
                        text: pane.hasSelection ? pane.row.path : ""
                    }
                }
            }
        }
    }

    // Full-size Lightbox Popup
    Popup {
        id: zoomPopup
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min((parent ? parent.width : 960) - 64, 960)
        height: Math.min((parent ? parent.height : 700) - 64, 720)
        modal: true
        focus: true
        padding: 16
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

        Overlay.modal: Rectangle { color: pane.tokens.scrim }

        background: Rectangle {
            radius: Theme.radius.panel
            color: pane.tokens.surface
            border.width: 1
            border.color: pane.tokens.borderStrong
        }

        contentItem: Column {
            spacing: 10

            Item {
                width: parent.width
                height: 30

                Text {
                    anchors.left: parent.left
                    anchors.right: zoomCloseBtn.left
                    anchors.rightMargin: 12
                    anchors.verticalCenter: parent.verticalCenter
                    elide: Text.ElideMiddle
                    font.pixelSize: Theme.fontSize.heading
                    font.weight: Font.DemiBold
                    color: pane.tokens.text
                    textFormat: Text.PlainText
                    text: pane.hasSelection ? pane.row.name : ""
                }

                AppButton {
                    id: zoomCloseBtn
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    tokens: pane.tokens
                    compact: true
                    variant: "ghost"
                    iconName: "x"
                    text: qsTr("Close")
                    onClicked: zoomPopup.close()
                }
            }

            Rectangle {
                width: parent.width
                height: Math.max(120, parent.height - 40)
                radius: Theme.radius.card
                color: pane.tokens.placeholder
                border.width: 1
                border.color: pane.tokens.borderSubtle
                clip: true

                Image {
                    anchors.fill: parent
                    anchors.margins: 10
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                    sourceSize.width: 1920
                    sourceSize.height: 1920
                    source: !zoomPopup.opened ? ""
                          : pane.showImage ? large.source
                          : pane.showPdf ? pdfImage.source
                          : pane.showVideo ? videoImage.source : ""
                }
            }
        }
    }
}
