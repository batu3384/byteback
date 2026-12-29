import QtQuick

// Crisp Lucide-style HiDPI vector icons rendered through Qt6Svg.
// Zero Text items; dynamically tinted with the active theme token.
Item {
    id: root
    property string name: "file"
    property color color: "#93A4BC"
    property int size: 18
    property real strokeWidth: 1.75

    implicitWidth: size
    implicitHeight: size
    width: size
    height: size

    function svgBody(iconName) {
        switch (iconName) {
        case "brand":
            return "<path d='M12 2.5L4.5 5.5v6.2c0 4.6 3.1 8.5 7.5 9.8 4.4-1.3 7.5-5.2 7.5-9.8V5.5L12 2.5z'/><path d='M9 12.2l2.1 2.1 4.2-4.6'/>"
        case "drive":
            return "<rect x='3' y='5' width='18' height='14' rx='2.5'/><line x1='3' y1='14' x2='21' y2='14'/><circle cx='7' cy='16.5' r='0.8' fill='currentColor'/><circle cx='10.5' cy='16.5' r='0.8' fill='currentColor'/>"
        case "ssd":
            return "<rect x='4' y='4' width='16' height='16' rx='2.5'/><rect x='8' y='8' width='8' height='8' rx='1'/><line x1='8' y1='2' x2='8' y2='4'/><line x1='16' y1='2' x2='16' y2='4'/><line x1='8' y1='20' x2='8' y2='22'/><line x1='16' y1='20' x2='16' y2='22'/>"
        case "usb":
            return "<rect x='6' y='8' width='12' height='11' rx='2.5'/><path d='M8.5 8V4.5A1.5 1.5 0 0 1 10 3h4a1.5 1.5 0 0 1 1.5 1.5V8'/><line x1='10.5' y1='5.5' x2='10.5' y2='6.5'/><line x1='13.5' y1='5.5' x2='13.5' y2='6.5'/>"
        case "disc":
            return "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='3'/>"
        case "clock":
            return "<circle cx='12' cy='12' r='9'/><polyline points='12 7 12 12 15.5 14'/>"
        case "layers":
            return "<polygon points='12 3 3 8 12 13 21 8 12 3'/><polyline points='3 13 12 18 21 13'/><polyline points='3 17.5 12 22 21 17.5'/>"
        case "code":
            return "<polyline points='16 18 22 12 16 6'/><polyline points='8 6 2 12 8 18'/><line x1='14' y1='4' x2='10' y2='20'/>"
        case "terminal":
            return "<polyline points='4 17 10 11 4 5'/><line x1='12' y1='19' x2='20' y2='19'/>"
        case "activity":
            return "<polyline points='3 12 7 12 10 5 14 19 17 12 21 12'/>"
        case "table":
            return "<rect x='3' y='4' width='18' height='16' rx='2'/><line x1='3' y1='10' x2='21' y2='10'/><line x1='9' y1='10' x2='9' y2='20'/>"
        case "copy":
            return "<rect x='9' y='9' width='11' height='11' rx='2'/><path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/>"
        case "search":
            return "<circle cx='11' cy='11' r='7'/><line x1='20' y1='20' x2='16.2' y2='16.2'/>"
        case "zoomIn":
            return "<circle cx='11' cy='11' r='7'/><line x1='20' y1='20' x2='16.2' y2='16.2'/><line x1='11' y1='8' x2='11' y2='14'/><line x1='8' y1='11' x2='14' y2='11'/>"
        case "zap":
            return "<polygon points='13 2 4 14 12 14 11 22 20 10 12 10 13 2'/>"
        case "radar":
            return "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='5'/><circle cx='12' cy='12' r='1.3' fill='currentColor'/><line x1='12' y1='12' x2='18.2' y2='5.8'/>"
        case "wrench":
            return "<path d='M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z'/>"
        case "database":
            return "<ellipse cx='12' cy='5.5' rx='8' ry='3'/><path d='M4 5.5v6.5c0 1.66 3.58 3 8 3s8-1.34 8-3V5.5'/><path d='M4 12v6.5c0 1.66 3.58 3 8 3s8-1.34 8-3V12'/>"
        case "sparkles":
            return "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='5'/><line x1='12' y1='12' x2='18.2' y2='5.8'/>"
        case "filter":
            return "<polygon points='3 5 21 5 14 13 14 19 10 21 10 13 3 5'/>"
        case "sliders":
            return "<line x1='4' y1='6' x2='20' y2='6'/><circle cx='9' cy='6' r='2'/><line x1='4' y1='12' x2='20' y2='12'/><circle cx='15' cy='12' r='2'/><line x1='4' y1='18' x2='20' y2='18'/><circle cx='11' cy='18' r='2'/>"
        case "folder":
            return "<path d='M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z'/>"
        case "panelLeft":
            return "<rect x='3' y='4' width='18' height='16' rx='2'/><line x1='9' y1='4' x2='9' y2='20'/>"
        case "panelRight":
            return "<rect x='3' y='4' width='18' height='16' rx='2'/><line x1='15' y1='4' x2='15' y2='20'/>"
        case "grid":
            return "<rect x='3' y='3' width='7' height='7' rx='1.5'/><rect x='14' y='3' width='7' height='7' rx='1.5'/><rect x='3' y='14' width='7' height='7' rx='1.5'/><rect x='14' y='14' width='7' height='7' rx='1.5'/>"
        case "list":
            return "<line x1='8' y1='6' x2='20' y2='6'/><line x1='8' y1='12' x2='20' y2='12'/><line x1='8' y1='18' x2='20' y2='18'/><circle cx='4' cy='6' r='1'/><circle cx='4' cy='12' r='1'/><circle cx='4' cy='18' r='1'/>"
        case "download":
            return "<path d='M12 3v12'/><polyline points='7 11 12 16 17 11'/><path d='M4 19h16'/>"
        case "refresh":
            return "<path d='M20 11a8 8 0 1 0-2.1 5.4'/><polyline points='20 4 20 11 13 11'/>"
        case "chevronLeft":
            return "<polyline points='15 18 9 12 15 6'/>"
        case "chevronRight":
            return "<polyline points='9 18 15 12 9 6'/>"
        case "chevronDown":
            return "<polyline points='6 9 12 15 18 9'/>"
        case "chevronUp":
            return "<polyline points='18 15 12 9 6 15'/>"
        case "arrowRight":
            return "<line x1='5' y1='12' x2='19' y2='12'/><polyline points='13 6 19 12 13 18'/>"
        case "check":
            return "<polyline points='20 6 9 17 4 12'/>"
        case "minus":
            return "<line x1='5' y1='12' x2='19' y2='12'/>"
        case "x":
            return "<line x1='18' y1='6' x2='6' y2='18'/><line x1='6' y1='6' x2='18' y2='18'/>"
        case "alert":
            return "<path d='M10.3 3.9L2.2 18a2 2 0 0 0 1.7 3h16.2a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z'/><line x1='12' y1='9' x2='12' y2='13.5'/><circle cx='12' cy='17' r='0.8' fill='currentColor'/>"
        case "shield":
            return "<path d='M12 3L4 6.2v5.6c0 4.5 3.1 8.4 8 9.7 4.9-1.3 8-5.2 8-9.7V6.2L12 3z'/>"
        case "lock":
            return "<rect x='4' y='11' width='16' height='10' rx='2'/><path d='M8 11V7a4 4 0 0 1 8 0v4'/>"
        case "unlock":
            return "<rect x='4' y='11' width='16' height='10' rx='2'/><path d='M8 11V7a4 4 0 0 1 7.6-1.7'/>"
        case "play":
            return "<polygon points='6 4 20 12 6 20 6 4'/>"
        case "pause":
            return "<rect x='6' y='4' width='4' height='16' rx='1'/><rect x='14' y='4' width='4' height='16' rx='1'/>"
        case "stop":
            return "<rect x='5' y='5' width='14' height='14' rx='2'/>"
        case "trash":
            return "<polyline points='3 6 21 6'/><path d='M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2'/><path d='M6 6l1 14a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-14'/>"
        case "sun":
            return "<circle cx='12' cy='12' r='4'/><line x1='12' y1='2' x2='12' y2='4.5'/><line x1='12' y1='19.5' x2='12' y2='22'/><line x1='4.9' y1='4.9' x2='6.7' y2='6.7'/><line x1='17.3' y1='17.3' x2='19.1' y2='19.1'/><line x1='2' y1='12' x2='4.5' y2='12'/><line x1='19.5' y1='12' x2='22' y2='12'/><line x1='4.9' y1='19.1' x2='6.7' y2='17.3'/><line x1='17.3' y1='6.7' x2='19.1' y2='4.9'/>"
        case "moon":
            return "<path d='M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z'/>"
        case "monitor":
            return "<rect x='3' y='4' width='18' height='12' rx='2'/><line x1='8' y1='20' x2='16' y2='20'/><line x1='12' y1='16' x2='12' y2='20'/>"
        case "globe":
            return "<circle cx='12' cy='12' r='9'/><line x1='3' y1='12' x2='21' y2='12'/><path d='M12 3a13 13 0 0 1 3.5 9 13 13 0 0 1-3.5 9 13 13 0 0 1-3.5-9A13 13 0 0 1 12 3z'/>"
        case "info":
            return "<circle cx='12' cy='12' r='9'/><line x1='12' y1='16' x2='12' y2='12'/><circle cx='12' cy='8.5' r='0.8' fill='currentColor'/>"
        case "image":
            return "<rect x='3' y='4' width='18' height='16' rx='2'/><circle cx='8.5' cy='9' r='1.5'/><polyline points='21 15 16 10 5 20'/>"
        case "video":
            return "<rect x='3' y='5' width='14' height='14' rx='2'/><polygon points='17 10 22 7 22 17 17 14 17 10'/>"
        case "audio":
            return "<path d='M9 18V6l11-2v12'/><circle cx='6.5' cy='18' r='2.5'/><circle cx='17.5' cy='16' r='2.5'/>"
        case "archive":
            return "<rect x='3' y='4' width='18' height='4' rx='1'/><path d='M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8'/><line x1='10' y1='13' x2='14' y2='13'/>"
        case "eye":
            return "<path d='M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7z'/><circle cx='12' cy='12' r='3'/>"
        case "plus":
            return "<line x1='12' y1='5' x2='12' y2='19'/><line x1='5' y1='12' x2='19' y2='12'/>"
        default:
            return "<path d='M6 3h8l5 5v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z'/><polyline points='14 3 14 8 19 8'/>"
        }
    }

    function colorHex(c) {
        var s = String(c)
        if (s.length === 9 && s[0] === "#") {
            return "#" + s.substring(3)
        }
        return s
    }

    Image {
        anchors.fill: parent
        sourceSize.width: Math.max(16, root.size * 2)
        sourceSize.height: Math.max(16, root.size * 2)
        fillMode: Image.PreserveAspectFit
        smooth: true
        mipmap: true
        cache: true
        source: {
            if (!root.visible) return ""
            var col = root.colorHex(root.color)
            var body = root.svgBody(root.name).replace(/currentColor/g, col)
            var svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='" + col + "' stroke-width='" + root.strokeWidth + "' stroke-linecap='round' stroke-linejoin='round'>" + body + "</svg>"
            return "data:image/svg+xml;utf8," + encodeURIComponent(svg)
        }
    }
}
