.pragma library

function formatSize(bytes) {
    if (bytes === undefined || bytes === null || bytes < 0) return "0 B"
    var units = ["B", "KB", "MB", "GB", "TB"]
    var value = Number(bytes)
    var unit = 0
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024
        unit += 1
    }
    return (unit === 0 ? Math.round(value) : value.toFixed(1)) + " " + units[unit]
}

function formatSpeed(bytesPerSec) {
    if (!bytesPerSec || bytesPerSec <= 0) return "—"
    return formatSize(bytesPerSec) + "/s"
}

function formatDuration(totalSeconds) {
    var s = Math.max(0, Math.floor(Number(totalSeconds) || 0))
    var h = Math.floor(s / 3600)
    var m = Math.floor((s % 3600) / 60)
    var rem = s % 60
    var pad = function(n) { return n < 10 ? "0" + n : String(n) }
    if (h > 0) return h + ":" + pad(m) + ":" + pad(rem)
    return pad(m) + ":" + pad(rem)
}
