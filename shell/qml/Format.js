.pragma library

function formatSize(bytes) {
    var units = ["B", "KB", "MB", "GB", "TB"]
    var value = bytes
    var unit = 0
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024
        unit += 1
    }
    return (unit === 0 ? value : value.toFixed(1)) + " " + units[unit]
}
