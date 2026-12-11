.pragma library

// Semantic tokens. Pages pick a palette from the system colour scheme and
// never hard-code colours. Text pairs meet WCAG AA (4.5:1); non-text control
// boundaries meet 3:1.
var light = {
    window: "#F4F6F9",
    surface: "#FFFFFF",
    surfaceMuted: "#EDF1F6",
    border: "#C9D2DF",
    text: "#14213D",
    textMuted: "#4B5563",
    accent: "#0B63B6",
    onAccent: "#FFFFFF",
    success: "#17703F",
    warning: "#8A5A00",
    warningSurface: "#FFF4D6",
    danger: "#A4262C",
    dangerSurface: "#FCE9EA",
    focus: "#0B63B6",
    placeholder: "#E4E9F1"
};

var dark = {
    window: "#0E1421",
    surface: "#172031",
    surfaceMuted: "#1F2A3F",
    border: "#3A4860",
    text: "#E7ECF4",
    textMuted: "#A9B4C7",
    accent: "#5AA9FF",
    onAccent: "#07111F",
    success: "#5FD39A",
    warning: "#F2C35B",
    warningSurface: "#3A2D10",
    danger: "#FF8A8F",
    dangerSurface: "#3D1D21",
    focus: "#8CC4FF",
    placeholder: "#243047"
};

var space = { xs: 4, sm: 8, md: 16, lg: 24, xl: 32 };
var radius = { control: 8, card: 12 };
var fontSize = { title: 22, heading: 16, body: 14, caption: 12 };

function palette(isDark) {
    return isDark ? dark : light;
}
