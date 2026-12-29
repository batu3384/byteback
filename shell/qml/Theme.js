.pragma library

// Byteback Studio Design Tokens — Carbon Studio (Dark) & Swiss Alabaster (Light).
// Pure neutral graphite/paper architecture (zero muddy navy/blue cast),
// monochrome high-contrast primary actions, and disciplined precision teal accent.
// Every normal text pair exceeds WCAG AA (>=4.5:1); primary buttons exceed 13:1.

var light = {
    isDark: false,
    frame: "#EFEFF2",           // Recessed outer sidebar rail & Win11 DWM titlebar match
    window: "#FAFAFC",          // Crisp inset workspace canvas
    sidebar: "#EFEFF2",
    headerBg: "#FAFAFC",
    surface: "#FFFFFF",         // Primary cards & grouped tables
    surfaceSubtle: "#F6F6F9",   // Secondary headers, table headers, subtle strips
    surfaceElevated: "#F3F3F7", // Recessed inputs & secondary controls
    surfaceHover: "#EFEFF4",
    surfaceActive: "#E6E6EE",
    surfaceMuted: "#EAEAF0",
    border: "#E1E1E8",
    borderSubtle: "#ECECF2",
    borderStrong: "#C9C9D4",
    specular: "#E6FFFFFF",      // Crisp 1px top highlight on elevated surfaces (#AARRGGBB)
    shadowLine: "#10000000",    // Crisp 1px bottom depth line (#AARRGGBB)
    text: "#111114",
    textSecondary: "#3E3E47",
    textMuted: "#585866",       // >= 6.9:1 on #FFFFFF, >= 5.9:1 on #EFEFF2
    // High-contrast obsidian primary action button
    primaryBg: "#141418",
    primaryHover: "#26262E",
    primaryPressed: "#0A0A0D",
    primaryFg: "#FFFFFF",
    // Disciplined precision teal accent (status, active indicators, progress — WCAG AA 5.6:1 on #FFF)
    accent: "#0A7268",
    accentHover: "#085E56",
    accentPressed: "#064B45",
    accentSoft: "#E6F5F3",
    accentBorder: "#9AD9D1",
    onAccent: "#FFFFFF",
    // Semantic status (calm, restrained — never loud neon)
    success: "#0D6E48",
    successSurface: "#EBF7F1",
    successBorder: "#B4E2CC",
    warning: "#8A5006",
    warningSurface: "#FAF3E4",
    warningBorder: "#E8D2A2",
    danger: "#B42318",
    dangerSurface: "#FDF0EF",
    dangerBorder: "#F2C0BB",
    focus: "#0A7268",
    placeholder: "#F1F1F5",
    stepIdle: "#CFCFD9",
    scrim: "#5509090B"
};

var dark = {
    isDark: true,
    frame: "#0B0B0D",           // Recessed outer sidebar rail & Win11 DWM titlebar match
    window: "#111114",          // Inset workspace canvas
    sidebar: "#0B0B0D",
    headerBg: "#111114",
    surface: "#17171B",         // Elevated cards & grouped tables (pure neutral graphite)
    surfaceSubtle: "#141418",   // Subtle recessed strips & table headers
    surfaceElevated: "#1D1D23", // Inputs, secondary controls, inspector wells
    surfaceHover: "#23232A",
    surfaceActive: "#292932",
    surfaceMuted: "#1C1C22",
    border: "#26262F",
    borderSubtle: "#1E1E26",
    borderStrong: "#3A3A47",
    specular: "#16FFFFFF",      // Subtle 1px top rim light on dark surfaces (#AARRGGBB)
    shadowLine: "#66000000",
    text: "#F4F4F7",
    textSecondary: "#C5C5D0",
    textMuted: "#8F8F9F",       // >= 5.5:1 on #17171B
    // High-contrast crisp alabaster primary action button (Linear / Apple Pro studio look)
    primaryBg: "#F4F4F7",
    primaryHover: "#FFFFFF",
    primaryPressed: "#DCDCE2",
    primaryFg: "#0E0E11",
    // Disciplined precision emerald-teal accent
    accent: "#14B8A6",
    accentHover: "#2DD4BF",
    accentPressed: "#0D9488",
    accentSoft: "#102725",
    accentBorder: "#1E4D49",
    onAccent: "#071715",
    // Restrained semantic status
    success: "#34D399",
    successSurface: "#0F261E",
    successBorder: "#1B4B3B",
    warning: "#F5B82E",
    warningSurface: "#221D10",
    warningBorder: "#45391B",
    danger: "#F87171",
    dangerSurface: "#281316",
    dangerBorder: "#56242A",
    focus: "#2DD4BF",
    placeholder: "#131317",
    stepIdle: "#444454",
    scrim: "#9E000000"
};

var space = { xxs: 2, xs: 4, sm: 8, md: 16, lg: 24, xl: 32 };
var radius = { pill: 999, control: 7, card: 10, panel: 12 };
var fontSize = { display: 24, title: 20, heading: 15, body: 13, caption: 12, micro: 11 };
var anim = { fast: 100, normal: 170 };

function palette(isDark) {
    return isDark ? dark : light;
}

function resolveDark(themeMode, systemIsDark) {
    if (themeMode === "dark") return true;
    if (themeMode === "light") return false;
    return !!systemIsDark;
}
