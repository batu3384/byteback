.pragma library

// Byteback Studio Design Tokens — Carbon Studio (Dark) & Swiss Alabaster (Light).
// Pure neutral graphite/paper architecture (zero muddy navy/blue cast),
// high-contrast monochrome primary CTAs, and disciplined precision teal accent.
// Every normal text pair exceeds WCAG AA (>=4.5:1); primary buttons exceed 13:1.

var light = {
    isDark: false,
    frame: "#EFEFF2",           // Recessed outer sidebar rail & window frame
    window: "#F9F9FB",          // Inset main workspace sheet
    sidebar: "#EFEFF2",
    headerBg: "#F9F9FB",
    surface: "#FFFFFF",         // Elevated cards & interactive controls
    surfaceElevated: "#F4F4F7", // Subtle recessed inputs & secondary wells
    surfaceHover: "#F1F1F5",
    surfaceActive: "#E7E7EE",
    surfaceMuted: "#EBEBF0",
    border: "#DFDFE6",
    borderSubtle: "#EAEAF0",
    borderStrong: "#C8C8D2",
    specular: "#CCFFFFFF",      // Crisp 1px top highlight on elevated surfaces (#AARRGGBB)
    shadowLine: "#12000000",    // Crisp 1px bottom depth line on cards/buttons (#AARRGGBB)
    text: "#111114",
    textSecondary: "#3F3F48",
    textMuted: "#5E5E6B",
    // High-contrast obsidian primary action button
    primaryBg: "#141417",
    primaryHover: "#26262C",
    primaryPressed: "#0A0A0C",
    primaryFg: "#FFFFFF",
    // Disciplined precision teal accent (status, active indicators, progress — WCAG AA 5.1:1 on #FFF)
    accent: "#0B7A70",
    accentHover: "#09645C",
    accentPressed: "#074F49",
    accentSoft: "#E6F6F4",
    accentBorder: "#99DBD4",
    onAccent: "#FFFFFF",
    // Semantic status (calm, restrained — never loud neon)
    success: "#0F7B50",
    successSurface: "#EBF8F2",
    successBorder: "#B5E4CE",
    warning: "#8C5208",
    warningSurface: "#FAF4E6",
    warningBorder: "#E9D4A5",
    danger: "#B42318",
    dangerSurface: "#FDF0EF",
    dangerBorder: "#F3C1BC",
    focus: "#0B7A70",
    placeholder: "#F0F0F4",
    stepIdle: "#D4D4DC",
    scrim: "#5509090B"
};

var dark = {
    isDark: true,
    frame: "#0B0B0D",           // Recessed outer sidebar rail & window frame
    window: "#121215",          // Inset main workspace sheet
    sidebar: "#0B0B0D",
    headerBg: "#121215",
    surface: "#18181C",         // Elevated cards (pure neutral graphite)
    surfaceElevated: "#1D1D22", // Inputs, secondary controls, inspector wells
    surfaceHover: "#222228",
    surfaceActive: "#282830",
    surfaceMuted: "#1E1E24",
    border: "#27272E",
    borderSubtle: "#1F1F25",
    borderStrong: "#3A3A44",
    specular: "#14FFFFFF",      // Subtle 1px top rim light on dark surfaces (#AARRGGBB)
    shadowLine: "#66000000",
    text: "#F3F3F6",
    textSecondary: "#C4C4CE",
    textMuted: "#8C8C9A",
    // High-contrast crisp alabaster primary action button (Linear / Apple Pro look)
    primaryBg: "#F3F3F6",
    primaryHover: "#FFFFFF",
    primaryPressed: "#DCDCDE",
    primaryFg: "#0E0E11",
    // Disciplined precision emerald-teal accent (progress, active line, confirmed FS)
    accent: "#14B8A6",
    accentHover: "#2DD4BF",
    accentPressed: "#0D9488",
    accentSoft: "#112826",
    accentBorder: "#1E4D49",
    onAccent: "#071715",
    // Restrained semantic status
    success: "#34D399",
    successSurface: "#10271F",
    successBorder: "#1B4B3B",
    warning: "#EAB308",
    warningSurface: "#221D10",
    warningBorder: "#45391B",
    danger: "#F87171",
    dangerSurface: "#291417",
    dangerBorder: "#56242A",
    focus: "#2DD4BF",
    placeholder: "#141418",
    stepIdle: "#444452",
    scrim: "#99000000"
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
