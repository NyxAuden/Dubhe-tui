//! 24-bit 语义化配色主题引擎：内置 Catppuccin Mocha、Tokyo Night、Nord 与 High-Contrast 4 套顶级配色，
//! 支持运行中按 `T` 键实时热切换，并统一采用圆角边框 (`BorderType::Rounded`)。

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, BorderType, Borders};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeId {
    #[default]
    CatppuccinMocha,
    TokyoNight,
    Nord,
    HighContrast,
}

impl ThemeId {
    pub const ALL: &'static [Self] = &[
        Self::CatppuccinMocha,
        Self::TokyoNight,
        Self::Nord,
        Self::HighContrast,
    ];

    pub fn parse(raw: Option<&str>) -> Self {
        match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "tokyo" | "tokyonight" | "tokyo-night" => Self::TokyoNight,
            "nord" => Self::Nord,
            "hc" | "high" | "high-contrast" | "highcontrast" => Self::HighContrast,
            _ => Self::CatppuccinMocha,
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::CatppuccinMocha => "Mocha",
            Self::TokyoNight => "Tokyo",
            Self::Nord => "Nord",
            Self::HighContrast => "HC",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::CatppuccinMocha => "Catppuccin Mocha",
            Self::TokyoNight => "Tokyo Night",
            Self::Nord => "Nord",
            Self::HighContrast => "High Contrast",
        }
    }

    pub fn palette(self) -> Theme {
        match self {
            Self::CatppuccinMocha => Theme {
                border: Color::Rgb(88, 91, 112),          // Surface2
                border_focus: Color::Rgb(137, 180, 250),  // Blue
                accent: Color::Rgb(137, 220, 235),        // Sky
                accent_alt: Color::Rgb(203, 166, 247),    // Mauve
                text: Color::Rgb(205, 214, 244),          // Text
                subtext: Color::Rgb(166, 173, 200),       // Subtext0
                muted: Color::Rgb(127, 132, 156),         // Overlay1
                ok: Color::Rgb(166, 227, 161),            // Green
                warn: Color::Rgb(249, 226, 175),          // Yellow
                err: Color::Rgb(243, 139, 168),           // Red
                tab_active_fg: Color::Rgb(17, 17, 27),    // Crust
                tab_active_bg: Color::Rgb(137, 220, 235), // Sky
                row_select_fg: Color::Rgb(205, 214, 244),
                row_select_bg: Color::Rgb(49, 50, 68), // Surface0
                input_fg: Color::Rgb(205, 214, 244),
                input_bg: Color::Rgb(49, 50, 68),
                cursor_fg: Color::Rgb(17, 17, 27),
                cursor_bg: Color::Rgb(249, 226, 175),
            },
            Self::TokyoNight => Theme {
                border: Color::Rgb(65, 72, 104),
                border_focus: Color::Rgb(122, 162, 247),
                accent: Color::Rgb(125, 207, 255),
                accent_alt: Color::Rgb(187, 154, 247),
                text: Color::Rgb(192, 202, 245),
                subtext: Color::Rgb(169, 177, 214),
                muted: Color::Rgb(86, 95, 137),
                ok: Color::Rgb(158, 206, 106),
                warn: Color::Rgb(224, 175, 104),
                err: Color::Rgb(247, 118, 142),
                tab_active_fg: Color::Rgb(26, 27, 38),
                tab_active_bg: Color::Rgb(122, 162, 247),
                row_select_fg: Color::Rgb(192, 202, 245),
                row_select_bg: Color::Rgb(41, 46, 66),
                input_fg: Color::Rgb(192, 202, 245),
                input_bg: Color::Rgb(41, 46, 66),
                cursor_fg: Color::Rgb(26, 27, 38),
                cursor_bg: Color::Rgb(224, 175, 104),
            },
            Self::Nord => Theme {
                border: Color::Rgb(76, 86, 106),
                border_focus: Color::Rgb(136, 192, 208),
                accent: Color::Rgb(136, 192, 208),
                accent_alt: Color::Rgb(180, 142, 173),
                text: Color::Rgb(236, 239, 244),
                subtext: Color::Rgb(216, 222, 233),
                muted: Color::Rgb(129, 161, 193),
                ok: Color::Rgb(163, 190, 140),
                warn: Color::Rgb(235, 203, 139),
                err: Color::Rgb(191, 97, 106),
                tab_active_fg: Color::Rgb(46, 52, 64),
                tab_active_bg: Color::Rgb(136, 192, 208),
                row_select_fg: Color::Rgb(236, 239, 244),
                row_select_bg: Color::Rgb(59, 66, 82),
                input_fg: Color::Rgb(236, 239, 244),
                input_bg: Color::Rgb(59, 66, 82),
                cursor_fg: Color::Rgb(46, 52, 64),
                cursor_bg: Color::Rgb(235, 203, 139),
            },
            Self::HighContrast => Theme {
                border: Color::Gray,
                border_focus: Color::Cyan,
                accent: Color::Cyan,
                accent_alt: Color::Magenta,
                text: Color::White,
                subtext: Color::Gray,
                muted: Color::DarkGray,
                ok: Color::Green,
                warn: Color::Yellow,
                err: Color::Red,
                tab_active_fg: Color::Black,
                tab_active_bg: Color::Cyan,
                row_select_fg: Color::White,
                row_select_bg: Color::DarkGray,
                input_fg: Color::White,
                input_bg: Color::Blue,
                cursor_fg: Color::Black,
                cursor_bg: Color::Yellow,
            },
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub border: Color,
    pub border_focus: Color,
    pub accent: Color,
    pub accent_alt: Color,
    pub text: Color,
    pub subtext: Color,
    pub muted: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub tab_active_fg: Color,
    pub tab_active_bg: Color,
    pub row_select_fg: Color,
    pub row_select_bg: Color,
    pub input_fg: Color,
    pub input_bg: Color,
    pub cursor_fg: Color,
    pub cursor_bg: Color,
}

impl Theme {
    pub fn block<'a>(&self, title: impl Into<String>) -> Block<'a> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.border))
            .title(Span::styled(
                title.into(),
                Style::default()
                    .fg(self.accent)
                    .add_modifier(Modifier::BOLD),
            ))
    }

    pub fn modal_block<'a>(&self, title: impl Into<String>, border_color: Color) -> Block<'a> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border_color))
            .title(Span::styled(
                title.into(),
                Style::default()
                    .fg(border_color)
                    .add_modifier(Modifier::BOLD),
            ))
    }

    pub fn table_header_style(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    pub fn row_highlight_style(&self) -> Style {
        Style::default()
            .fg(self.row_select_fg)
            .bg(self.row_select_bg)
            .add_modifier(Modifier::BOLD)
    }
}
