//! The StolasEDR logo: Stolas the owl and the wordmark, printed in neon green
//! when the CLI starts in a terminal. All variants are kept here so the
//! default can be swapped by changing [`DEFAULT_OWL`]; `stolasedr logo`
//! previews them.

use console::{measure_text_width, style, Term};
use stolasedr_core::VERSION;

pub type Art = &'static [&'static str];

/// Compact front-facing owl with ear tufts and a feathered chest. Default.
pub const SENTINEL: Art = &[
    r"   /\_____/\",
    r"  / .-. .-. \",
    r" | ( @ | @ ) |",
    r"  \ '-'v'-' /",
    r"  /`-.___.-'\",
    r" |  |/\/\/|  |",
    r"  \ |\/\/\| /",
    r"   '-.___.-'",
    r"     ^^ ^^",
];

/// Stolas as the crowned prince of the goetia.
pub const CROWNED: Art = &[
    r"     ^ ^ ^ ^ ^",
    r"     |\/\_/\/|",
    r"     \_______/",
    r"   /\ .-. .-. /\",
    r"  /  ( @ | @ )  \",
    r"  \   '-'v'-'   /",
    r"   \  \\\|///  /",
    r"    '-._\|/_.-'",
    r"        ^ ^",
];

/// Minimal owl with a visor, four rows: fits next to the wordmark anywhere.
pub const SIGIL: Art = &[r" /\___/\", r" \[@|@]/", r"  \ v /", r"   \_/"];

/// Owl with spread wings, for splash screens and the installer.
pub const NIGHT_FLIGHT: Art = &[
    r" __                         __",
    r" \ `-._     /\___/\     _.-' /",
    r"  \    `-. / .-.-. \ .-'    /",
    r"   `-.    | ( @|@ ) |    .-'",
    r"      `-. |  '-v-'  | .-'",
    r"         `\ /|||||\ /'",
    r"            \|||||/",
    r"             '^ ^'",
];

pub const VARIANTS: [(&str, Art); 4] = [
    ("sentinel", SENTINEL),
    ("crowned", CROWNED),
    ("sigil", SIGIL),
    ("night-flight", NIGHT_FLIGHT),
];

pub const DEFAULT_OWL: Art = SENTINEL;

/// Four-row letters of the wordmark. Every row of a glyph has the same width.
fn glyph(c: char) -> [&'static str; 4] {
    match c {
        'S' => [r" ___ ", r"/ __|", r"\__ \", r"|___/"],
        'T' => [r" _____ ", r"|_   _|", r"  | |  ", r"  |_|  "],
        'O' => [r"  ___  ", r" / _ \ ", r"| (_) |", r" \___/ "],
        'L' => [r" _    ", r"| |   ", r"| |__ ", r"|____|"],
        'A' => [r"   _   ", r"  /_\  ", r" / _ \ ", r"/_/ \_\"],
        'E' => [r" ___ ", r"| __|", r"| _| ", r"|___|"],
        'D' => [r" ___  ", r"|   \ ", r"| |) |", r"|___/ "],
        'R' => [r" ___ ", r"| _ \", r"|   /", r"|_|_\"],
        _ => ["  ", "  ", "  ", "  "],
    }
}

/// Renders `text` (letters of "STOLAS EDR" and spaces) in the wordmark font.
pub fn wordmark(text: &str) -> [String; 4] {
    let mut rows: [String; 4] = Default::default();
    let mut previous_letter = false;
    for c in text.chars() {
        let letter = c != ' ';
        for (row, part) in rows.iter_mut().zip(glyph(c)) {
            if letter && previous_letter {
                row.push(' ');
            }
            row.push_str(part);
        }
        previous_letter = letter;
    }
    rows
}

fn width(art: &[&str]) -> usize {
    art.iter().map(|l| measure_text_width(l)).max().unwrap_or(0)
}

/// Owl body in green, eyes glowing.
fn paint_owl(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '@' => style(c).color256(46).bold().to_string(),
            ' ' => " ".to_owned(),
            _ => style(c).color256(34).to_string(),
        })
        .collect()
}

fn paint_text(line: &str) -> String {
    style(line).color256(46).bold().to_string()
}

/// Lines of the full logo: the owl with the wordmark beside it when `columns`
/// allows, otherwise stacked. `None` when the terminal is too narrow.
pub fn render(owl: Art, columns: usize) -> Option<Vec<String>> {
    let mark = wordmark("STOLAS EDR");
    let mark_width = mark.iter().map(|l| l.len()).max().unwrap_or(0);
    let tagline = format!("EDR for Linux servers · v{VERSION} (alpha)");
    let studio = "by HadesHound";
    let owl_width = width(owl);
    let gap = 3;

    let mut out = Vec::new();
    if owl_width + gap + mark_width <= columns {
        // Wordmark centred against the owl, tagline below it.
        let block = mark.len() + 2;
        let top = owl.len().saturating_sub(block) / 2;
        let height = owl.len().max(top + block);
        for i in 0..height {
            let left = owl.get(i).copied().unwrap_or("");
            let pad = " ".repeat(owl_width - measure_text_width(left) + gap);
            let right = match i.checked_sub(top) {
                Some(j) if j < mark.len() => paint_text(&mark[j]),
                Some(j) if j == mark.len() + 1 => style(&tagline).color256(34).to_string(),
                _ => String::new(),
            };
            out.push(
                format!("{}{pad}{right}", paint_owl(left))
                    .trim_end()
                    .to_owned(),
            );
        }
        out.push(format!(
            "{}{}",
            " ".repeat(owl_width + gap),
            style(studio).dim()
        ));
    } else if mark_width <= columns {
        let indent = " ".repeat((mark_width.saturating_sub(owl_width)) / 2);
        out.extend(owl.iter().map(|l| format!("{indent}{}", paint_owl(l))));
        out.push(String::new());
        out.extend(mark.iter().map(|l| paint_text(l)));
        out.push(style(&tagline).color256(34).to_string());
        out.push(style(studio).dim().to_string());
    } else {
        return None;
    }
    Some(out)
}

/// Prints the default logo when stdout is a terminal wide enough for it.
/// Returns false when nothing was printed.
pub fn print_banner() -> bool {
    let term = Term::stdout();
    if !term.is_term() {
        return false;
    }
    let columns = term.size_checked().map_or(0, |(_, cols)| cols as usize);
    match render(DEFAULT_OWL, columns) {
        Some(lines) => {
            for line in lines {
                println!("{line}");
            }
            true
        }
        None => false,
    }
}

/// `stolasedr logo [variant]`: shows one or all variants regardless of the
/// terminal, for choosing the default.
pub fn preview(variant: Option<&str>) -> Result<(), String> {
    let chosen: Vec<_> = match variant {
        None => VARIANTS.to_vec(),
        Some(name) => {
            let found: Vec<_> = VARIANTS
                .iter()
                .filter(|(n, _)| *n == name)
                .copied()
                .collect();
            if found.is_empty() {
                let names: Vec<_> = VARIANTS.iter().map(|(n, _)| *n).collect();
                return Err(format!(
                    "unknown variant; choose one of: {}",
                    names.join(", ")
                ));
            }
            found
        }
    };
    for (name, art) in chosen {
        println!("{}", style(format!("── {name} ──")).dim());
        for line in render(art, usize::MAX).unwrap_or_default() {
            println!("{line}");
        }
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordmark_rows_have_equal_width() {
        let rows = wordmark("STOLAS EDR");
        let w = rows[0].len();
        assert!(rows.iter().all(|r| r.len() == w));
        assert!(w <= 64, "wordmark is {w} columns");
    }

    #[test]
    fn glyph_rows_have_equal_width() {
        for c in "STOLAEDR ".chars() {
            let g = glyph(c);
            assert!(g.iter().all(|r| r.len() == g[0].len()), "glyph {c}");
        }
    }

    #[test]
    fn default_logo_fits_80_columns() {
        let lines = render(DEFAULT_OWL, 80).unwrap();
        assert!(lines.iter().all(|l| measure_text_width(l) <= 80));
    }

    #[test]
    fn narrow_terminal_gets_no_logo() {
        assert!(render(DEFAULT_OWL, 40).is_none());
    }
}
