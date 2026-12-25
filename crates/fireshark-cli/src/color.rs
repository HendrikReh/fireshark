use std::borrow::Cow;

use colored::{Color, ColoredString, Colorize};

/// Make text from a capture safe to print. Characters that a terminal would
/// act on, including those that reorder text, become escapes such as `\u{1b}`.
///
/// JSON output must not use this: it carries the original value.
pub fn terminal_text(value: &str) -> Cow<'_, str> {
    escape(value, |_| false)
}

/// Like [`terminal_text`] for several lines: line breaks and tabs stay.
pub fn terminal_lines(value: &str) -> Cow<'_, str> {
    escape(value, |c| matches!(c, '\n' | '\t'))
}

fn escape(value: &str, keep: fn(char) -> bool) -> Cow<'_, str> {
    // Unicode calls the second group Bidi_Control.
    let acts = |c: char| {
        !keep(c)
            && (c.is_control()
                || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    };
    if !value.contains(acts) {
        return value.into();
    }
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        if acts(c) {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped.into()
}

/// Return the ANSI color for a protocol name.
pub fn protocol_color(protocol: &str) -> Color {
    if protocol.eq_ignore_ascii_case("tcp") {
        Color::Green
    } else if protocol.eq_ignore_ascii_case("udp") {
        Color::Blue
    } else if protocol.eq_ignore_ascii_case("arp") {
        Color::Yellow
    } else if protocol.eq_ignore_ascii_case("icmp") {
        Color::Cyan
    } else if protocol.eq_ignore_ascii_case("dns") {
        Color::Magenta
    } else if protocol.eq_ignore_ascii_case("tls") || protocol.eq_ignore_ascii_case("quic") {
        Color::BrightGreen
    } else if protocol.eq_ignore_ascii_case("http") {
        Color::BrightCyan
    } else if protocol.eq_ignore_ascii_case("ipv4")
        || protocol.eq_ignore_ascii_case("ipv6")
        || protocol.eq_ignore_ascii_case("ethernet")
        || protocol == "802.11"
        || protocol == "SLL"
    {
        Color::White
    } else {
        Color::Red
    }
}

/// Colorize an entire summary line based on the protocol name. The line holds
/// packet text, so it is made safe for the terminal first.
///
/// Color map (Wireshark-inspired):
/// - TCP → green
/// - UDP → blue
/// - ARP → yellow
/// - ICMP → cyan
/// - Ethernet/802.11/SLL/IPv4/IPv6 → white
/// - Unknown/other → red
pub fn colorize(protocol: &str, line: &str) -> ColoredString {
    terminal_text(line).color(protocol_color(protocol))
}

#[cfg(test)]
mod tests {
    use colored::Color;

    use super::*;

    #[test]
    fn terminal_text_escapes_only_what_a_terminal_acts_on() {
        let printable = "caf\u{e9} \u{65e5}\u{672c} \\ \"x\" \u{1f525}";
        assert!(matches!(terminal_text(printable), Cow::Borrowed(text) if text == printable));
        assert_eq!(
            terminal_text("a\x1b[31m\x07\r\n\t\x7f\u{9b}\u{202e}\u{2066}\u{200f}z"),
            r"a\u{1b}[31m\u{7}\r\n\t\u{7f}\u{9b}\u{202e}\u{2066}\u{200f}z"
        );
        assert_eq!(terminal_lines("a\tb\r\nc\x1b"), "a\tb\\r\nc\\u{1b}");
    }

    #[test]
    fn tcp_lines_are_green() {
        let cs = colorize("TCP", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Green));
    }

    #[test]
    fn udp_lines_are_blue() {
        let cs = colorize("UDP", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Blue));
    }

    #[test]
    fn arp_lines_are_yellow() {
        let cs = colorize("ARP", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Yellow));
    }

    #[test]
    fn icmp_lines_are_cyan() {
        let cs = colorize("ICMP", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Cyan));
    }

    #[test]
    fn ipv4_lines_are_white() {
        let cs = colorize("IPv4", "test line");
        assert_eq!(cs.fgcolor, Some(Color::White));
    }

    #[test]
    fn unknown_protocol_is_red() {
        let cs = colorize("Unknown", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Red));
    }

    #[test]
    fn colorize_is_case_insensitive() {
        let lower = colorize("tcp", "line");
        let upper = colorize("TCP", "line");
        assert_eq!(lower, upper);
    }

    #[test]
    fn ethernet_is_white() {
        let cs = colorize("Ethernet", "test");
        assert_eq!(cs.fgcolor, Some(Color::White));
    }

    #[test]
    fn dns_is_magenta() {
        let cs = colorize("DNS", "test line");
        assert_eq!(cs.fgcolor, Some(Color::Magenta));
    }

    #[test]
    fn protocol_color_returns_correct_colors() {
        assert_eq!(protocol_color("TCP"), Color::Green);
        assert_eq!(protocol_color("UDP"), Color::Blue);
        assert_eq!(protocol_color("DNS"), Color::Magenta);
        assert_eq!(protocol_color("Ethernet"), Color::White);
        assert_eq!(protocol_color("Unknown"), Color::Red);
    }
}
