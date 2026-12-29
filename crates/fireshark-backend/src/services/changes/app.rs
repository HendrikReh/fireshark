//! Which app a process belongs to.

use std::collections::HashSet;
use std::sync::LazyLock;

use super::super::entry::App;

/// macOS writes at most this much of a process name into packets.
const NAME_BYTES: usize = 16;

/// Background services by process name, from `scripts/apple_services.sh`.
static SERVICES: LazyLock<HashSet<&str>> =
    LazyLock::new(|| include_str!("apple_services.txt").lines().collect());

/// Browsers contact new servers because their users visit websites. The names
/// also match with something after them, such as "Google Chrome Canary".
const BROWSERS: [&str; 20] = [
    "brave browser",
    "chatgpt atlas",
    "chromium",
    // Loads the pages of Safari and of web views in other apps.
    "com.apple.webkit",
    "comet",
    "duckduckgo",
    "firefox",
    "google chrome",
    "librewolf",
    "microsoft edge",
    "mullvad browser",
    "opera",
    "orion",
    "plugin-container",
    "safari",
    "tor browser",
    "vivaldi",
    "waterfox",
    "arc",
    "zen",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum AppId {
    /// At least one of the recordings does not name processes.
    Everything,
    /// In lower case.
    Named(String),
    /// The background services of macOS.
    MacOs,
    Unknown,
}

impl AppId {
    /// The app and the name to show for it.
    pub fn new(app: Option<&App>) -> (Self, String) {
        let Some(app) = app else {
            return (Self::Unknown, "Unknown app".into());
        };
        if is_service(app) {
            return (Self::MacOs, "macOS".into());
        }
        let name = match app.process.path {
            Some(_) => &app.name,
            None => without_helper(&app.name),
        };
        (Self::Named(name.to_lowercase()), name.into())
    }

    pub fn is_browser(&self) -> bool {
        let Self::Named(name) = self else {
            return false;
        };
        BROWSERS.iter().any(|browser| {
            let rest = name.strip_prefix(browser);
            rest.is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric()))
        })
    }
}

/// Whether the process belongs to macOS and is neither an app nor a command that
/// a person starts.
fn is_service(app: &App) -> bool {
    let name = app.process.name.as_deref().unwrap_or(&app.name);
    if shorten(name) == "com.apple.WebKit" {
        return false;
    }
    let Some(path) = app.process.path.as_deref() else {
        return name.starts_with("com.apple.") || SERVICES.contains(shorten(name));
    };
    let path = path
        .strip_prefix("/System/Cryptexes/App")
        .or_else(|| path.strip_prefix("/System/Volumes/Preboot/Cryptexes/App"))
        .unwrap_or(path);
    !path.starts_with("/System/Applications/")
        && [
            "/System/",
            "/usr/libexec/",
            "/usr/sbin/",
            "/sbin/",
            "/Library/Apple/",
        ]
        .iter()
        .any(|folder| path.starts_with(folder))
}

fn shorten(name: &str) -> &str {
    let end = (0..=NAME_BYTES.min(name.len())).rev();
    &name[..end
        .into_iter()
        .find(|i| name.is_char_boundary(*i))
        .unwrap_or_default()]
}

/// "Google Chrome Helper" and "Google Chrome He" work for Google Chrome.
fn without_helper(name: &str) -> &str {
    if let Some((app, _)) = name.split_once(" Helper") {
        return app;
    }
    let cut = name
        .rsplit_once(' ')
        .filter(|(_, last)| name.len() == NAME_BYTES && "Helper".starts_with(last));
    cut.map_or(name, |(app, _)| app).trim_end()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fireshark_core::ProcessInfo;

    use super::*;

    fn id(name: &str, path: Option<&str>) -> (AppId, String) {
        let app = path.and_then(|p| p.split_once(".app/")?.0.rsplit('/').next());
        AppId::new(Some(&App {
            name: app.unwrap_or(name).into(),
            effective: false,
            process: Arc::new(ProcessInfo {
                record_offset: 0,
                pid: 1,
                name: Some(name.into()),
                path: path.map(Into::into),
                uuid: None,
            }),
        }))
    }

    #[test]
    fn services_of_macos_are_one_app() {
        for name in [
            "mDNSResponder",
            "apsd",
            "identityservices",
            "com.apple.geod",
        ] {
            assert_eq!(id(name, None), (AppId::MacOs, "macOS".into()), "{name}");
        }
        for path in [
            "/usr/libexec/nsurlsessiond",
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            "/System/Cryptexes/App/usr/libexec/webpushd",
        ] {
            assert_eq!(id("x", Some(path)).0, AppId::MacOs, "{path}");
        }
        for path in [
            "/System/Applications/Mail.app/Contents/MacOS/Mail",
            "/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
            "/usr/bin/curl",
            "/usr/local/sbin/apsd",
        ] {
            assert!(matches!(id("x", Some(path)).0, AppId::Named(_)), "{path}");
        }
        // A path says more than a name that a service happens to have.
        assert_ne!(id("apsd", Some("/opt/apsd")).0, AppId::MacOs);
    }

    #[test]
    fn helpers_belong_to_their_app() {
        for name in ["Google Chrome", "Google Chrome Helper", "Google Chrome He"] {
            assert_eq!(id(name, None).1, "Google Chrome", "{name}");
        }
        assert_eq!(id("Slack Helper (Re", None).1, "Slack");
        assert_eq!(id("Microsoft Teams ", None).1, "Microsoft Teams");
        // Not cut, so the last word is a part of the name.
        assert_eq!(id("Vitamin H", None).1, "Vitamin H");
        assert_eq!(id("ÄÄÄÄÄÄÄÄÄ", None).1, "ÄÄÄÄÄÄÄÄÄ");
    }

    #[test]
    fn browsers_are_known_by_full_and_shortened_names() {
        for name in [
            "Safari",
            "firefox",
            "Google Chrome Canary",
            "Google Chrome He",
            "com.apple.WebKit",
            "com.apple.WebKit.Networking",
            "Arc",
            "zen",
        ] {
            assert!(id(name, None).0.is_browser(), "{name}");
        }
        for name in [
            "Zoom",
            "zenmap",
            "Archiver",
            "Mail",
            "Operator",
            "mDNSResponder",
        ] {
            assert!(!id(name, None).0.is_browser(), "{name}");
        }
    }
}
