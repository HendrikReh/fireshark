//! Search a comparison without reading either recording again.

use serde::Serialize;

use super::{Change, ChangeKind, ChangeList, ChangesQuery, MAX_CHANGES, Recording, compare};

pub(super) fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_lowercase).collect()
}

impl Change {
    fn title(&self) -> &'static str {
        match self.kind {
            ChangeKind::NewServer => "New server",
            ChangeKind::ServerFails if self.after.unresolved > 0 => "Failed and unresolved",
            ChangeKind::ServerFails => "No longer works",
            ChangeKind::SendsMore => "Sends much more",
            ChangeKind::Unencrypted => "Unencrypted",
        }
    }

    pub(super) fn matches(&self, words: &[String]) -> bool {
        if words.is_empty() {
            return true;
        }
        let fields = [self.summary.as_str(), self.title()]
            .into_iter()
            .chain(self.app.as_deref())
            .chain(self.server.as_deref())
            .chain(self.names.iter().chain(&self.processes).map(String::as_str));
        // A word cannot cross the separator, but different words can match
        // different fields. Fold each field only once per search.
        let mut text = String::new();
        for field in fields {
            text.push(' ');
            text.push_str(field);
        }
        let folded = text.to_lowercase();
        words.iter().all(|word| folded.contains(word))
    }
}

/// Retains the ordered results, without keeping the two recordings alive.
pub struct ChangeSearch(Vec<Change>);

#[derive(Serialize)]
pub struct ChangePage<'a> {
    pub total_matches: usize,
    /// Positions in the unfiltered comparison so selection survives a search.
    pub positions: Vec<usize>,
    pub changes: Vec<&'a Change>,
}

impl ChangeSearch {
    /// The initial reply includes recording facts and the first unfiltered page.
    pub fn open(before: &Recording, after: &Recording, limit: usize) -> (ChangeList, Self) {
        let mut list = compare(before, after, &ChangesQuery::default());
        let all = Self(std::mem::take(&mut list.changes));
        list.changes = all
            .0
            .iter()
            .take(limit.clamp(1, MAX_CHANGES))
            .cloned()
            .collect();
        (list, all)
    }

    pub fn page(&self, text: &str, offset: usize, limit: usize) -> ChangePage<'_> {
        let words = words(text);
        let limit = limit.clamp(1, MAX_CHANGES);
        if words.is_empty() {
            let start = offset.min(self.0.len());
            let end = (start + limit).min(self.0.len());
            return ChangePage {
                total_matches: self.0.len(),
                positions: (start..end).collect(),
                changes: self.0[start..end].iter().collect(),
            };
        }
        let mut positions = Vec::new();
        let mut changes = Vec::new();
        let mut total_matches = 0;
        for (position, change) in self.0.iter().enumerate() {
            if change.matches(&words) {
                if total_matches >= offset && changes.len() < limit {
                    positions.push(position);
                    changes.push(change);
                }
                total_matches += 1;
            }
        }
        ChangePage {
            total_matches,
            positions,
            changes,
        }
    }
}
