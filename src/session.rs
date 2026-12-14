use rgs_core::{CompiledRule, Rule, Target};
use std::sync::Arc;

/// The editor can temporarily differ from its last immutable, validated snapshot.
#[derive(Clone)]
pub struct ActiveRule {
    pub rule: Rule,
    pub checked: bool,
    pub compiled: Arc<CompiledRule>,
}
impl ActiveRule {
    pub fn new(compiled: CompiledRule) -> Self {
        Self {
            rule: compiled.rule().clone(),
            compiled: Arc::new(compiled),
            checked: true,
        }
    }
    pub fn test(&self, sample: &str) -> Result<bool, &str> {
        if self.rule.pattern != self.compiled.rule().pattern {
            return Err("Checking regex…");
        }
        self.compiled.test(sample)
    }
}

#[derive(Default)]
pub struct Session {
    pub source: u64,
    pub edits: u64,
    pub generated: Option<(u64, Target)>,
    pub failed: bool,
}
impl Session {
    pub fn stale(&self) -> bool {
        self.failed
            || self
                .generated
                .is_some_and(|(source, _)| source != self.source)
    }
    pub fn accepts(&self, source: u64, edits: u64) -> bool {
        source == self.source && edits == self.edits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edits_and_source_changes_invalidate_inflight_generation() {
        let mut s = Session {
            generated: Some((0, Target::MaxPatrol)),
            ..Default::default()
        };
        assert!(!s.stale());
        s.edits += 1;
        assert!(!s.accepts(0, 0));
        assert!(!s.stale());
        s.source += 1;
        assert!(s.stale());
        assert!(!s.accepts(0, 1));
        s.generated = Some((1, Target::Kuma));
        s.failed = true;
        assert!(s.stale());
    }
}
/// Page the editor only, never the predicate. Keep UTF-8 boundaries and permit
/// edits to change the current page length without moving its trailing text.
#[derive(Default)]
pub struct OutputPages {
    starts: Vec<usize>,
    page: usize,
    revision: u64,
}
impl OutputPages {
    const PAGE: usize = 32 * 1024;
    pub fn reset(&mut self, text: &str) {
        self.revision += 1;
        self.starts.clear();
        self.page = 0;
        if text.len() <= 128 * 1024 {
            return;
        }
        let mut start = 0;
        while start < text.len() {
            self.starts.push(start);
            let end = text.floor_char_boundary((start + Self::PAGE).min(text.len()));
            // Prefer a line break for KUMA, but bound even a single PDQL line.
            start = if end == text.len() {
                end
            } else {
                text[start..end]
                    .rfind('\n')
                    .filter(|&i| i > Self::PAGE / 2)
                    .map_or(end, |i| start + i + 1)
            };
        }
    }
    pub fn show(
        &mut self,
        ui: &mut eframe::egui::Ui,
        text: &mut String,
        editor: impl FnOnce(&mut eframe::egui::Ui, &mut String) -> bool,
    ) -> bool {
        if self.starts.is_empty() {
            return ui.push_id(self.revision, |ui| editor(ui, text)).inner;
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.page > 0, eframe::egui::Button::new("Previous"))
                .clicked()
            {
                self.page -= 1;
            }
            ui.label(format!("{}/{}", self.page + 1, self.starts.len()));
            if ui
                .add_enabled(
                    self.page + 1 < self.starts.len(),
                    eframe::egui::Button::new("Next"),
                )
                .clicked()
            {
                self.page += 1;
            }
            ui.weak("Copy button copies all pages");
        });
        let range = self.starts[self.page]
            ..self
                .starts
                .get(self.page + 1)
                .copied()
                .unwrap_or(text.len());
        let mut part = text[range.clone()].to_owned();
        if !ui
            .push_id((self.revision, self.page), |ui| editor(ui, &mut part))
            .inner
        {
            return false;
        }
        for start in &mut self.starts[self.page + 1..] {
            *start = *start - range.len() + part.len();
        }
        text.replace_range(range, &part);
        true
    }
}
#[cfg(test)]
mod page_tests {
    use super::*;
    #[test]
    fn edits_preserve_unicode_boundaries_and_following_pages() {
        let mut text = "я😀x".repeat(30000);
        let mut pages = OutputPages::default();
        pages.reset(&text);
        assert!(pages.starts.len() > 2);
        let end = pages.starts[1];
        let tail = text[end..].to_owned();
        let ctx = eframe::egui::Context::default();
        let _ = ctx.run_ui(Default::default(), |ui| {
            pages.show(ui, &mut text, |_, part| {
                *part = "new".into();
                true
            });
        });
        assert_eq!(&text[pages.starts[1]..], tail);
        assert_eq!(text, format!("new{tail}"));
    }
}
