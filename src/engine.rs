use cpui::Ui;
use rgs_core::{Analysis, CompiledRule, Rule, Selection, Target, analyze};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub struct Entry {
    pub id: u64,
    pub draft: Rule,
    pub selected: Selection,
}
impl Entry {
    pub fn new(id: u64, compiled: CompiledRule) -> Self {
        Self {
            id,
            draft: compiled.rule().clone(),
            selected: Selection::new(compiled, true),
        }
    }
    pub fn pending(&self) -> bool {
        self.selected.compiled.rule() != &self.draft
    }
    pub fn valid(&self) -> bool {
        !self.draft.enabled || (!self.pending() && self.selected.compiled.error().is_none())
    }
}

pub struct Report {
    pub rules: Vec<Selection>,
    pub preview: Result<Analysis, String>,
    pub output: Option<Result<String, String>>,
    pub edits: u64,
}
struct Task {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Option<Report>>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.cancel();
    }
}
/// A delayed request holds no input copies. Superseded jobs finish before the next snapshot starts.
#[derive(Default)]
pub struct Engine {
    task: Option<Task>,
    due: Option<Instant>,
    generate: Option<(Target, u64)>,
}
impl Engine {
    pub fn busy(&self) -> bool {
        self.due.is_some() || self.task.is_some()
    }
    pub fn generating(&self) -> bool {
        self.generate.is_some()
    }
    fn cancel(&self) {
        if let Some(job) = &self.task {
            job.stop.store(true, Ordering::Relaxed);
        }
    }
    pub fn schedule(&mut self, generate: Option<(Target, u64)>) {
        self.cancel();
        self.generate = generate;
        self.due = Some(
            Instant::now()
                + if generate.is_some() {
                    Duration::ZERO
                } else {
                    Duration::from_millis(150)
                },
        );
    }
    pub fn poll(&mut self, ui: &mut Ui, input: &str, entries: &[Entry]) -> Option<Report> {
        if let Some(task) = self.task.take() {
            if !task.handle.is_finished() {
                self.task = Some(task);
                ui.request_repaint_after(Duration::from_millis(30));
                return None;
            }
            let result = task.handle.join();
            if !task.stop.load(Ordering::Relaxed) {
                self.generate = None;
                return result.ok().flatten().or_else(|| {
                    Some(Report {
                        rules: vec![],
                        preview: Err("Analysis worker stopped".into()),
                        output: None,
                        edits: 0,
                    })
                });
            }
        }
        let due = self.due?;
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            ui.request_repaint_after(wait);
            return None;
        }
        self.due = None;
        let generate = self.generate;
        let mut rules = entries
            .iter()
            .map(|e| e.selected.clone())
            .collect::<Vec<_>>();
        let changes = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.pending())
            .map(|(i, e)| (i, e.draft.clone()))
            .collect::<Vec<_>>();
        let input = (input.len() <= rgs_core::MAX_INPUT).then(|| input.to_owned());
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let wake = ui.waker();
        let handle = std::thread::spawn(move || {
            let cancelled = || flag.load(Ordering::Relaxed);
            for (i, draft) in changes {
                if cancelled() {
                    return None;
                }
                rules[i].compiled = Arc::new(CompiledRule::update(draft, Some(&rules[i].compiled)));
            }
            let preview = match input {
                Some(input) => analyze(&input, &rules, cancelled),
                None => Err("Input exceeds 4 MiB; split it into smaller batches.".into()),
            };
            let output = generate.map(|(target, _)| match &preview {
                Ok(a) => a.render(target, cancelled),
                Err(e) => Err(e.clone()),
            });
            wake.wake();
            Some(Report {
                rules,
                preview,
                output,
                edits: generate.map_or(0, |(_, n)| n),
            })
        });
        self.task = Some(Task { stop, handle });
        ui.request_repaint_after(Duration::from_millis(30));
        None
    }
}
