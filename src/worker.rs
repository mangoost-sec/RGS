use crate::session::ActiveRule;
use eframe::egui;
use rgs_core::{Analysis, CompiledRule, Selection, Target, analyze};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc,
};

pub struct Job {
    pub source: u64,
    pub edits: u64,
    pub input: String,
    pub rules: Vec<ActiveRule>,
    pub generate: Option<Target>,
}
pub struct Report {
    pub source: u64,
    pub edits: u64,
    pub rules: Vec<Selection>,
    pub analysis: Result<Analysis, String>,
    pub output: Option<Result<String, String>>,
}
impl Job {
    fn run(self, cancelled: impl Fn() -> bool) -> Option<Report> {
        let mut rules = Vec::with_capacity(self.rules.len());
        for entry in self.rules {
            if cancelled() {
                return None;
            }
            let compiled = if entry.compiled.rule() == &entry.rule {
                entry.compiled
            } else {
                Arc::new(CompiledRule::update(entry.rule, Some(&entry.compiled)))
            };
            rules.push(Selection {
                compiled,
                checked: entry.checked,
            });
        }
        let analysis = analyze(&self.input, &rules, &cancelled);
        let output = self.generate.map(|target| match &analysis {
            Ok(a) => a.render(target, &cancelled),
            Err(e) => Err(e.clone()),
        });
        Some(Report {
            source: self.source,
            edits: self.edits,
            rules,
            analysis,
            output,
        })
    }
}

/// One running job and one replaceable pending job. Never wait for work on the UI thread.
pub struct Worker {
    revision: Arc<AtomicU64>,
    send: mpsc::SyncSender<Job>,
    receive: mpsc::Receiver<Report>,
    pending: Option<Job>,
    pub busy: bool,
}
impl Worker {
    pub fn new(ctx: egui::Context) -> Self {
        let (send, jobs) = mpsc::sync_channel::<Job>(0);
        let (results, receive) = mpsc::sync_channel(1);
        let revision = Arc::new(AtomicU64::new(0));
        let latest = revision.clone();
        std::thread::spawn(move || {
            while let Ok(job) = jobs.recv() {
                let source = job.source;
                let cancelled = || latest.load(Ordering::Relaxed) != source;
                if let Some(report) = job.run(cancelled)
                    && !cancelled()
                {
                    if results.send(report).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            }
        });
        Self {
            revision,
            send,
            receive,
            pending: None,
            busy: false,
        }
    }
    pub fn invalidate(&mut self, source: u64) {
        self.revision.store(source, Ordering::Relaxed);
        self.pending = None;
        self.busy = false;
    }
    pub fn submit(&mut self, job: Job) {
        self.pending = Some(job);
        self.busy = true;
    }
    pub fn poll(&mut self) -> Result<Option<Report>, String> {
        if let Some(job) = self.pending.take() {
            match self.send.try_send(job) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(job)) => self.pending = Some(job),
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err("Analysis worker stopped".into());
                }
            }
        }
        match self.receive.try_recv() {
            Ok(report) => Ok(Some(report)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err("Analysis worker stopped".into()),
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.invalidate(u64::MAX)
    }
}
