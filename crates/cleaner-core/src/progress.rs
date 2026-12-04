use std::sync::Mutex;

use crate::model::ScanEvent;

/// Channel-agnostic sink for streaming scan progress and discoveries.
/// Implemented by Tauri IPC `Channel<ScanEvent>` adapters, CLI progress bars, and tests.
pub trait ScanProgressSink: Send + Sync {
    fn on_event(&self, event: ScanEvent);
}

/// No-op progress sink used when callers only care about the final `ScanReport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSink;

impl ScanProgressSink for NoopSink {
    fn on_event(&self, _event: ScanEvent) {}
}

/// Closure-backed progress sink.
pub struct CallbackSink<F>
where
    F: Fn(ScanEvent) + Send + Sync,
{
    callback: F,
}

impl<F> CallbackSink<F>
where
    F: Fn(ScanEvent) + Send + Sync,
{
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> ScanProgressSink for CallbackSink<F>
where
    F: Fn(ScanEvent) + Send + Sync,
{
    fn on_event(&self, event: ScanEvent) {
        (self.callback)(event);
    }
}

/// In-memory collecting sink useful for tests and batch inspection.
#[derive(Debug, Default)]
pub struct CollectingSink {
    events: Mutex<Vec<ScanEvent>>,
}

impl CollectingSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<ScanEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl ScanProgressSink for CollectingSink {
    fn on_event(&self, event: ScanEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}
