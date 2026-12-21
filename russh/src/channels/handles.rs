//! Which of a channel's handles the program still holds. Letting a channel go
//! ends it gracefully: the engine closes it on the program's behalf only once
//! both its reader and every writer are gone, after the messages they queued.
//! A client closes every channel let go of. A server closes only one turned
//! into a stream: a server program may drop a channel and keep writing to it
//! through its session by id, as upstream allows.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::Notify;

#[derive(Debug)]
pub(crate) struct ChannelSlots {
    maximum: usize,
    held: std::sync::atomic::AtomicUsize,
}

impl ChannelSlots {
    pub(crate) fn new(maximum: usize) -> Arc<Self> {
        Arc::new(Self { maximum, held: std::sync::atomic::AtomicUsize::new(0) })
    }

    pub(crate) fn take(self: &Arc<Self>) -> Result<ChannelSlot, crate::Error> {
        self.held.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
            (held < self.maximum).then(|| held + 1)
        }).map_err(|_| crate::Error::ChannelCapacity { maximum: self.maximum })?;
        Ok(ChannelSlot { slots: self.clone(), returned: None })
    }
}

#[derive(Debug)]
pub(crate) struct ChannelSlot {
    slots: Arc<ChannelSlots>,
    returned: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.slots.held.fetch_sub(1, Ordering::Relaxed);
        if let Some(returned) = self.returned.take() {
            let _ = returned.send(());
        }
    }
}

#[derive(Debug)]
pub(crate) struct Handles {
    reader_released: AtomicBool,
    writer_released: AtomicBool,
    streamed: AtomicBool,
    wake: Arc<Notify>,
    slot: std::sync::Mutex<Option<ChannelSlot>>,
    pub(crate) lifecycle: std::sync::OnceLock<std::sync::Weak<dyn crate::client::ChannelLifecycle>>,
    pub(crate) refusal_delivered: AtomicBool,
    retained: std::sync::OnceLock<Arc<dyn std::fmt::Debug + Send + Sync>>,
}

impl Handles {
    /// The engine's view of a new channel, its reader's hold and the hold its
    /// write half shares with every writer made from it.
    pub(crate) fn new(wake: Arc<Notify>) -> (Arc<Self>, ReaderHold, Arc<WriterHold>) {
        let handles = Arc::new(Self {
            reader_released: AtomicBool::new(false),
            writer_released: AtomicBool::new(false),
            streamed: AtomicBool::new(false),
            wake,
            slot: std::sync::Mutex::new(None),
            lifecycle: std::sync::OnceLock::new(),
            refusal_delivered: AtomicBool::new(false),
            retained: std::sync::OnceLock::new(),
        });
        (
            handles.clone(),
            ReaderHold(handles.clone()),
            Arc::new(WriterHold(handles)),
        )
    }

    pub(crate) fn retain_slot(&self, slot: Option<ChannelSlot>) {
        if let Some(slot) = slot {
            let mut held = self.slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(held.is_none(), "one slot belongs to a native channel");
            *held = Some(slot);
        }
    }

    // Other senders can keep a never-dequeued OPEN alive after session loss.
    pub(crate) fn release_unconfirmed_slot(&self) {
        self.slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
    }

    pub(crate) fn recipient(&self) -> Option<Arc<dyn crate::client::ChannelLifecycle>> {
        self.lifecycle.get()?.upgrade()
    }

    /// Attach an external owner once; every native and application hold shares it.
    pub(crate) fn retain(&self, owner: Arc<dyn std::fmt::Debug + Send + Sync>) {
        assert!(self.retained.set(owner).is_ok(), "a channel owner is fixed once");
    }

    /// Whether the program let both directions go. A hold is released after
    /// everything its owner queued, so the engine sees those messages too.
    pub(crate) fn released(&self) -> bool {
        self.reader_released.load(Ordering::Acquire)
            && self.writer_released.load(Ordering::Acquire)
    }

    /// Whether the channel was turned into a stream, whose letting go closes
    /// it on a server too.
    pub(crate) fn streamed(&self) -> bool {
        self.streamed.load(Ordering::Acquire)
    }

    fn release(&self, side: &AtomicBool) {
        side.store(true, Ordering::Release);
        self.wake.notify_one();
    }
}

/// Held by a channel's read half.
#[derive(Debug)]
pub(crate) struct ReaderHold(Arc<Handles>);

impl ReaderHold {
    pub(super) fn slot_return(&self) -> Option<tokio::sync::oneshot::Receiver<()>> {
        let mut held = self.0.slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = held.as_mut()?;
        if slot.returned.is_some() {
            return None;
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        slot.returned = Some(sender);
        Some(receiver)
    }
}

impl Drop for ReaderHold {
    fn drop(&mut self) {
        self.0.release(&self.0.reader_released);
    }
}

/// Shared by a channel's write half and every writer made from it.
#[derive(Debug)]
pub(crate) struct WriterHold(pub(crate) Arc<Handles>);

impl WriterHold {
    pub(crate) fn mark_streamed(&self) {
        self.0.streamed.store(true, Ordering::Release);
    }
}

impl Drop for WriterHold {
    fn drop(&mut self) {
        self.0.release(&self.0.writer_released);
    }
}
