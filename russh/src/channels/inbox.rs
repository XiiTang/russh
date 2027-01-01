//! Client receive queues are bounded by the advertised SSH byte window.
//! The connection reader must never await an application channel receiver.
//! A reader that stops reading ends only the inbound direction: data that
//! reaches nobody still counts as consumed, so the peer's window keeps moving.
mod records;

use crate::ChannelMsg;
use records::Records;
use std::{
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};
use tokio::sync::Notify;

#[derive(Debug)]
struct State {
    queue: Records,
    controls: usize,
    adjustments: usize,
    consumed: u32,
    closed: bool,
    reader_closed: bool,
    overflowed: bool,
    overflow_reported: bool,
    waker: Option<Waker>,
}
#[derive(Debug)]
pub(crate) struct Inbox {
    state: Mutex<State>,
    wake_session: Arc<Notify>,
    control_limit: usize,
}
impl Inbox {
    #[track_caller]
    fn state(&self) -> MutexGuard<'_, State> {
        let state = self.state.lock();
        if let Err(error) = &state {
            assert!(
                state.is_ok(),
                "called `Result::unwrap()` on an `Err` value: {error:?}"
            );
        }
        state.unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn new(wake_session: Arc<Notify>, control_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                queue: Records::default(),
                controls: 0,
                adjustments: 0,
                consumed: 0,
                closed: false,
                reader_closed: false,
                overflowed: false,
                overflow_reported: false,
                waker: None,
            }),
            wake_session,
            control_limit: control_limit.max(128),
        })
    }
    pub(crate) fn send(
        &self,
        message: ChannelMsg,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<ChannelMsg>> {
        let mut state = self.state();
        // What the inbox refuses reaches nobody and still counts as consumed:
        // an overflowed channel stays registered until the engine closes it.
        if state.reader_closed || state.overflowed || state.closed {
            state.consumed += bytes(&message);
            return Err(tokio::sync::mpsc::error::SendError(message));
        }
        if bytes(&message) == 0 {
            // Empty data carries no useful stream content and consumes no SSH credit.
            if matches!(
                message,
                ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. }
            ) {
                return Ok(());
            }
            // Writer credit has already increased and waiting writers have been woken.
            // Keep the old best-effort bound without spending required slots.
            if matches!(message, ChannelMsg::WindowAdjusted { .. }) {
                if state.adjustments + state.controls >= self.control_limit {
                    return Err(tokio::sync::mpsc::error::SendError(message));
                }
                state.adjustments += 1;
            } else if state.controls == self.control_limit {
                state.overflowed = true;
                self.wake_session.notify_one();
                if let Some(waker) = state.waker.take() {
                    waker.wake();
                }
                return Err(tokio::sync::mpsc::error::SendError(message));
            } else {
                state.controls += 1;
            }
        }
        state.queue.push(message);
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
        Ok(())
    }
    pub(crate) fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Option<ChannelMsg>> {
        let mut state = self.state();
        if let Some(message) = state.queue.pop() {
            let size = bytes(&message);
            if matches!(message, ChannelMsg::WindowAdjusted { .. }) {
                state.adjustments -= 1;
            } else if size == 0 {
                state.controls -= 1;
            } else {
                state.consumed += size;
                self.wake_session.notify_one();
            }
            return Poll::Ready(Some(message));
        }
        if state.overflowed && !state.overflow_reported {
            state.overflow_reported = true;
            return Poll::Ready(Some(ChannelMsg::InboxOverflow(crate::ChannelInboxOverflow {
                maximum: self.control_limit,
            })));
        }
        if state.closed || state.reader_closed || state.overflowed {
            return Poll::Ready(None);
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
    pub(crate) fn take_consumed(&self) -> u32 {
        std::mem::take(&mut self.state().consumed)
    }
    /// Whether the peer queued more controls than the reader takes; the
    /// engine then closes the channel.
    pub(crate) fn overflowed(&self) -> bool {
        self.state().overflowed
    }
    /// Ends inbound delivery: what is queued and what arrives later counts as
    /// consumed.
    pub(crate) fn close_reader(&self) {
        let mut state = self.state();
        state.reader_closed = true;
        let discarded = std::mem::take(&mut state.queue);
        state.consumed += discarded.payload;
        state.controls = 0;
        state.adjustments = 0;
        drop(state);
        self.wake_session.notify_one();
        drop(discarded);
    }
    pub(crate) fn close_sender(&self) {
        let mut state = self.state();
        state.closed = true;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }
}
fn bytes(message: &ChannelMsg) -> u32 {
    match message {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len() as u32,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::task::Wake;

    #[test]
    fn unread_credit_cannot_displace_exit_status_eof_or_close() {
        let inbox = Inbox::new(Arc::new(Notify::new()), 1);
        let mut cx = Context::from_waker(Waker::noop());
        inbox.send(ChannelMsg::Data { data: vec![42].into() }).unwrap();
        for new_size in 1..=128 {
            inbox.send(ChannelMsg::WindowAdjusted { new_size }).unwrap();
        }
        assert!(inbox.send(ChannelMsg::WindowAdjusted { new_size: 129 }).is_err());
        inbox.send(ChannelMsg::ExitStatus { exit_status: 7 }).unwrap();
        inbox.send(ChannelMsg::Eof).unwrap();
        inbox.send(ChannelMsg::Close).unwrap();
        assert!(!inbox.overflowed());
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::Data { .. }))));
        for expected in 1..=128 {
            assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::WindowAdjusted { new_size })) if new_size == expected));
        }
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::ExitStatus { exit_status: 7 }))));
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::Eof))));
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::Close))));
    }

    #[test]
    fn required_control_overflow_reports_the_typed_tail_once() {
        let inbox = Inbox::new(Arc::new(Notify::new()), 1);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..128 { assert!(inbox.send(ChannelMsg::Success).is_ok()); }
        // Upstream's optional notification refusal keeps all credit/callback
        // behavior and does not end the native channel.
        assert!(inbox.send(ChannelMsg::WindowAdjusted { new_size: 42 }).is_err());
        assert!(!inbox.overflowed());
        assert!(inbox.send(ChannelMsg::Failure).is_err());
        inbox.close_sender();
        assert!(inbox.send(ChannelMsg::Close).is_err());
        for _ in 0..128 { assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::Success)))); }
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(Some(ChannelMsg::InboxOverflow(crate::ChannelInboxOverflow { maximum: 128 })))));
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(None)));
        assert!(matches!(inbox.poll_recv(&mut cx), Poll::Ready(None)));
    }

    struct PanickingWake;

    impl Wake for PanickingWake {
        fn wake(self: Arc<Self>) {
            // Inject a caller's panic while send holds the inbox lock.
            resume_unwind(Box::new("reader waker panicked"));
        }
    }

    #[test]
    fn every_inbox_operation_preserves_the_poisoned_lock_panic() {
        // The raw-packet fixture temporarily captures every process-wide panic.
        // Keep these deliberate panics out of its observation window.
        let _panic_hook_guard = crate::tests::raw_no_crypto::PANIC_HOOK_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inbox = Inbox::new(Arc::new(Notify::new()), 128);
        let waker = Waker::from(Arc::new(PanickingWake));
        let mut cx = Context::from_waker(&waker);
        assert!(inbox.poll_recv(&mut cx).is_pending());
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = inbox.send(ChannelMsg::Data {
                    data: bytes::Bytes::from_static(b"queued"),
                });
            }))
            .is_err()
        );
        assert!(inbox.state.is_poisoned());

        let operations: [fn(&Inbox); 6] = [
            |inbox| {
                let _ = inbox.send(ChannelMsg::Eof);
            },
            |inbox| {
                let mut cx = Context::from_waker(Waker::noop());
                let _ = inbox.poll_recv(&mut cx);
            },
            |inbox| {
                let _ = inbox.take_consumed();
            },
            |inbox| {
                let _ = inbox.overflowed();
            },
            Inbox::close_reader,
            Inbox::close_sender,
        ];
        for operation in operations {
            let result = catch_unwind(AssertUnwindSafe(|| operation(&inbox)));
            assert!(result.is_err(), "an operation recovered a poisoned inbox");
            if let Err(payload) = result {
                assert_eq!(
                    payload.downcast_ref::<String>().map(String::as_str),
                    Some("called `Result::unwrap()` on an `Err` value: PoisonError { .. }")
                );
            }
        }

        // Inspect the complete unconsumed record only after all operations refused the lock.
        let mut state = inbox
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.queue.payload, 6);
        assert!(matches!(state.queue.pop(), Some(ChannelMsg::Data { data }) if data.as_ref() == b"queued"));
        assert!(state.queue.pop().is_none());
        assert_eq!(state.controls, 0);
        assert_eq!(state.consumed, 0);
        assert!(!state.closed);
        assert!(!state.reader_closed);
        assert!(!state.overflowed);
    }
}
