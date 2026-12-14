use super::*;
use std::sync::Mutex;

#[derive(Default)]
struct Receipt {
    refusal: Mutex<Option<crate::RemoteChannelOpenFailureInfo>>,
    grant: Mutex<Option<ChannelId>>,
    closes: Mutex<Vec<Surrender>>,
}

impl ChannelLifecycle for Receipt {
    fn refused(self: Arc<Self>, failure: crate::RemoteChannelOpenFailureInfo) {
        assert!(self.refusal.lock().unwrap().replace(failure).is_none());
    }

    fn granted(&self, id: ChannelId) {
        assert!(self.grant.lock().unwrap().replace(id).is_none());
    }

    fn begin_surrender(&self) -> Box<dyn SurrenderGuard + '_> {
        Box::new(self.closes.lock().unwrap())
    }
}

impl SurrenderGuard for std::sync::MutexGuard<'_, Vec<Surrender>> {
    fn commit(mut self: Box<Self>, disposition: Surrender) {
        self.push(disposition);
    }
}

fn bind(receipt: &Arc<Receipt>) -> Weak<dyn ChannelLifecycle> {
    Arc::downgrade(receipt) as Weak<dyn ChannelLifecycle>
}

fn take_open(session: &mut Session) -> ChannelId {
    let message = session.receiver.try_recv().unwrap();
    session.handle_app_msg(AppQueue::Outbound, message).unwrap();
    *session.channels.keys().next().unwrap()
}

async fn peer_close(session: &mut Session, id: ChannelId) {
    let mut packet = vec![msg::CHANNEL_CLOSE];
    id.encode(&mut packet).unwrap();
    session.process_packet(&mut TestHandler, &packet).await.unwrap();
}

#[tokio::test]
async fn staged_open_denial_reaches_only_the_bound_recipient() {
    let (mut session, handle) = global_forward_fixture();
    let receipt = Arc::new(Receipt::default());
    let confirmation = handle.reserve_channel_open_session().await.unwrap().send(Some(bind(&receipt)));
    let id = take_open(&mut session);
    let mut packet = vec![msg::CHANNEL_OPEN_FAILURE];
    id.encode(&mut packet).unwrap();
    9876u32.encode(&mut packet).unwrap();
    "refused".encode(&mut packet).unwrap();
    "fr".encode(&mut packet).unwrap();
    session.process_packet(&mut TestHandler, &packet).await.unwrap();
    drop(session);
    let failure = receipt.refusal.lock().unwrap().take().unwrap();
    assert_eq!(failure.reason_code, 9876);
    assert_eq!(failure.description, "refused");
    assert_eq!(failure.language, "fr");
    assert!(confirmation.await.unwrap().is_none());
    assert!(receipt.grant.lock().unwrap().is_none());
    assert!(receipt.closes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn staged_open_peer_close_precedes_confirmation_poll() {
    let (mut session, handle) = global_forward_fixture();
    let receipt = Arc::new(Receipt::default());
    let confirmation = handle.reserve_channel_open_direct_streamlocal("path").await.unwrap().send(Some(bind(&receipt)));
    let id = take_open(&mut session);
    session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
    assert_eq!(*receipt.grant.lock().unwrap(), Some(id));
    peer_close(&mut session, id).await;
    assert_eq!(*receipt.closes.lock().unwrap(), [Surrender::PeerClose]);
    drop(session);
    let mut channel = confirmation.await.unwrap().unwrap();
    assert_eq!(channel.id(), id);
    assert!(matches!(channel.wait().await, Some(ChannelMsg::Close)));
}

#[tokio::test]
async fn staged_open_managed_takeover_and_later_peer_close_are_distinct() {
    let (mut session, handle) = global_forward_fixture();
    let receipt = Arc::new(Receipt::default());
    let confirmation = handle.reserve_channel_open_session_managed().await.unwrap().send(Some(bind(&receipt)));
    let id = take_open(&mut session);
    drop(confirmation);
    session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
    assert!(receipt.closes.lock().unwrap().is_empty());
    session.close_released_channels(|_, w| w).unwrap();
    assert_eq!(*receipt.closes.lock().unwrap(), [Surrender::ManagedCancel]);
    assert!(!session.channels.contains_key(&id));
    peer_close(&mut session, id).await;
    assert_eq!(*receipt.closes.lock().unwrap(), [Surrender::ManagedCancel, Surrender::PeerClose]);
}

#[tokio::test]
async fn staged_open_incoming_binding_waits_for_actual_fence_takeover() {
    struct Accept(Arc<Receipt>);
    impl Handler for Accept {
        type Error = Error;
        async fn server_channel_open_session(
            &mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _: &mut Session,
        ) -> Result<(), Error> {
            assert!(channel.bind_surrender(bind(&self.0)));
            assert!(!channel.bind_surrender(bind(&self.0)));
            reply.accept().await?;
            channel.eof().await
        }
    }

    let (mut session, _handle) = global_forward_fixture();
    let receipt = Arc::new(Receipt::default());
    let mut packet = vec![msg::CHANNEL_OPEN];
    "session".encode(&mut packet).unwrap();
    for field in [42u32, 64, 32] {
        field.encode(&mut packet).unwrap();
    }
    session.process_packet(&mut Accept(receipt.clone()), &packet).await.unwrap();
    let accept = session.priority_receiver.try_recv().unwrap();
    session.handle_msg(accept).unwrap();
    session.close_released_channels(|_, w| w).unwrap();
    assert!(receipt.closes.lock().unwrap().is_empty());
    let message = session.inbound_channel_receiver.try_recv().unwrap();
    session.handle_app_msg(AppQueue::Inbound, message).unwrap();
    session.close_released_channels(|_, w| w).unwrap();
    assert_eq!(*receipt.closes.lock().unwrap(), [Surrender::Release]);
    assert!(receipt.grant.lock().unwrap().is_none());
}

#[tokio::test]
async fn staged_open_session_loss_is_not_a_denial() {
    let (session, handle) = global_forward_fixture();
    let receipt = Arc::new(Receipt::default());
    let confirmation = handle.reserve_channel_open_session().await.unwrap().send(Some(bind(&receipt)));
    drop(session);
    assert!(matches!(confirmation.await, Err(Error::Disconnect)));
    assert!(receipt.refusal.lock().unwrap().is_none());
    assert!(receipt.closes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn staged_open_session_lost_before_reserved_send_returns_capacity() {
    let (session, mut handle) = global_forward_fixture();
    let slots = crate::channels::handles::ChannelSlots::new(1);
    handle.channel_slots = Some(slots.clone());
    let receipt = Arc::new(Receipt::default());
    // A sibling sender keeps the queue allocation alive past confirmation.
    let sibling = handle.sender.clone();
    let slot = handle.reserve_channel_open_session().await.unwrap();
    assert!(matches!(slots.take(), Err(Error::ChannelCapacity { maximum: 1 })));
    drop(session);
    let confirmation = slot.send(Some(bind(&receipt)));
    drop(handle);
    tokio::pin!(confirmation);
    assert!(matches!(futures::poll!(&mut confirmation), Poll::Ready(Err(Error::Disconnect))));
    assert!(receipt.refusal.lock().unwrap().is_none());
    assert!(receipt.grant.lock().unwrap().is_none());
    assert!(receipt.closes.lock().unwrap().is_empty());
    assert!(slots.take().is_ok());
    drop(sibling);
}
