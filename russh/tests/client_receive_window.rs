use russh::{ChannelMsg, server};
use std::{sync::Arc, time::Duration};
struct Peer(Option<tokio::sync::oneshot::Sender<()>>);
impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        _: russh::Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await?;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        if command == b"bulk" {
            // Four packets spend all 64 bytes. The fifth must wait for credit.
            for i in 0..5u8 {
                session.data(id, vec![i; 16])?;
            }
            assert!(session.has_pending_data(id));
            self.0.take().unwrap().send(()).unwrap();
            let handle = session.handle();
            tokio::spawn(async move {
                for i in 5..128u8 {
                    if handle.data(id, vec![i; 16]).await.is_err() {
                        return;
                    }
                }
                let _ = handle.exit_status_request(id, 23).await;
                let _ = handle.eof(id).await;
                let _ = handle.close(id).await;
            });
        } else {
            session.data(id, b"sibling".as_slice())?;
        }
        Ok(())
    }
}
struct Trusted;
impl russh::client::Handler for Trusted {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}
#[tokio::test]
async fn unread_channel_keeps_sibling_and_keepalive_live_then_delivers_exact_tail() {
    tokio::time::timeout(Duration::from_secs(10), async {
        use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from(Ed25519PrivateKey::from_bytes(&[19;32])));
        let (left, right) = tokio::io::duplex(65536);
        let (blocked, exhausted) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let config = server::Config { keys: vec![key], auth_rejection_time: Duration::ZERO, event_buffer_size: 1, ..Default::default() };
            server::run_stream(Arc::new(config), right, Peer(Some(blocked))).await.unwrap().await
        });
        let config = russh::client::Config { window_size: 64, maximum_packet_size: 32, channel_buffer_size: 1, ..Default::default() };
        let mut client = russh::client::connect_stream(Arc::new(config), left, Trusted).await.unwrap();
        assert!(client.authenticate_none("test").await.unwrap().success());
        let mut bulk = client.channel_open_session().await.unwrap();
        bulk.exec(true, b"bulk".as_slice()).await.unwrap();
        exhausted.await.unwrap();
        // The server answers this extension with REQUEST_FAILURE. Only a
        // matched reply proves the inbound loop still advances.
        assert!(matches!(
            client.send_global_request("keepalive@openssh.com", &[], true).await,
            Err(russh::Error::RequestDenied)
        ));
        let mut sibling = client.channel_open_session().await.unwrap();
        sibling.exec(true, b"small".as_slice()).await.unwrap();
        assert!(matches!(sibling.wait().await, Some(ChannelMsg::Success)));
        assert!(matches!(sibling.wait().await, Some(ChannelMsg::Data {data}) if data.as_ref()==b"sibling"));
        assert!(matches!(bulk.wait().await, Some(ChannelMsg::Success)));
        let mut bytes = Vec::new();
        let mut status = None;
        let mut eof = false;
        while let Some(message) = bulk.wait().await {
            match message {
                ChannelMsg::Data {data} => bytes.extend_from_slice(&data),
                ChannelMsg::ExitStatus {exit_status} => status=Some(exit_status),
                ChannelMsg::Eof => eof=true,
                ChannelMsg::Close => break,
                ChannelMsg::WindowAdjusted {..} => {},
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(bytes, (0..128u8).flat_map(|i| vec![i;16]).collect::<Vec<_>>());
        assert_eq!(status, Some(23));
        assert!(eof);
        client.disconnect(russh::Disconnect::ByApplication, "done", "").await.unwrap();
        server.await.unwrap().unwrap();
    }).await.unwrap();
}

struct WindowHandler(tokio::sync::mpsc::UnboundedSender<(russh::ChannelId, u32)>);
impl russh::client::Handler for WindowHandler {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
    fn adjust_window(&mut self, channel: russh::ChannelId, window: u32) -> u32 {
        let _ = self.0.send((channel, window));
        window
    }
}

#[tokio::test]
async fn channel_window_notifications_and_the_receive_adjustment_hook_remain_reachable() {
    tokio::time::timeout(Duration::from_secs(10), async {
        use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from(Ed25519PrivateKey::from_bytes(&[29;32])));
        let (left, right) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let config = server::Config { keys: vec![key], window_size: 64, maximum_packet_size: 32,
                auth_rejection_time: Duration::ZERO, ..Default::default() };
            server::run_stream(Arc::new(config), right, Peer(None)).await.unwrap().await
        });
        let (adjusted, mut adjustments) = tokio::sync::mpsc::unbounded_channel();
        let config = russh::client::Config { window_size: 64, maximum_packet_size: 32, ..Default::default() };
        let mut client = russh::client::connect_stream(Arc::new(config), left, WindowHandler(adjusted)).await.unwrap();
        assert!(client.authenticate_none("test").await.unwrap().success());
        let mut channel = client.channel_open_session().await.unwrap();
        let id = channel.id();
        channel.exec(true, b"small".as_slice()).await.unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Data { data }) if data.as_ref() == b"sibling"));
        assert_eq!(adjustments.recv().await.unwrap(), (id, 64));
        channel.data(&[1; 48][..]).await.unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::WindowAdjusted { new_size }) if new_size > 0));
        client.disconnect(russh::Disconnect::ByApplication, "done", "").await.unwrap();
        server.await.unwrap().unwrap();
    }).await.unwrap();
}

struct UploadCredits(tokio::sync::mpsc::UnboundedSender<()>);
impl russh::client::Handler for UploadCredits {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
    async fn window_adjusted(
        &mut self,
        _: russh::ChannelId,
        _: u32,
        _: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.0.send(()).unwrap();
        Ok(())
    }
}

#[tokio::test]
async fn unread_upload_credit_notifications_do_not_close_the_channel() {
    tokio::time::timeout(Duration::from_secs(10), async {
        use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from(
            Ed25519PrivateKey::from_bytes(&[39; 32]),
        ));
        let (left, right) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let config = server::Config {
                keys: vec![key],
                window_size: 64,
                maximum_packet_size: 32,
                auth_rejection_time: Duration::ZERO,
                ..Default::default()
            };
            server::run_stream(Arc::new(config), right, Peer(None))
                .await
                .unwrap()
                .await
        });
        let (credited, mut credits) = tokio::sync::mpsc::unbounded_channel();
        let config = russh::client::Config {
            channel_buffer_size: 8,
            ..Default::default()
        };
        let mut client =
            russh::client::connect_stream(Arc::new(config), left, UploadCredits(credited))
                .await
                .unwrap();
        assert!(client.authenticate_none("test").await.unwrap().success());
        let mut channel = client.channel_open_session().await.unwrap();
        // The reader stays unread. Each callback proves that the real session
        // processed the peer's upload credit, including one beyond its 128 slots.
        for _ in 0..129 {
            channel.data(&[1; 48][..]).await.unwrap();
            credits.recv().await.unwrap();
        }
        for _ in 0..128 {
            assert!(matches!(
                channel.wait().await,
                Some(ChannelMsg::WindowAdjusted { .. })
            ));
        }
        channel.exec(true, b"small".as_slice()).await.unwrap();
        assert!(
            matches!(channel.wait().await, Some(ChannelMsg::Success)),
            "an informational refusal must leave the channel usable"
        );
        assert!(matches!(channel.wait().await,
            Some(ChannelMsg::Data { data }) if data.as_ref() == b"sibling"));
        channel.data(&[2; 48][..]).await.unwrap();
        credits.recv().await.unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(ChannelMsg::WindowAdjusted { .. })
        ));
        client
            .disconnect(russh::Disconnect::ByApplication, "done", "")
            .await
            .unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
