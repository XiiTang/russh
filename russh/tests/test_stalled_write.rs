//! A session goes on reading and watching its timers while its output waits.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, Disconnect, Limits, Preferred, client, compression};
use ssh_key::PrivateKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, timeout};

const KEEPALIVE: Duration = Duration::from_secs(1);
/// Far more than the link holds, and within one channel window.
const UPLOAD: usize = 256 * 1024;
const CHUNK: usize = 4096;

struct Server {
    opened: mpsc::UnboundedSender<Channel<Msg>>,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let _ = self.opened.send(channel);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        port: &mut u32,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        *port = 4022;
        Ok(true)
    }
}

/// Counts the key exchanges that used the wanted compression.
struct Client {
    compression: &'static str,
    exchanges: Arc<AtomicUsize>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        names: &russh::Names,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(format!("{:?}", names.client_compression), self.compression);
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// How one direction of the link behaves.
#[derive(Clone, Copy, PartialEq)]
enum Link {
    Open,
    /// One chunk in each of these intervals.
    Slow(Duration),
    /// Nothing passes, and neither end learns of it.
    Dead,
}

async fn carry(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    mut link: watch::Receiver<Link>,
    carried: Arc<AtomicUsize>,
) {
    let mut chunk = [0; CHUNK];
    loop {
        if link.wait_for(|link| *link != Link::Dead).await.is_err() {
            return;
        }
        let read = tokio::select! {
            read = from.read(&mut chunk) => read,
            _ = link.changed() => continue,
        };
        let (Ok(read), state) = (read, *link.borrow()) else {
            return;
        };
        if read == 0 {
            return;
        }
        if let Link::Slow(interval) = state {
            sleep(interval).await;
        }
        if to.write_all(&chunk[..read]).await.is_err() {
            return;
        }
        carried.fetch_add(read, Ordering::SeqCst);
    }
}

struct Connection {
    client: client::Handle<Client>,
    server: server::RunningSession<Server>,
    opened: mpsc::UnboundedReceiver<Channel<Msg>>,
    to_server: watch::Sender<Link>,
    to_client: watch::Sender<Link>,
    sent_up: Arc<AtomicUsize>,
    sent_down: Arc<AtomicUsize>,
    exchanges: Arc<AtomicUsize>,
}

fn configs() -> (client::Config, server::Config) {
    let mut server = server::Config::default();
    server.keys = vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()];
    server.inactivity_timeout = None;
    (client::Config::default(), server)
}

/// Data that does not repeat or compress, and differs from another seed's.
fn pattern(seed: u64) -> Vec<u8> {
    use rand::{RngExt, SeedableRng};
    let mut data = vec![0; UPLOAD];
    rand::rngs::StdRng::seed_from_u64(seed).fill(&mut data[..]);
    data
}

impl Connection {
    /// Which side sends keepalives is the test's choice.
    async fn new(client: Option<Duration>, server: Option<Duration>) -> Self {
        let (mut client_config, mut server_config) = configs();
        client_config.keepalive_interval = client;
        server_config.keepalive_interval = server;
        Self::with(client_config, server_config).await
    }

    async fn with(client_config: client::Config, server_config: server::Config) -> Self {
        let (client_io, client_link) = tokio::io::duplex(CHUNK);
        let (server_link, server_io) = tokio::io::duplex(CHUNK);
        let (from_client, into_client) = tokio::io::split(client_link);
        let (from_server, into_server) = tokio::io::split(server_link);
        let (to_server, up) = watch::channel(Link::Open);
        let (to_client, down) = watch::channel(Link::Open);
        let (sent_up, sent_down) = <(Arc<AtomicUsize>, Arc<AtomicUsize>)>::default();
        tokio::spawn(carry(from_client, into_server, up, sent_up.clone()));
        tokio::spawn(carry(from_server, into_client, down, sent_down.clone()));

        let (sender, opened) = mpsc::unbounded_channel();
        let exchanges = Arc::new(AtomicUsize::new(0));
        let handler = Client {
            compression: if client_config.preferred.compression[0] == compression::NONE {
                "None"
            } else {
                "Zlib"
            },
            exchanges: exchanges.clone(),
        };
        let (server, client) = tokio::join!(
            server::run_stream(
                Arc::new(server_config),
                server_io,
                Server { opened: sender }
            ),
            client::connect_stream(Arc::new(client_config), client_io, handler),
        );
        let mut client = client.unwrap();
        assert!(client.authenticate_none("user").await.unwrap().success());
        Self {
            client,
            server: server.unwrap(),
            opened,
            to_server,
            to_client,
            sent_up,
            sent_down,
            exchanges,
        }
    }

    async fn open(&mut self) -> (Channel<client::Msg>, Channel<Msg>) {
        let outgoing = self.client.channel_open_session().await.unwrap();
        let incoming = self.opened.recv().await.expect("the server is running");
        (outgoing, incoming)
    }
}

/// Three silent checks and the one that ends the session. What was read last
/// may be from before the link died.
fn assert_keepalive_bound(since: Instant) {
    let elapsed = since.elapsed();
    assert!(
        elapsed >= KEEPALIVE * 3 && elapsed <= KEEPALIVE * 4 + KEEPALIVE / 10,
        "the session ended after {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn client_keepalive_ends_a_session_whose_upload_stalls() {
    let mut connection = Connection::new(Some(KEEPALIVE), None).await;
    let (upload, mut received) = connection.open().await;
    let (mut sibling, _unused) = connection.open().await;
    let sending = tokio::spawn(async move {
        let mut writer = upload.make_writer();
        loop {
            if writer.write_all(&[0; CHUNK]).await.is_err() {
                return;
            }
        }
    });
    received
        .make_reader()
        .read_exact(&mut [0; CHUNK])
        .await
        .unwrap();

    connection.to_server.send_replace(Link::Dead);
    connection.to_client.send_replace(Link::Dead);
    let died = Instant::now();
    let ended = timeout(KEEPALIVE * 30, connection.client)
        .await
        .expect("the keepalive did not end the session");
    assert!(
        matches!(ended, Err(russh::Error::KeepaliveTimeout)),
        "{ended:?}"
    );
    assert_keepalive_bound(died);
    // The other work of the connection ends with it.
    assert!(timeout(KEEPALIVE, sibling.wait()).await.unwrap().is_none());
    timeout(KEEPALIVE, sending).await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn server_keepalive_ends_a_session_whose_output_stalls() {
    let mut connection = Connection::new(None, Some(KEEPALIVE)).await;
    let (mut received, output) = connection.open().await;
    tokio::spawn(async move {
        let mut writer = output.make_writer();
        while writer.write_all(&[0; CHUNK]).await.is_ok() {}
    });
    received
        .make_reader()
        .read_exact(&mut [0; CHUNK])
        .await
        .unwrap();

    connection.to_server.send_replace(Link::Dead);
    connection.to_client.send_replace(Link::Dead);
    let died = Instant::now();
    let ended = timeout(KEEPALIVE * 30, connection.server)
        .await
        .expect("the keepalive did not end the session");
    assert!(
        matches!(ended, Err(russh::Error::KeepaliveTimeout)),
        "{ended:?}"
    );
    assert_keepalive_bound(died);
}

/// Only what comes from the server counts, but on a slow link its answers
/// come in time as long as the output ahead of a keepalive goes out in time.
#[tokio::test(start_paused = true)]
async fn slow_upload_is_not_a_silent_server() {
    let (mut client_config, mut server_config) = configs();
    client_config.keepalive_interval = Some(KEEPALIVE);
    client_config.channel_buffer_size = 1;
    // Room for the whole upload, so that no window adjustment helps.
    server_config.window_size = 4 * UPLOAD as u32;
    let mut connection = Connection::with(client_config, server_config).await;
    let (upload, mut received) = connection.open().await;
    connection.to_server.send_replace(Link::Slow(KEEPALIVE / 4));
    let sending = tokio::spawn(async move {
        let mut writer = upload.make_writer();
        for piece in pattern(1).chunks(CHUNK / 2) {
            writer.write_all(piece).await.unwrap();
        }
        upload
    });
    let mut data = vec![0; UPLOAD];
    timeout(
        KEEPALIVE * 100,
        received.make_reader().read_exact(&mut data),
    )
    .await
    .expect("the upload stopped")
    .expect("the session ended");
    assert!(data == pattern(1));
    sending.await.unwrap();
    assert!(!connection.client.is_closed());
}

/// The server reads nothing for a while and still sends.
#[tokio::test(start_paused = true)]
async fn data_from_the_server_counts_while_an_upload_waits() {
    let mut connection = Connection::new(Some(KEEPALIVE), None).await;
    let (upload, mut received) = connection.open().await;
    let (mut talk, talking) = connection.open().await;
    connection.to_server.send_replace(Link::Dead);
    let sending = tokio::spawn(async move {
        upload.make_writer().write_all(&pattern(1)).await.unwrap();
        upload
    });
    let mut reader = talk.make_reader();
    for _ in 0..20 {
        sleep(KEEPALIVE / 2).await;
        talking.data(&b"alive"[..]).await.unwrap();
        let mut word = [0; 5];
        timeout(KEEPALIVE, reader.read_exact(&mut word))
            .await
            .expect("nothing is read while the upload waits")
            .expect("the session ended");
    }
    connection.to_server.send_replace(Link::Open);
    let mut data = vec![0; UPLOAD];
    timeout(KEEPALIVE * 10, received.make_reader().read_exact(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert!(data == pattern(1));
    sending.await.unwrap();
}

/// Without a limit on silent checks nothing ends the session, and a stalled
/// stream must not collect a keepalive for each interval.
#[tokio::test(start_paused = true)]
async fn keepalives_do_not_pile_up_behind_stalled_output() {
    let (mut client_config, mut server_config) = configs();
    client_config.keepalive_interval = Some(KEEPALIVE);
    client_config.keepalive_max = 0;
    server_config.keepalive_interval = Some(KEEPALIVE);
    server_config.keepalive_max = 0;
    let mut connection = Connection::with(client_config, server_config).await;
    let (client, server) = connection.open().await;
    connection.to_server.send_replace(Link::Dead);
    connection.to_client.send_replace(Link::Dead);
    let before =
        [&connection.sent_up, &connection.sent_down].map(|sent| sent.load(Ordering::SeqCst));
    let exchanging = tokio::spawn(async move {
        tokio::join!(
            exchange(client.into_stream(), 1, 2),
            exchange(server.into_stream(), 2, 1)
        )
    });
    sleep(KEEPALIVE * 2000).await;

    connection.to_server.send_replace(Link::Open);
    connection.to_client.send_replace(Link::Open);
    timeout(KEEPALIVE * 10, exchanging).await.unwrap().unwrap();
    // Replies still match their requests.
    let port = timeout(KEEPALIVE, connection.client.tcpip_forward("localhost", 0))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(port, 4022);
    for (sent, before) in [&connection.sent_up, &connection.sent_down]
        .into_iter()
        .zip(before)
    {
        let sent = sent.load(Ordering::SeqCst) - before;
        assert!(sent < UPLOAD + UPLOAD / 8, "{sent} bytes for {UPLOAD}");
    }
}

/// Reading does not put off the end of output that does not move at all.
#[tokio::test(start_paused = true)]
async fn inactivity_ends_stalled_output_while_the_server_talks() {
    let (mut client_config, server_config) = configs();
    client_config.inactivity_timeout = Some(KEEPALIVE * 5);
    let mut connection = Connection::with(client_config, server_config).await;
    let (upload, _unused) = connection.open().await;
    let (_talk, talking) = connection.open().await;
    connection.to_server.send_replace(Link::Dead);
    tokio::spawn(async move { upload.make_writer().write_all(&pattern(1)).await });
    tokio::spawn(async move {
        loop {
            sleep(KEEPALIVE / 2).await;
            if talking.data(&b"alive"[..]).await.is_err() {
                return;
            }
        }
    });
    let ended = timeout(KEEPALIVE * 7, connection.client)
        .await
        .expect("the timeout did not end the session");
    assert!(
        matches!(ended, Err(russh::Error::InactivityTimeout)),
        "{ended:?}"
    );
}

/// An upload may take longer than the timeout as long as it goes on.
#[tokio::test(start_paused = true)]
async fn inactivity_spares_a_slow_upload() {
    let (mut client_config, server_config) = configs();
    client_config.inactivity_timeout = Some(KEEPALIVE * 10);
    client_config.channel_buffer_size = 1;
    let mut connection = Connection::with(client_config, server_config).await;
    let (upload, mut received) = connection.open().await;
    connection.to_server.send_replace(Link::Slow(KEEPALIVE));
    tokio::spawn(async move {
        let mut writer = upload.make_writer();
        for piece in pattern(1).chunks(CHUNK / 2) {
            writer.write_all(piece).await.unwrap();
        }
        std::future::pending::<()>().await
    });
    let mut data = vec![0; UPLOAD];
    timeout(
        KEEPALIVE * 200,
        received.make_reader().read_exact(&mut data),
    )
    .await
    .expect("the upload stopped")
    .expect("the session ended");
    assert!(data == pattern(1));
}

/// How long output that does not move may take, where a test sets a limit.
const INACTIVITY: Duration = Duration::from_secs(5);

/// Opens two channels and then stops the link.
async fn two_channels_on_a_dead_link(
    connection: &mut Connection,
) -> [(Channel<client::Msg>, Channel<Msg>); 2] {
    let busy = connection.open().await;
    let unread = connection.open().await;
    connection.to_server.send_replace(Link::Dead);
    connection.to_client.send_replace(Link::Dead);
    [busy, unread]
}

/// A channel has room for one message. While nobody reads it, whoever delivers
/// a second one, such as an EOF behind data, waits.
fn one_message_per_channel() -> (client::Config, server::Config) {
    let (mut client_config, mut server_config) = configs();
    client_config.channel_buffer_size = 1;
    server_config.channel_buffer_size = 1;
    (client_config, server_config)
}

/// One packet, which goes out as a single batch.
fn packet() -> Vec<u8> {
    pattern(1)[..4 * CHUNK].to_vec()
}

#[tokio::test(start_paused = true)]
async fn a_full_channel_does_not_hold_up_what_the_client_is_sending() {
    let (client_config, server_config) = one_message_per_channel();
    let mut connection = Connection::with(client_config, server_config).await;
    let [(upload, mut received), (mut unread, peer)] =
        two_channels_on_a_dead_link(&mut connection).await;
    upload.data_bytes(packet()).await.unwrap();
    sleep(KEEPALIVE).await;
    connection.to_client.send_replace(Link::Open);
    peer.data(&b"output"[..]).await.unwrap();
    peer.eof().await.unwrap();
    sleep(KEEPALIVE).await;

    connection.to_server.send_replace(Link::Open);
    let mut data = vec![0; packet().len()];
    timeout(KEEPALIVE, received.make_reader().read_exact(&mut data))
        .await
        .expect("the upload waits for the other channel's reader")
        .unwrap();
    assert!(data == packet());
    // Nothing of the unread channel is lost.
    let mut output = Vec::new();
    timeout(KEEPALIVE, unread.make_reader().read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"output");
}

#[tokio::test(start_paused = true)]
async fn a_full_channel_does_not_hold_up_the_clients_deadline() {
    let (mut client_config, server_config) = one_message_per_channel();
    client_config.inactivity_timeout = Some(INACTIVITY);
    let mut connection = Connection::with(client_config, server_config).await;
    let [(upload, _received), (_unread, peer)] = two_channels_on_a_dead_link(&mut connection).await;
    upload.data_bytes(packet()).await.unwrap();
    sleep(KEEPALIVE).await;
    connection.to_client.send_replace(Link::Open);
    peer.data(&b"output"[..]).await.unwrap();
    peer.eof().await.unwrap();

    let ended = timeout(INACTIVITY * 2, connection.client)
        .await
        .expect("the deadline waits for the other channel's reader");
    assert!(
        matches!(ended, Err(russh::Error::InactivityTimeout)),
        "{ended:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_full_channel_does_not_hold_up_what_the_server_is_sending() {
    let (client_config, server_config) = one_message_per_channel();
    let mut connection = Connection::with(client_config, server_config).await;
    let [(mut received, output), (peer, mut unread)] =
        two_channels_on_a_dead_link(&mut connection).await;
    output.data_bytes(packet()).await.unwrap();
    sleep(KEEPALIVE).await;
    connection.to_server.send_replace(Link::Open);
    peer.data(&b"input"[..]).await.unwrap();
    peer.eof().await.unwrap();
    sleep(KEEPALIVE).await;

    connection.to_client.send_replace(Link::Open);
    let mut data = vec![0; packet().len()];
    timeout(KEEPALIVE, received.make_reader().read_exact(&mut data))
        .await
        .expect("the output waits for the other channel's reader")
        .unwrap();
    assert!(data == packet());
    // Nothing of the unread channel is lost.
    let mut input = Vec::new();
    timeout(KEEPALIVE, unread.make_reader().read_to_end(&mut input))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(input, b"input");
}

#[tokio::test(start_paused = true)]
async fn a_full_channel_does_not_hold_up_the_servers_deadline() {
    let (client_config, mut server_config) = one_message_per_channel();
    server_config.inactivity_timeout = Some(INACTIVITY);
    let mut connection = Connection::with(client_config, server_config).await;
    let [(_received, output), (peer, _unread)] = two_channels_on_a_dead_link(&mut connection).await;
    output.data_bytes(packet()).await.unwrap();
    sleep(KEEPALIVE).await;
    connection.to_server.send_replace(Link::Open);
    peer.data(&b"input"[..]).await.unwrap();
    peer.eof().await.unwrap();

    let ended = timeout(INACTIVITY * 2, connection.server)
        .await
        .expect("the deadline waits for the other channel's reader");
    assert!(
        matches!(ended, Err(russh::Error::InactivityTimeout)),
        "{ended:?}"
    );
}
/// A server that says goodbye takes no more, so nothing waits for it to.
#[tokio::test(start_paused = true)]
async fn a_disconnect_from_the_server_ends_stalled_output() {
    let mut connection = Connection::new(None, None).await;
    let (upload, _unused) = connection.open().await;
    connection.to_server.send_replace(Link::Dead);
    tokio::spawn(async move { upload.make_writer().write_all(&pattern(1)).await });
    sleep(KEEPALIVE).await;
    connection
        .server
        .handle()
        .disconnect(Disconnect::ByApplication, String::new(), String::new())
        .await
        .unwrap();
    timeout(KEEPALIVE, connection.client)
        .await
        .expect("the client still waits to send")
        .unwrap();
}

async fn exchange(stream: impl AsyncRead + AsyncWrite, ours: u64, theirs: u64) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sent = pattern(ours);
    let mut data = vec![0; UPLOAD];
    let (sent, received) = tokio::join!(writer.write_all(&sent), reader.read_exact(&mut data));
    sent.unwrap();
    received.unwrap();
    assert!(data == pattern(theirs));
}

/// Neither side waits for the other to read first.
#[tokio::test(start_paused = true)]
async fn both_directions_can_be_full_at_once() {
    let mut connection = Connection::new(None, None).await;
    let (client, server) = connection.open().await;
    timeout(KEEPALIVE * 30, async {
        tokio::join!(
            exchange(client.into_stream(), 1, 2),
            exchange(server.into_stream(), 2, 1)
        )
    })
    .await
    .expect("both sides wait for each other to read");
}

/// All the server sends arrives while the upload is stuck partway, and is
/// what makes the client re-exchange keys. Its KEXINIT and the packets sealed
/// with the new keys then follow the rest of the upload.
async fn rekey_behind_a_stalled_upload(preferred: Preferred) {
    let (mut client_config, mut server_config) = configs();
    client_config.limits = Limits::new(1 << 30, UPLOAD / 2, Duration::from_secs(3600));
    client_config.preferred = preferred.clone();
    server_config.preferred = preferred;
    let mut connection = Connection::with(client_config, server_config).await;
    let (upload, mut received) = connection.open().await;
    let (mut download, output) = connection.open().await;
    let exchanges = connection.exchanges.load(Ordering::SeqCst);
    connection
        .to_server
        .send_replace(Link::Slow(KEEPALIVE / 10));
    let sending = tokio::spawn(async move {
        let mut writer = upload.make_writer();
        writer.write_all(&pattern(1)).await.unwrap();
        writer.write_all(&pattern(3)).await.unwrap();
        upload
    });
    sleep(KEEPALIVE).await;
    connection.to_server.send_replace(Link::Dead);

    tokio::spawn(async move {
        output.make_writer().write_all(&pattern(2)).await.unwrap();
        std::future::pending::<()>().await
    });
    let mut data = vec![0; UPLOAD];
    timeout(KEEPALIVE * 5, download.make_reader().read_exact(&mut data))
        .await
        .expect("nothing is read while the upload waits")
        .unwrap();
    assert!(data == pattern(2));
    assert_eq!(connection.exchanges.load(Ordering::SeqCst), exchanges);

    connection.to_server.send_replace(Link::Open);
    let mut reader = received.make_reader();
    for seed in [1, 3] {
        timeout(KEEPALIVE * 10, reader.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert!(data == pattern(seed));
    }
    sending.await.unwrap();
    assert!(connection.exchanges.load(Ordering::SeqCst) > exchanges);
}

#[tokio::test(start_paused = true)]
async fn keys_are_exchanged_behind_stalled_output() {
    rekey_behind_a_stalled_upload(Preferred::default()).await;
}

#[cfg(feature = "flate2")]
#[tokio::test(start_paused = true)]
async fn compressed_output_survives_a_key_exchange_while_stalled() {
    rekey_behind_a_stalled_upload(Preferred {
        compression: std::borrow::Cow::Borrowed(&[compression::ZLIB]),
        ..Preferred::default()
    })
    .await;
}
