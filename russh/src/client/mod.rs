// Copyright 2016 Pierre-Étienne Meunier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

//! # Implementing clients
//!
//! Maybe surprisingly, the data types used by Russh to implement
//! clients are relatively more complicated than for servers. This is
//! mostly related to the fact that clients are generally used both in
//! a synchronous way (in the case of SSH, we can think of sending a
//! shell command), and asynchronously (because the server may send
//! unsollicited messages), and hence need to handle multiple
//! interfaces.
//!
//! The [Session](client::Session) is passed to the [Handler](client::Handler)
//! when the client receives data.
//!
//! Check out the following examples:
//!
//! * [Client that connects to a server, runs a command and prints its output](https://github.com/warp-tech/russh/blob/main/russh/examples/client_exec_simple.rs)
//! * [Client that connects to a server, runs a command in a PTY and provides interactive input/output](https://github.com/warp-tech/russh/blob/main/russh/examples/client_exec_interactive.rs)
//! * [SFTP client (with `russh-sftp`)](https://github.com/warp-tech/russh/blob/main/russh/examples/sftp_client.rs)
//!
//! [Session]: client::Session

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::convert::TryInto;
use std::num::Wrapping;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures::Future;
use futures::task::{Context, Poll};
use kex::ClientKex;
use log::{debug, error, trace, warn};
use russh_util::time::Instant;
use ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::{Algorithm, Certificate, HashAlg, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::pin;
use tokio::sync::mpsc::{
    Receiver, Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel,
};
use tokio::sync::oneshot;

pub use crate::auth::AuthResult;
use crate::cert::PublicKeyOrCertificate;
use crate::channels::{
    Channel, ChannelMsg, ChannelReadHalf, ChannelRef, ChannelWriteHalf, SendCredit,
};
use crate::cipher::{self, OpeningKey, clear};
use crate::kex::{KexAlgorithmImplementor, KexCause, KexProgress, SessionKexState};
use crate::keys::PrivateKeyWithHashAlg;
use crate::msg::{is_kex_msg, validate_server_msg_strict_kex};
use crate::session::{CommonSession, EncryptedState, GlobalRequestResponse, NewKeys};
use crate::ssh_read::SshRead;
use crate::sshbuffer::{IncomingSshPacket, PacketWriter, SSHBuffer, SshId};
use crate::{
    ChannelId, ChannelOpenFailure, CryptoVec, Disconnect, Error, Limits, MethodSet, Sig, auth,
    map_err, msg, negotiation,
};

mod encrypted;
mod kex;
mod session;

#[cfg(test)]
mod test;

/// Actual client session's state.
///
/// It is in charge of multiplexing and keeping track of various channels
/// that may get opened and closed during the lifetime of an SSH session and
/// allows sending messages to the server.
#[derive(Debug)]
pub struct Session {
    target_window_size: u32,
    kex: SessionKexState<ClientKex>,
    common: CommonSession<Arc<Config>>,
    receiver: Receiver<Msg>,
    sender: Sender<Reply>,
    channel_slots: Option<Arc<crate::channels::handles::ChannelSlots>>,
    channels: HashMap<ChannelId, ChannelRef>,
    pending_reads: Vec<Vec<u8>>,
    pending_len: u64,
    pending_limit: u64,
    managed_close: Arc<tokio::sync::Notify>,
    priority_sender: UnboundedSender<Msg>,
    priority_receiver: UnboundedReceiver<Msg>,
    inbound_channel_sender: Sender<Msg>,
    inbound_channel_receiver: Receiver<Msg>,
    /// Messages taken from the application queues, and for each released
    /// channel the count it closes behind.
    taken: Taken,
    release_fences: HashMap<ChannelId, Taken>,
    open_global_requests: VecDeque<GlobalRequestResponse>,
    server_sig_algs: Option<Vec<Algorithm>>,
    /// Number of EXT_INFO messages received (RFC 8308 allows at most two).
    ext_info_count: u8,
    /// USERAUTH_REQUESTs sent and not yet answered with success or failure
    pending_auth_requests: usize,
    /// The host identity `check_server_key` accepted at the initial key
    /// exchange. A re-exchange presenting this identity again keeps that
    /// verdict; any other identity is checked again.
    first_host: Option<FirstHost>,
    local_disconnect: bool,
}

/// A host identity a key exchange presented, in the form it was presented:
/// a certificate matches only the same certificate, a plain key only the
/// same key data.
#[derive(Debug, PartialEq)]
enum FirstHost {
    Key(ssh_key::public::KeyData),
    Certificate(Box<Certificate>),
}

impl FirstHost {
    fn of(key: Option<&PublicKey>, certificate: Option<&Certificate>) -> Option<Self> {
        match (certificate, key) {
            (Some(certificate), _) => Some(Self::Certificate(Box::new(certificate.clone()))),
            (None, Some(key)) => Some(Self::Key(key.key_data().clone())),
            (None, None) => None,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        debug!("drop session")
    }
}

/// Messages taken from the two application queues: the bounded receiver of
/// handles and channels the program opened, and the one of channels the
/// server opened.
#[derive(Debug, Default, Clone, Copy)]
struct Taken {
    outbound: u64,
    inbound: u64,
}

impl Taken {
    fn reached(&self, fence: &Taken) -> bool {
        self.outbound >= fence.outbound && self.inbound >= fence.inbound
    }
}

#[derive(Debug, Clone, Copy)]
enum AppQueue {
    Outbound,
    Inbound,
}

/// Native acceptance of a channel close. Only PeerClose reports peer action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surrender {
    /// The session accepted a peer CLOSE and any required reciprocal.
    PeerClose,
    /// The engine cancelled a managed channel.
    ManagedCancel,
    /// The engine accepted ordered close after its application queue fence.
    Release,
}

/// Short exclusion shared with local CLOSE admission. Drop without commit
/// indicates a native error. Release exclusion before waking other tasks.
pub trait SurrenderGuard {
    /// Deposit the disposition while still holding exclusion.
    /// `applied` counts writer data fragments, requests and EOF accepted by
    /// this channel, excluding CLOSE and writes by handle. `pending` reports
    /// data or EOF still buffered before this transition. Release preserves
    /// that work. PeerClose and ManagedCancel discard it. Neither fact proves
    /// a transport flush.
    fn commit(self: Box<Self>, disposition: Surrender, applied: u64, pending: bool);
}

/// One client channel's recipient. The caller keeps it alive. Methods run
/// synchronously on the session task and must not block or reenter it.
pub trait ChannelLifecycle: Send + Sync {
    /// Consume the raw denial instead of queueing it for the opening reader.
    fn refused(self: Arc<Self>, failure: crate::RemoteChannelOpenFailureInfo);
    /// The peer granted this opening. Credit and Open delivery follow.
    fn granted(&self, id: ChannelId);
    /// Enter the native transition without holding inbox or credit locks.
    fn begin_surrender(&self) -> Box<dyn SurrenderGuard + '_>;
}

impl Channel<Msg> {
    /// Bind the surrender side of an incoming channel before accepting it.
    /// Returns false if the channel has no native holds or is already bound.
    pub fn bind_surrender(&self, recipient: Weak<dyn ChannelLifecycle>) -> bool {
        self.write_half.hold.as_ref().is_some_and(|hold| hold.0.lifecycle.set(recipient).is_ok())
    }
}

/// One prepared channel OPEN with reserved queue capacity. Dropping this
/// slot releases both queue and channel capacity without submitting a message.
#[must_use]
pub struct OpenSlot<'a, F> {
    permit: tokio::sync::mpsc::Permit<'a, Msg>,
    message: Msg,
    confirmation: F,
}

impl<F: Future> OpenSlot<'_, F> {
    /// Bind before enqueue and return the owned confirmation. Ok(None)
    /// means the recipient took the raw refusal. An unbound denial keeps
    /// the usual ChannelOpenFailure error.
    pub fn send(self, recipient: Option<Weak<dyn ChannelLifecycle>>) -> F {
        if let Some(recipient) = recipient {
            let channel_ref = match &self.message {
                Msg::ChannelOpenSession { channel_ref }
                | Msg::ChannelOpenDirectTcpIp { channel_ref, .. }
                | Msg::ChannelOpenDirectStreamLocal { channel_ref, .. } => channel_ref,
                _ => unreachable!(),
            };
            assert!(channel_ref.handles.as_ref().is_some_and(|h| h.lifecycle.set(recipient).is_ok()),
                "a prepared OPEN has fresh native handles");
        }
        self.permit.send(self.message);
        self.confirmation
    }
}

struct Opening {
    inbox: Arc<crate::channels::inbox::Inbox>,
    reader: crate::channels::handles::ReaderHold,
    writer: Arc<crate::channels::handles::WriterHold>,
}

const AUTH_REPLIES: usize = 8;

fn send_auth_reply(sender: &Sender<Reply>, reply: Reply) -> Result<(), Error> {
    sender.try_send(reply).map_err(|error| match error {
        tokio::sync::mpsc::error::TrySendError::Full(_) => Error::AuthReplyLimit { maximum: AUTH_REPLIES },
        tokio::sync::mpsc::error::TrySendError::Closed(_) => Error::SendError,
    })
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum Reply {
    AuthSuccess,
    AuthPasswordChange { prompt: String, language: String },
    AuthFailure {
        proceed_with_methods: MethodSet,
        partial_success: bool,
    },
    SignRequest {
        key: ssh_key::PublicKey,
        data: Vec<u8>,
    },
    SignRequestCert {
        cert: Certificate,
        hash_alg: Option<HashAlg>,
        data: Vec<u8>,
    },
    AuthInfoRequest {
        name: String,
        instructions: String,
        prompts: Vec<Prompt>,
    },
    AuthGssapiResponse {
        selected_mechanism: Vec<u8>,
        mic_data: Vec<u8>,
    },
    AuthGssapiToken {
        token: Vec<u8>,
        mic_data: Vec<u8>,
    },
    AuthGssapiError {
        error: auth::GssapiError,
    },
}

/// An original global-forward reply, owned by the native queue through retirement.
/// The sink must not reenter the session.
#[doc(hidden)]
pub struct ForwardReply<T: Send + 'static> {
    // Msg must be Sync, although this slot only has exclusive native custody.
    target: std::sync::Mutex<Option<ForwardReplyTarget<T>>>,
}
enum ForwardReplyTarget<T> {
    Channel(oneshot::Sender<T>),
    Sink(Box<dyn FnOnce(Result<T, crate::Error>) + Send>),
}
impl<T: Send + 'static> std::fmt::Debug for ForwardReply<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardReply").finish_non_exhaustive()
    }
}
impl<T: Send + 'static> From<oneshot::Sender<T>> for ForwardReply<T> {
    fn from(sender: oneshot::Sender<T>) -> Self {
        Self {
            target: std::sync::Mutex::new(Some(ForwardReplyTarget::Channel(sender))),
        }
    }
}
impl<T: Send + 'static> ForwardReply<T> {
    fn new(sink: impl FnOnce(Result<T, crate::Error>) + Send + 'static) -> Self {
        Self {
            target: std::sync::Mutex::new(Some(ForwardReplyTarget::Sink(Box::new(sink)))),
        }
    }
    #[expect(
        clippy::expect_used,
        reason = "ForwardReply never locks its exclusive target, so it cannot be poisoned"
    )]
    fn take(&mut self) -> Option<ForwardReplyTarget<T>> {
        self.target
            .get_mut()
            .expect("ForwardReply only accesses its target exclusively")
            .take()
    }
    pub(crate) fn send(mut self, value: T) -> Result<(), T> {
        match self.take() {
            Some(ForwardReplyTarget::Channel(sender)) => sender.send(value),
            Some(ForwardReplyTarget::Sink(sink)) => {
                sink(Ok(value));
                Ok(())
            }
            None => Ok(()),
        }
    }
    fn fail(mut self, error: crate::Error) {
        if let Some(ForwardReplyTarget::Sink(sink)) = self.take() {
            sink(Err(error));
        }
    }
}
impl<T: Send + 'static> Drop for ForwardReply<T> {
    fn drop(&mut self) {
        if let Some(ForwardReplyTarget::Sink(sink)) = self.take() {
            sink(Err(crate::Error::Disconnect));
        }
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Msg {
    Authenticate {
        user: String,
        method: auth::Method,
    },
    AuthInfoResponse {
        responses: Vec<String>,
    },
    AuthGssapiToken {
        token: bytes::Bytes,
    },
    AuthGssapiMic {
        token: Option<bytes::Bytes>,
        mic: bytes::Bytes,
    },
    AuthGssapiExchangeComplete {
        token: Option<bytes::Bytes>,
    },
    Signed {
        data: Vec<u8>,
    },
    /// The [`Signer`][auth::Signer] could not produce the signature the
    /// session is waiting for after a `SSH_MSG_USERAUTH_PK_OK`. The session
    /// abandons that attempt and goes back to its main loop, so the next
    /// authentication request gets through.
    SignFailed,
    ChannelOpenSession {
        channel_ref: ChannelRef,
    },
    ChannelOpenX11 {
        originator_address: String,
        originator_port: u32,
        channel_ref: ChannelRef,
    },
    ChannelOpenDirectTcpIp {
        host_to_connect: String,
        port_to_connect: u32,
        originator_address: String,
        originator_port: u32,
        channel_ref: ChannelRef,
    },
    ChannelOpenDirectStreamLocal {
        socket_path: String,
        channel_ref: ChannelRef,
    },
    TcpIpForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<Option<u32>>>,
        address: String,
        port: u32,
    },
    CancelTcpIpForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<bool>>,
        address: String,
        port: u32,
    },
    StreamLocalForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<bool>>,
        socket_path: String,
    },
    CancelStreamLocalForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<bool>>,
        socket_path: String,
    },
    /// Dispatch a forward request with its native completion sink.
    TcpIpForwardWithReply {
        reply: ForwardReply<Option<u32>>,
        address: String,
        port: u32,
    },
    /// Dispatch a forward request with its native completion sink.
    CancelTcpIpForwardWithReply {
        reply: ForwardReply<bool>,
        address: String,
        port: u32,
    },
    /// Dispatch a forward request with its native completion sink.
    StreamLocalForwardWithReply {
        reply: ForwardReply<bool>,
        socket_path: String,
    },
    /// Dispatch a forward request with its native completion sink.
    CancelStreamLocalForwardWithReply {
        reply: ForwardReply<bool>,
        socket_path: String,
    },
    Close {
        id: ChannelId,
    },
    Disconnect {
        reason: Disconnect,
        description: String,
        language_tag: String,
    },
    Channel(ChannelId, ChannelMsg),
    ServerChannelOpenReply {
        pending: crate::PendingChannelOpen,
        result: Result<(), ChannelOpenFailure>,
    },
    Rekey,
    AwaitExtensionInfo {
        extension_name: String,
        reply_channel: oneshot::Sender<()>,
    },
    GetServerSigAlgs {
        reply_channel: oneshot::Sender<Option<Vec<Algorithm>>>,
    },
    /// Send a keepalive packet to the remote
    Keepalive {
        want_reply: bool,
    },
    Ping {
        reply_channel: oneshot::Sender<()>,
    },
    NoMoreSessions {
        want_reply: bool,
    },
    HostKeysProve {
        reply_channel: oneshot::Sender<Result<(), crate::Error>>,
        keys: Vec<PublicKey>,
    },
    /// Send a global request with a custom name to the remote
    SendGlobalRequest {
        name: String,
        data: CryptoVec,
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<Option<CryptoVec>>>,
    },
}

impl From<(ChannelId, ChannelMsg)> for Msg {
    fn from((id, msg): (ChannelId, ChannelMsg)) -> Self {
        Msg::Channel(id, msg)
    }
}

/// Internal state for a server-initiated channel-open request awaiting accept or reject.
/// A handle passed to `server_channel_open_*` callbacks that the handler uses to
/// accept or reject the server's channel request.
///
/// Dropping the handle without calling [`accept`](ChannelOpenHandle::accept) or
/// [`reject`](ChannelOpenHandle::reject) automatically sends an
/// `AdministrativelyProhibited` rejection to the server.
pub type ChannelOpenHandle = crate::ChannelOpenHandleInner<Msg>;

/// Password authentication either completes or explicitly requests a new password.
#[derive(Debug)]
pub enum PasswordAuthResponse {
    Success,
    Failure { remaining_methods: MethodSet, partial_success: bool },
    ChangeRequired { prompt: String, language: String },
}

#[derive(Debug)]
pub enum KeyboardInteractiveAuthResponse {
    Success,
    Failure {
        /// The server suggests to proceed with these auth methods
        remaining_methods: MethodSet,
        /// The server says that though auth method has been accepted,
        /// further authentication is required
        partial_success: bool,
    },
    InfoRequest {
        name: String,
        instructions: String,
        prompts: Vec<Prompt>,
    },
}

#[derive(Debug)]
pub struct Prompt {
    pub prompt: String,
    pub echo: bool,
}

#[derive(Debug)]
pub struct RemoteDisconnectInfo {
    pub reason_code: crate::Disconnect,
    pub message: String,
    pub lang_tag: String,
}

#[derive(Debug)]
pub enum DisconnectReason<E: From<crate::Error> + Send> {
    ReceivedDisconnect(RemoteDisconnectInfo),
    Error(E),
}

/// How the client session's loop ended.
#[derive(Debug)]
pub enum SessionEnd<'a, E> {
    /// The server sent SSH_MSG_DISCONNECT.
    Received(&'a RemoteDisconnectInfo),
    /// The session processed and flushed a request from [`Handle::disconnect`].
    Local,
    /// The error that ended the loop, passed on to establishment or to the handler.
    Error(&'a mut E),
}

enum LoopEnd {
    Received(RemoteDisconnectInfo),
    Local,
    Bare,
}

type KexAnswer<E> = Result<Option<crate::keys::agent::AgentSessionBinding>, E>;

/// Owns a client session while its initial key exchange is in progress.
///
/// Register this owner before awaiting [`Self::establish`]. A cancelled
/// establishment waiter leaves the native task here: call [`Self::stop`] and
/// await this value to read its completion, including a task panic. A successful
/// exchange transfers ownership through [`Self::into_handle`]. Dropping the
/// owner requests a stop, as dropping `connect_stream` has always done, but
/// observing completion requires awaiting it.
#[must_use = "stop and await an abandoned session, or transfer it into a Handle"]
pub struct PendingSession<H: Handler> {
    handle: Option<Handle<H>>,
    kex_done: Option<oneshot::Receiver<KexAnswer<H::Error>>>,
    established: bool,
    joined: bool,
}
impl<H: Handler> PendingSession<H> {
    /// Request cancellation without discarding the native task's completion.
    pub fn stop(&self) {
        if let Some(handle) = &self.handle {
            handle.stop();
        }
    }

    /// Wait for the initial key exchange. The answer is available before
    /// transport shutdown. Cancelling this wait retains the native owner,
    /// which can still be stopped and awaited.
    pub async fn establish(&mut self) -> Result<(), H::Error> {
        if self.established {
            return Ok(());
        }
        let result = self
            .kex_done
            .as_mut()
            .ok_or(crate::Error::Inconsistent)?
            .await;
        self.kex_done.take();
        let agent_session_binding = match result {
            Ok(answer) => answer?,
            Err(err) => {
                debug!("kex_done_signal sender was dropped {err:?}");
                let result = self
                    .handle
                    .as_mut()
                    .ok_or(crate::Error::Inconsistent)?
                    .await;
                self.joined = true;
                result?;
                return Err(H::Error::from(crate::Error::Disconnect));
            }
        };
        self.handle
            .as_mut()
            .ok_or(crate::Error::Inconsistent)?
            .agent_session_binding = agent_session_binding;
        self.established = true;
        Ok(())
    }

    /// Whether establishment already read the native completion. Its error,
    /// if any, was returned by `establish`; cleanup must not read it twice.
    pub fn is_joined(&self) -> bool {
        self.joined
    }

    /// Transfer a successfully established session, retaining the same stop
    /// capability and native task result. Call `establish` first.
    pub fn into_handle(mut self) -> Result<Handle<H>, H::Error> {
        if !self.established {
            return Err(crate::Error::Inconsistent.into());
        }
        self.handle
            .take()
            .ok_or_else(|| crate::Error::Inconsistent.into())
    }
}
impl<H: Handler> Future for PendingSession<H> {
    type Output = Result<(), H::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        if self.joined {
            return Poll::Ready(Err(crate::Error::Inconsistent.into()));
        }
        let result = match self.handle.as_mut() {
            Some(handle) => Pin::new(handle).poll(cx),
            _ => Poll::Ready(Err(crate::Error::Inconsistent.into())),
        };
        if result.is_ready() {
            self.joined = true;
        }
        result
    }
}
impl<H: Handler> Drop for PendingSession<H> {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.stop();
        }
    }
}

/// Handle to a session, used to send messages to a client outside of
/// the request/response cycle.
pub struct Handle<H: Handler> {
    managed_close: Arc<tokio::sync::Notify>,
    sender: Sender<Msg>,
    receiver: Receiver<Reply>,
    channel_slots: Option<Arc<crate::channels::handles::ChannelSlots>>,
    maximum_outbound_channel_packet_size: u32,
    join: russh_util::runtime::JoinHandle<Result<(), H::Error>>,
    abort: futures::future::AbortHandle,
    channel_buffer_size: usize,
    agent_session_binding: Option<crate::keys::agent::AgentSessionBinding>,
}

impl<H: Handler> Drop for Handle<H> {
    fn drop(&mut self) {
        debug!("drop handle")
    }
}

impl<H: Handler> Handle<H> {
    /// Request cancellation of this session, including authentication waits.
    ///
    /// This wakes the session task and drops its future. The peer sees the TCP
    /// connection close; no SSH DISCONNECT is sent, and channel data already
    /// queued is not guaranteed to be sent. This is cancellation, distinct from
    /// the graceful end of an ordinary channel when that channel is let go of.
    ///
    /// The request returns immediately. Await this Handle to read the session's
    /// end; an owner-requested stop returns Ok(()). An already completed session
    /// keeps its result. Repeated stop requests are harmless.
    pub fn stop(&self) {
        self.abort.abort();
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Return the initial key-exchange context for OpenSSH agent session
    /// binding.
    ///
    /// Pass this to [`crate::keys::agent::client::AgentClient::bind_session`]
    /// before requesting identities or relaying a forwarded agent socket.
    pub fn agent_session_binding(&self) -> Option<&crate::keys::agent::AgentSessionBinding> {
        self.agent_session_binding.as_ref()
    }

    /// Perform no authentication. This is useful for testing, but should not be
    /// used in most other circumstances.
    pub async fn authenticate_none<U: Into<String>>(
        &mut self,
        user: U,
    ) -> Result<AuthResult, crate::Error> {
        let user = user.into();
        self.sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::None,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_reply().await
    }

    /// Perform password-based SSH authentication.
    pub async fn authenticate_password<U: Into<String>, P: Into<String>>(
        &mut self,
        user: U,
        password: P,
    ) -> Result<AuthResult, crate::Error> {
        let user = user.into();
        self.sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::Password {
                    password: password.into(),
                    new_password: None,
                },
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_reply().await
    }

    /// Begin password authentication, returning RFC 4252 password-change prompts.
    pub async fn authenticate_password_start<U: Into<String>, P: Into<String>>(&mut self, user: U, password: P) -> Result<PasswordAuthResponse, crate::Error> {
        self.sender.send(Msg::Authenticate { user: user.into(), method: auth::Method::Password { password: password.into(), new_password: None } }).await.map_err(|_| crate::Error::SendError)?;
        self.wait_password_reply().await
    }

    /// Submit an explicitly supplied replacement password. No retry or storage occurs.
    pub async fn authenticate_password_change<U: Into<String>, P: Into<String>, N: Into<String>>(&mut self, user: U, old_password: P, new_password: N) -> Result<PasswordAuthResponse, crate::Error> {
        self.sender.send(Msg::Authenticate { user: user.into(), method: auth::Method::Password { password: old_password.into(), new_password: Some(new_password.into()) } }).await.map_err(|_| crate::Error::SendError)?;
        self.wait_password_reply().await
    }
    async fn wait_password_reply(&mut self) -> Result<PasswordAuthResponse, crate::Error> {
        loop {
            match self.receiver.recv().await {
                Some(Reply::AuthSuccess) => return Ok(PasswordAuthResponse::Success),
                Some(Reply::AuthFailure {proceed_with_methods:remaining_methods,partial_success}) => return Ok(PasswordAuthResponse::Failure {remaining_methods,partial_success}),
                Some(Reply::AuthPasswordChange {prompt,language}) => return Ok(PasswordAuthResponse::ChangeRequired {prompt,language}),
                None => return Err(crate::Error::Disconnect),
                _ => {},
            }
        }
    }

    /// Initiate Keyboard-Interactive based SSH authentication.
    ///
    /// * `submethods` - Hints to the server the preferred methods to be used for authentication
    pub async fn authenticate_keyboard_interactive_start<
        U: Into<String>,
        S: Into<Option<String>>,
    >(
        &mut self,
        user: U,
        submethods: S,
    ) -> Result<KeyboardInteractiveAuthResponse, crate::Error> {
        self.sender
            .send(Msg::Authenticate {
                user: user.into(),
                method: auth::Method::KeyboardInteractive {
                    submethods: submethods.into().unwrap_or_else(|| "".to_owned()),
                },
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_keyboard_interactive_reply().await
    }

    /// Respond to AuthInfoRequests from the server. A server can send any number of these Requests
    /// including empty requests. You may have to call this function multple times in order to
    /// complete Keyboard-Interactive based SSH authentication.
    ///
    /// * `responses` - The responses to each prompt. The number of responses must match the number
    ///   of prompts. If a prompt has an empty string, then the response should be an empty string.
    pub async fn authenticate_keyboard_interactive_respond(
        &mut self,
        responses: Vec<String>,
    ) -> Result<KeyboardInteractiveAuthResponse, crate::Error> {
        self.sender
            .send(Msg::AuthInfoResponse { responses })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_keyboard_interactive_reply().await
    }

    async fn wait_recv_keyboard_interactive_reply(
        &mut self,
    ) -> Result<KeyboardInteractiveAuthResponse, crate::Error> {
        loop {
            match self.receiver.recv().await {
                Some(Reply::AuthSuccess) => return Ok(KeyboardInteractiveAuthResponse::Success),
                Some(Reply::AuthFailure {
                    proceed_with_methods: remaining_methods,
                    partial_success,
                }) => {
                    return Ok(KeyboardInteractiveAuthResponse::Failure {
                        remaining_methods,
                        partial_success,
                    });
                }
                Some(Reply::AuthInfoRequest {
                    name,
                    instructions,
                    prompts,
                }) => {
                    return Ok(KeyboardInteractiveAuthResponse::InfoRequest {
                        name,
                        instructions,
                        prompts,
                    });
                }
                None => return Err(crate::Error::RecvError),
                _ => {}
            }
        }
    }

    /// Tells the session that the [`Signer`][auth::Signer] could not produce
    /// the signature it is waiting for. Without this the session keeps waiting
    /// for `Msg::Signed` and ignores everything else sent to it, so no later
    /// authentication attempt on this handle would get through.
    async fn abandon_sign_request(&mut self) {
        // A send error means the session is gone; the signer's error is still
        // the one the caller needs.
        let _ = self.sender.send(Msg::SignFailed).await;
    }

    /// The next reply to an authentication request. The session's end
    /// closes the reply channel: that is `Disconnect`, never a failure the
    /// server sent. A request the command queue did not take is
    /// `SendError` instead, so a caller knows it was never sent.
    async fn recv_auth_reply(&mut self) -> Result<Reply, crate::Error> {
        self.receiver.recv().await.ok_or(crate::Error::Disconnect)
    }

    async fn wait_recv_reply(&mut self) -> Result<AuthResult, crate::Error> {
        loop {
            match self.recv_auth_reply().await? {
                Reply::AuthPasswordChange {..} => return Err(crate::Error::PasswordChangeRequired),
                Reply::AuthSuccess => return Ok(AuthResult::Success),
                Reply::AuthFailure {
                    proceed_with_methods: remaining_methods,
                    partial_success,
                } => {
                    return Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    });
                }
                _ => {}
            }
        }
    }

    /// Perform public key-based SSH authentication.
    ///
    /// For RSA keys, you'll need to decide on which hash algorithm to use.
    /// This is the difference between what is also known as
    /// `ssh-rsa`, `rsa-sha2-256`, and `rsa-sha2-512` "keys" in OpenSSH.
    /// You can use [Handle::best_supported_rsa_hash] to automatically
    /// figure out the best hash algorithm for RSA keys.
    pub async fn authenticate_publickey<U: Into<String>>(
        &mut self,
        user: U,
        key: PrivateKeyWithHashAlg,
    ) -> Result<AuthResult, crate::Error> {
        let user = user.into();
        self.sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::PublicKey { key },
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_reply().await
    }

    /// Perform public key-based SSH authentication without first probing
    /// whether the server accepts the key.
    ///
    /// Some servers reject the unsigned probe
    pub async fn authenticate_publickey_direct<U: Into<String>>(
        &mut self,
        user: U,
        key: PrivateKeyWithHashAlg,
    ) -> Result<AuthResult, crate::Error> {
        let user = user.into();
        self.sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::PublicKeyDirect { key },
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_reply().await
    }

    /// Perform public OpenSSH Certificate-based SSH authentication
    ///
    /// For RSA keys, the hash algorithm of `key` is used for both the
    /// certificate type in the request and the signature.
    /// [`Handle::best_supported_rsa_hash`] returns the best hash the server
    /// supports
    pub async fn authenticate_openssh_cert<U: Into<String>>(
        &mut self,
        user: U,
        key: PrivateKeyWithHashAlg,
        cert: Certificate,
    ) -> Result<AuthResult, crate::Error> {
        let user = user.into();
        self.sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::OpenSshCertificate { key, cert },
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_recv_reply().await
    }

    /// Authenticate using a custom method that implements the
    /// [`Signer`][auth::Signer] trait. Currently, this crate only provides an
    /// implementation for an [SSH agent][crate::keys::agent::client::AgentClient].
    ///
    /// If the signer fails (for example an agent that does not hold the key,
    /// or declines to sign), its error is returned and the attempt is
    /// abandoned. The handle stays usable: another authentication method can
    /// be tried on it.
    pub async fn authenticate_publickey_with<U: Into<String>, S: auth::Signer>(
        &mut self,
        user: U,
        key: ssh_key::PublicKey,
        hash_alg: Option<HashAlg>,
        signer: &mut S,
    ) -> Result<AuthResult, S::Error> {
        let user = user.into();
        if self
            .sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::FuturePublicKey { key, hash_alg },
            })
            .await
            .is_err()
        {
            return Err(crate::Error::SendError.into());
        }
        loop {
            match self.recv_auth_reply().await? {
                Reply::AuthSuccess => return Ok(AuthResult::Success),
                Reply::AuthFailure {
                    proceed_with_methods: remaining_methods,
                    partial_success,
                } => {
                    return Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    });
                }
                Reply::SignRequest { key, data } => {
                    let data = signer.auth_sign(&key.into(), hash_alg, data).await;
                    let data = match data {
                        Ok(data) => data,
                        Err(e) => {
                            self.abandon_sign_request().await;
                            return Err(e);
                        }
                    };
                    if self.sender.send(Msg::Signed { data }).await.is_err() {
                        return Err(crate::Error::SendError.into());
                    }
                }
                _ => {}
            }
        }
    }

    /// Authenticate using GSSAPI with MIC (RFC 4462).
    ///
    /// `mechanism_oids` contains DER-encoded GSSAPI mechanism OIDs advertised to
    /// the server. The provided authenticator owns the platform- or
    /// application-specific GSSAPI implementation and returns continuation
    /// tokens and, once complete, the MIC over russh's SSH userauth data.
    pub async fn authenticate_gssapi_with_mic<U: Into<String>, G: auth::GssapiAuthenticator>(
        &mut self,
        user: U,
        mechanism_oids: Vec<Vec<u8>>,
        authenticator: &mut G,
    ) -> Result<AuthResult, G::Error> {
        let user = user.into();
        if self
            .sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::GssapiWithMic { mechanism_oids },
            })
            .await
            .is_err()
        {
            return Err(crate::Error::SendError.into());
        }
        let mut send_failed = false;
        loop {
            let reply = if send_failed {
                self.receiver.try_recv().map_err(|_| Error::SendError)?
            } else {
                self.recv_auth_reply().await?
            };
            match reply {
                Reply::AuthSuccess => return Ok(AuthResult::Success),
                Reply::AuthFailure {
                    proceed_with_methods: remaining_methods,
                    partial_success,
                } => {
                    return Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    });
                }
                Reply::AuthGssapiResponse {
                    selected_mechanism,
                    mic_data,
                } => {
                    if send_failed {
                        continue;
                    }
                    let step = authenticator
                        .gssapi_step(Some(selected_mechanism), None, mic_data)
                        .await?;
                    send_failed = self.send_gssapi_step(step).await.is_err();
                }
                Reply::AuthGssapiToken { token, mic_data } => {
                    if send_failed {
                        continue;
                    }
                    let step = authenticator
                        .gssapi_step(None, Some(token), mic_data)
                        .await?;
                    send_failed = self.send_gssapi_step(step).await.is_err();
                }
                Reply::AuthGssapiError { error } => {
                    authenticator.gssapi_error(error).await;
                }
                _ => {}
            }
        }
    }

    async fn send_gssapi_step(&mut self, step: auth::GssapiStep) -> Result<(), crate::Error> {
        let msg = match step {
            auth::GssapiStep::Continue { token } => Msg::AuthGssapiToken { token },
            auth::GssapiStep::Complete {
                token,
                mic: Some(mic),
            } => Msg::AuthGssapiMic { token, mic },
            auth::GssapiStep::Complete { token, mic: None } => {
                Msg::AuthGssapiExchangeComplete { token }
            }
        };
        self.sender
            .send(msg)
            .await
            .map_err(|_| crate::Error::SendError)
    }

    /// Authenticate using a certificate with a custom signer that implements the
    /// [`Signer`][auth::Signer] trait. This is for certificate-based authentication
    /// where the signing is delegated to an external signer (e.g., SSH agent).
    ///
    /// For RSA certificates, you can specify the hash algorithm to use.
    ///
    /// If the signer fails, its error is returned and the attempt is
    /// abandoned; the handle stays usable for further authentication attempts,
    /// as with [`Handle::authenticate_publickey_with`].
    pub async fn authenticate_certificate_with<U: Into<String>, S: auth::Signer>(
        &mut self,
        user: U,
        cert: Certificate,
        hash_alg: Option<HashAlg>,
        signer: &mut S,
    ) -> Result<AuthResult, S::Error> {
        let user = user.into();
        if self
            .sender
            .send(Msg::Authenticate {
                user,
                method: auth::Method::FutureCertificate { cert, hash_alg },
            })
            .await
            .is_err()
        {
            return Err(crate::Error::SendError.into());
        }
        loop {
            match self.recv_auth_reply().await? {
                Reply::AuthSuccess => return Ok(AuthResult::Success),
                Reply::AuthFailure {
                    proceed_with_methods: remaining_methods,
                    partial_success,
                } => {
                    return Ok(AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    });
                }
                Reply::SignRequestCert {
                    cert,
                    hash_alg,
                    data,
                } => {
                    let data = signer.auth_sign(&cert.into(), hash_alg, data).await;
                    let data = match data {
                        Ok(data) => data,
                        Err(e) => {
                            self.abandon_sign_request().await;
                            return Err(e);
                        }
                    };
                    if self.sender.send(Msg::Signed { data }).await.is_err() {
                        return Err(crate::Error::SendError.into());
                    }
                }
                _ => {}
            }
        }
    }

    /// A channel's receive queue and its handles' holds, attached to its
    /// engine reference before the OPEN is sent. Dropping the open before its
    /// confirmation lets both holds go, and the engine closes the channel.
    fn opening(&self, owner: Option<Arc<dyn std::fmt::Debug + Send + Sync>>) -> Result<(ChannelRef, Opening, Receiver<ChannelMsg>), Error> {
        let slot = self.channel_slots.as_ref().map(|slots| slots.take()).transpose()?;
        let (sender, receiver) = channel(self.channel_buffer_size);
        let mut channel_ref = ChannelRef::new(sender);
        let inbox = crate::channels::inbox::Inbox::new(self.managed_close.clone(), self.channel_buffer_size);
        let (handles, reader, writer) = crate::channels::handles::Handles::new(self.managed_close.clone());
        channel_ref.inbox = Some(inbox.clone());
        handles.retain_slot(slot);
        if let Some(owner) = owner { handles.retain(owner); }
        channel_ref.handles = Some(handles);
        Ok((channel_ref, Opening { inbox, reader, writer }, receiver))
    }

    fn wait_channel_confirmation(
        &self,
        receiver: Receiver<ChannelMsg>,
        opening: Opening,
        window_size_ref: SendCredit,
    ) -> impl Future<Output = Result<Option<Channel<Msg>>, Error>> + Send + 'static {
        let sender = self.sender.clone();
        let maximum = self.maximum_outbound_channel_packet_size;
        async move {
            let Opening { inbox, reader, writer } = opening;
            let mut read_half = ChannelReadHalf { receiver, inbox: Some(inbox.clone()), _hold: Some(reader) };
            loop {
                // A reserved OPEN can land after the session drained its receiver.
                // Close the inbox independently of ChannelRef drop, draining any
                // confirmation delivered before the session ended.
                let message = tokio::select! {
                    biased;
                    message = read_half.wait() => message,
                    () = sender.closed() => {
                        inbox.close_sender();
                        read_half.wait().await
                    }
                };
                match message {
                    Some(ChannelMsg::Open {
                        id,
                        max_packet_size,
                        // The engine granted the initial window on confirming.
                        window_size: _,
                    }) => {
                        return Ok(Some(Channel {
                            write_half: ChannelWriteHalf {
                                id,
                                sender,
                                max_packet_size: max_packet_size.min(maximum),
                                window_size: window_size_ref,
                                hold: Some(writer),
                            },
                            read_half,
                        }));
                    }
                    Some(ChannelMsg::OpenFailure(reason)) => {
                        return Err(crate::Error::ChannelOpenFailure(reason));
                    }
                    None if writer.0.refusal_delivered.load(std::sync::atomic::Ordering::Acquire) => {
                        return Ok(None);
                    }
                    None => {
                        writer.0.release_unconfirmed_slot();
                        debug!("channel confirmation sender was dropped");
                        return Err(crate::Error::Disconnect);
                    }
                    msg => {
                        debug!("msg = {msg:?}");
                    }
                }
            }
        }
    }

    /// See [`Handle::best_supported_rsa_hash`].
    #[cfg(not(target_arch = "wasm32"))]
    async fn await_extension_info(&self, extension_name: String) -> Result<(), crate::Error> {
        let (sender, receiver) = oneshot::channel();
        self.sender
            .send(Msg::AwaitExtensionInfo {
                extension_name,
                reply_channel: sender,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        let _ = tokio::time::timeout(Duration::from_secs(1), receiver).await;
        Ok(())
    }

    /// Returns the best RSA hash algorithm supported by the server,
    /// as indicated by the `server-sig-algs` extension.
    /// If the server does not support the extension,
    /// `None` is returned. In this case you may still attempt an authentication
    /// with `rsa-sha2-256` or `rsa-sha2-512` and hope for the best.
    /// If the server supports the extension, but does not support `rsa-sha2-*`,
    /// `Some(None)` is returned.
    ///
    /// Note that this method will wait for up to 1 second for the server to
    /// send the extension info if it hasn't done so yet (except when running under
    /// WebAssembly). Unfortunately the timing of the EXT_INFO message cannot be known
    /// in advance (RFC 8308).
    ///
    /// If this method returns `None` once, then for most SSH servers
    /// you can assume that it will return `None` every time.
    pub async fn best_supported_rsa_hash(&self) -> Result<Option<Option<HashAlg>>, Error> {
        // Wait for the extension info from the server
        #[cfg(not(target_arch = "wasm32"))]
        self.await_extension_info("server-sig-algs".into()).await?;

        let (sender, receiver) = oneshot::channel();

        self.sender
            .send(Msg::GetServerSigAlgs {
                reply_channel: sender,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;

        if let Some(ssa) = receiver.await.map_err(|_| Error::Inconsistent)? {
            let possible_algs = [
                Some(ssh_key::HashAlg::Sha512),
                Some(ssh_key::HashAlg::Sha256),
                None,
            ];
            for alg in possible_algs.into_iter() {
                if ssa.contains(&Algorithm::Rsa { hash: alg }) {
                    return Ok(Some(alg));
                }
            }
        }

        Ok(None)
    }

    async fn reserve_open<F: Future>(
        &self,
        message: Msg,
        confirmation: F,
    ) -> Result<OpenSlot<'_, F>, Error> {
        let permit = self.sender.reserve().await.map_err(|_| Error::SendError)?;
        Ok(OpenSlot { permit, message, confirmation })
    }

    /// Reserve a managed session OPEN without submitting it.
    pub async fn reserve_channel_open_session_managed(
        &self,
    ) -> Result<OpenSlot<'_, impl Future<Output = Result<Option<crate::ManagedChannel<Msg>>, Error>> + Send + 'static>, Error> {
        let guard = crate::channels::managed::CloseGuard::new(self.managed_close.clone());
        let (mut channel_ref, opening, receiver) = self.opening(None)?;
        channel_ref.managed_close = Some(guard.flag.clone());
        let window = channel_ref.window_size().clone();
        let confirmation = self.wait_channel_confirmation(receiver, opening, window);
        self.reserve_open(Msg::ChannelOpenSession { channel_ref }, async move {
            Ok(confirmation.await?.map(|channel| crate::ManagedChannel { channel, guard }))
        }).await
    }

    /// Open a cancellation-owned session channel. An abandoned OPEN is closed
    /// on confirmation; cancellation never waits behind window-blocked data.
    pub async fn channel_open_session_managed(&self) -> Result<crate::ManagedChannel<Msg>, Error> {
        self.reserve_channel_open_session_managed().await?.send(None).await?.ok_or(Error::Inconsistent)
    }

    /// Reserve a session OPEN without submitting it.
    pub async fn reserve_channel_open_session(
        &self,
    ) -> Result<OpenSlot<'_, impl Future<Output = Result<Option<Channel<Msg>>, Error>> + Send + 'static>, Error> {
        let (channel_ref, opening, receiver) = self.opening(None)?;
        let window = channel_ref.window_size().clone();
        self.reserve_open(
            Msg::ChannelOpenSession { channel_ref },
            self.wait_channel_confirmation(receiver, opening, window),
        ).await
    }

    pub async fn channel_open_session(&self) -> Result<Channel<Msg>, Error> {
        self.reserve_channel_open_session().await?.send(None).await?.ok_or(Error::Inconsistent)
    }

    /// Request an X11 channel, on which the X11 protocol may be tunneled.
    pub async fn channel_open_x11<A: Into<String>>(
        &self,
        originator_address: A,
        originator_port: u32,
    ) -> Result<Channel<Msg>, crate::Error> {
        let (channel_ref, opening, receiver) = self.opening(None)?;
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenX11 {
                originator_address: originator_address.into(),
                originator_port,
                channel_ref,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        self.wait_channel_confirmation(receiver, opening, window_size_ref)
            .await?.ok_or(Error::Inconsistent)
    }

    /// Open a TCP/IP forwarding channel. This is usually done when a
    /// connection comes to a locally forwarded TCP/IP port. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-7). The
    /// TCP/IP packets can then be tunneled through the channel using
    /// `.data()`. After writing a stream to a channel using
    /// [`.data()`][Channel::data], be sure to call [`.eof()`][Channel::eof] to
    /// indicate that no more data will be sent, or you may see hangs when
    /// writing large streams.
    pub async fn channel_open_direct_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<Channel<Msg>, crate::Error> {
        self.channel_open_direct_tcpip_with_owner(host_to_connect, port_to_connect, originator_address, originator_port, None).await
    }

    /// Open with the same external owner retained until actual native retirement.
    pub async fn channel_open_direct_tcpip_with_owner<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
        owner: Option<std::sync::Arc<dyn std::fmt::Debug + Send + Sync>>,
    ) -> Result<Channel<Msg>, crate::Error> {
        self.reserve_tcpip(host_to_connect, port_to_connect, originator_address, originator_port, owner)
            .await?.send(None).await?.ok_or(Error::Inconsistent)
    }

    /// Reserve a direct TCP/IP OPEN without submitting it.
    pub async fn reserve_channel_open_direct_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<OpenSlot<'_, impl Future<Output = Result<Option<Channel<Msg>>, Error>> + Send + 'static>, Error> {
        self.reserve_tcpip(host_to_connect, port_to_connect, originator_address, originator_port, None).await
    }

    /// Reserve a direct TCP/IP OPEN with its external owner. Dropping the
    /// unsent slot returns the owner. Sending keeps it until native retirement.
    pub async fn reserve_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
        owner: Option<Arc<dyn std::fmt::Debug + Send + Sync>>,
    ) -> Result<OpenSlot<'_, impl Future<Output = Result<Option<Channel<Msg>>, Error>> + Send + 'static>, Error> {
        let (channel_ref, opening, receiver) = self.opening(owner)?;
        let window = channel_ref.window_size().clone();
        self.reserve_open(
            Msg::ChannelOpenDirectTcpIp {
                host_to_connect: host_to_connect.into(),
                port_to_connect,
                originator_address: originator_address.into(),
                originator_port,
                channel_ref,
            },
            self.wait_channel_confirmation(receiver, opening, window),
        ).await
    }

    /// Reserve a direct streamlocal OPEN without submitting it.
    pub async fn reserve_channel_open_direct_streamlocal<S: Into<String>>(
        &self,
        socket_path: S,
    ) -> Result<OpenSlot<'_, impl Future<Output = Result<Option<Channel<Msg>>, Error>> + Send + 'static>, Error> {
        let (channel_ref, opening, receiver) = self.opening(None)?;
        let window = channel_ref.window_size().clone();
        self.reserve_open(
            Msg::ChannelOpenDirectStreamLocal { socket_path: socket_path.into(), channel_ref },
            self.wait_channel_confirmation(receiver, opening, window),
        ).await
    }

    pub async fn channel_open_direct_streamlocal<S: Into<String>>(
        &self,
        socket_path: S,
    ) -> Result<Channel<Msg>, Error> {
        self.reserve_channel_open_direct_streamlocal(socket_path).await?.send(None).await?.ok_or(Error::Inconsistent)
    }

    /// Requests the server to open a TCP/IP forward channel
    ///
    /// If port == 0 the server will choose a port that will be returned, returns 0 otherwise
    pub async fn tcpip_forward<A: Into<String>>(
        &self,
        address: A,
        port: u32,
    ) -> Result<u32, crate::Error> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::TcpIpForward {
                reply_channel: Some(reply_send),
                address: address.into(),
                port,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;

        match reply_recv.await {
            Ok(Some(port)) => Ok(port),
            Ok(None) => Err(crate::Error::RequestDenied),
            Err(e) => {
                error!("Unable to receive TcpIpForward result: {e:?}");
                Err(crate::Error::Disconnect)
            }
        }
    }

    // Requests the server to close a TCP/IP forward channel
    pub async fn cancel_tcpip_forward<A: Into<String>>(
        &self,
        address: A,
        port: u32,
    ) -> Result<(), crate::Error> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::CancelTcpIpForward {
                reply_channel: Some(reply_send),
                address: address.into(),
                port,
            })
            .await
            .map_err(|_| crate::Error::SendError)?;

        match reply_recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(crate::Error::RequestDenied),
            Err(e) => {
                error!("Unable to receive CancelTcpIpForward result: {e:?}");
                Err(crate::Error::Disconnect)
            }
        }
    }

    // Requests the server to open a UDS forward channel
    pub async fn streamlocal_forward<A: Into<String>>(
        &self,
        socket_path: A,
    ) -> Result<(), crate::Error> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::StreamLocalForward {
                reply_channel: Some(reply_send),
                socket_path: socket_path.into(),
            })
            .await
            .map_err(|_| crate::Error::SendError)?;

        match reply_recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(crate::Error::RequestDenied),
            Err(e) => {
                error!("Unable to receive StreamLocalForward result: {e:?}");
                Err(crate::Error::Disconnect)
            }
        }
    }

    // Requests the server to close a UDS forward channel
    pub async fn cancel_streamlocal_forward<A: Into<String>>(
        &self,
        socket_path: A,
    ) -> Result<(), crate::Error> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::CancelStreamLocalForward {
                reply_channel: Some(reply_send),
                socket_path: socket_path.into(),
            })
            .await
            .map_err(|_| crate::Error::SendError)?;

        match reply_recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(crate::Error::RequestDenied),
            Err(e) => {
                error!("Unable to receive CancelStreamLocalForward result: {e:?}");
                Err(crate::Error::Disconnect)
            }
        }
    }

    /// Dispatch this global request, retaining its sink in the original FIFO.
    ///
    /// The return value is queue admission only. The sink receives the complete
    /// peer result or original retirement; it must not reenter the session.
    pub async fn tcpip_forward_with_reply<A: Into<String>>(
        &self,
        address: A,
        port: u32,
        sink: impl FnOnce(Result<u32, crate::Error>) + Send + 'static,
    ) -> Result<(), crate::Error> {
        let message = Msg::TcpIpForwardWithReply {
            reply: ForwardReply::new(move |result: Result<Option<u32>, crate::Error>| {
                sink(result.and_then(|value| value.ok_or(crate::Error::RequestDenied)))
            }),
            address: address.into(),
            port,
        };
        if let Err(error) = self.sender.send(message).await {
            if let Msg::TcpIpForwardWithReply { reply, .. } = error.0 {
                reply.fail(crate::Error::SendError);
            }
            return Err(crate::Error::SendError);
        }
        Ok(())
    }

    /// Dispatch this global request, retaining its sink in the original FIFO.
    ///
    /// The return value is queue admission only. The sink receives the complete
    /// peer result or original retirement; it must not reenter the session.
    pub async fn cancel_tcpip_forward_with_reply<A: Into<String>>(
        &self,
        address: A,
        port: u32,
        sink: impl FnOnce(Result<(), crate::Error>) + Send + 'static,
    ) -> Result<(), crate::Error> {
        let message = Msg::CancelTcpIpForwardWithReply {
            reply: ForwardReply::new(move |result| {
                sink(result.and_then(|value| {
                    if value {
                        Ok(())
                    } else {
                        Err(crate::Error::RequestDenied)
                    }
                }))
            }),
            address: address.into(),
            port,
        };
        if let Err(error) = self.sender.send(message).await {
            if let Msg::CancelTcpIpForwardWithReply { reply, .. } = error.0 {
                reply.fail(crate::Error::SendError);
            }
            return Err(crate::Error::SendError);
        }
        Ok(())
    }

    /// Dispatch this global request, retaining its sink in the original FIFO.
    ///
    /// The return value is queue admission only. The sink receives the complete
    /// peer result or original retirement; it must not reenter the session.
    pub async fn streamlocal_forward_with_reply<A: Into<String>>(
        &self,
        socket_path: A,
        sink: impl FnOnce(Result<(), crate::Error>) + Send + 'static,
    ) -> Result<(), crate::Error> {
        let message = Msg::StreamLocalForwardWithReply {
            reply: ForwardReply::new(move |result| {
                sink(result.and_then(|value| {
                    if value {
                        Ok(())
                    } else {
                        Err(crate::Error::RequestDenied)
                    }
                }))
            }),
            socket_path: socket_path.into(),
        };
        if let Err(error) = self.sender.send(message).await {
            if let Msg::StreamLocalForwardWithReply { reply, .. } = error.0 {
                reply.fail(crate::Error::SendError);
            }
            return Err(crate::Error::SendError);
        }
        Ok(())
    }

    /// Dispatch this global request, retaining its sink in the original FIFO.
    ///
    /// The return value is queue admission only. The sink receives the complete
    /// peer result or original retirement; it must not reenter the session.
    pub async fn cancel_streamlocal_forward_with_reply<A: Into<String>>(
        &self,
        socket_path: A,
        sink: impl FnOnce(Result<(), crate::Error>) + Send + 'static,
    ) -> Result<(), crate::Error> {
        let message = Msg::CancelStreamLocalForwardWithReply {
            reply: ForwardReply::new(move |result| {
                sink(result.and_then(|value| {
                    if value {
                        Ok(())
                    } else {
                        Err(crate::Error::RequestDenied)
                    }
                }))
            }),
            socket_path: socket_path.into(),
        };
        if let Err(error) = self.sender.send(message).await {
            if let Msg::CancelStreamLocalForwardWithReply { reply, .. } = error.0 {
                reply.fail(crate::Error::SendError);
            }
            return Err(crate::Error::SendError);
        }
        Ok(())
    }

    /// Sends a disconnect message.
    pub async fn disconnect(
        &self,
        reason: Disconnect,
        description: &str,
        language_tag: &str,
    ) -> Result<(), crate::Error> {
        self.sender
            .send(Msg::Disconnect {
                reason,
                description: description.into(),
                language_tag: language_tag.into(),
            })
            .await
            .map_err(|_| crate::Error::SendError)?;
        Ok(())
    }

    /// Send data to the session referenced by this handler.
    ///
    /// This is useful for server-initiated channels; for channels created by
    /// the client, prefer to use the Channel returned from the `open_*` methods.
    pub async fn data(
        &self,
        id: ChannelId,
        data: impl Into<bytes::Bytes>,
    ) -> Result<(), bytes::Bytes> {
        let data = data.into();
        self.sender
            .send(Msg::Channel(id, ChannelMsg::HandleData { data, ext: None }))
            .await
            .map_err(|e| match e.0 {
                Msg::Channel(_, ChannelMsg::HandleData { data, .. }) => data,
                _ => unreachable!(),
            })
    }

    /// Asynchronously perform a session re-key at the next opportunity
    pub async fn rekey_soon(&self) -> Result<(), Error> {
        self.sender
            .send(Msg::Rekey)
            .await
            .map_err(|_| Error::SendError)?;

        Ok(())
    }

    /// Send a keepalive package to the remote peer.
    pub async fn send_keepalive(&self, want_reply: bool) -> Result<(), Error> {
        self.sender
            .send(Msg::Keepalive { want_reply })
            .await
            .map_err(|_| Error::SendError)
    }

    /// Send a keepalive/ping package to the remote peer, and wait for the reply/pong.
    pub async fn send_ping(&self) -> Result<(), Error> {
        let (sender, receiver) = oneshot::channel();
        self.sender
            .send(Msg::Ping {
                reply_channel: sender,
            })
            .await
            .map_err(|_| Error::SendError)?;
        let _ = receiver.await;
        Ok(())
    }

    /// Send a no-more-sessions request to the remote peer.
    pub async fn no_more_sessions(&self, want_reply: bool) -> Result<(), Error> {
        self.sender
            .send(Msg::NoMoreSessions { want_reply })
            .await
            .map_err(|_| Error::SendError)
    }

    /// Asks the server to prove it holds each host key it announced through `hostkeys-00@openssh.com` (see [`Handler::openssh_ext_host_keys_announced`]).
    ///
    /// Succeeds only if the server successfully proves ownereship of all keys announced. [`Error::RequestDenied`] means the server refused and [`Error::WrongServerSig`] means at least one signature did not verify.
    pub async fn hostkeys_prove(&self, keys: Vec<PublicKey>) -> Result<(), Error> {
        let (reply_channel, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::HostKeysProve {
                reply_channel,
                keys,
            })
            .await
            .map_err(|_| Error::SendError)?;
        reply_recv.await.unwrap_or(Err(Error::Disconnect))
    }

    /// Send a global request with a custom, non-standard name to the remote peer.
    ///
    /// `data` is the request-specific payload and is appended verbatim after the
    /// request name and the want-reply flag (see RFC 4254 section 4). When
    /// `want_reply` is true this waits for the peer's reply and returns its
    /// response-specific data, which may be empty. When it is false it returns
    /// `Ok(None)` without waiting for a reply.
    pub async fn send_global_request<A: Into<String>>(
        &self,
        name: A,
        data: &[u8],
        want_reply: bool,
    ) -> Result<Option<CryptoVec>, Error> {
        let (reply_channel, reply_recv) = if want_reply {
            let (send, recv) = oneshot::channel();
            (Some(send), Some(recv))
        } else {
            (None, None)
        };
        self.sender
            .send(Msg::SendGlobalRequest {
                name: name.into(),
                data: CryptoVec::from_slice(data),
                reply_channel,
            })
            .await
            .map_err(|_| Error::SendError)?;

        match reply_recv {
            Some(reply_recv) => match reply_recv.await {
                Ok(Some(data)) => Ok(Some(data)),
                Ok(None) => Err(Error::RequestDenied),
                Err(e) => {
                    error!("Unable to receive send_global_request result: {e:?}");
                    Err(Error::Disconnect)
                }
            },
            None => Ok(None),
        }
    }
}

impl<H: Handler> Future for Handle<H> {
    type Output = Result<(), H::Error>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        match Future::poll(Pin::new(&mut self.join), cx) {
            Poll::Ready(r) => Poll::Ready(match r {
                Ok(Ok(x)) => Ok(x),
                Err(e) => Err(crate::Error::from(e).into()),
                Ok(Err(e)) => Err(e),
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Connect to a server at the address specified, using the [`Handler`]
/// (implemented by you) and [`Config`] specified. Returns a future that
/// resolves to a [`Handle`]. This handle can then be used to create channels,
/// which in turn can be used to tunnel TCP connections, request a PTY, execute
/// commands, etc. The future will resolve to an error if the connection fails.
/// This function creates a connection to the `addr` specified using a
/// [`tokio::net::TcpStream`] and then calls [`connect_stream`] under the hood.
#[cfg(not(target_arch = "wasm32"))]
pub async fn connect<H: Handler + Send + 'static, A: tokio::net::ToSocketAddrs>(
    config: Arc<Config>,
    addrs: A,
    handler: H,
) -> Result<Handle<H>, H::Error> {
    let socket = map_err!(tokio::net::TcpStream::connect(addrs).await)?;
    #[allow(clippy::collapsible_if)]
    if config.as_ref().nodelay {
        if let Err(e) = socket.set_nodelay(true) {
            warn!("set_nodelay() failed: {e:?}");
        }
    }

    connect_stream(config, socket, handler).await
}

/// Connect a stream to a server. This stream must implement
/// [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`], as well as [`Unpin`]
/// and [`Send`]. Typically, you may prefer to use [`connect`], which uses a
/// [`tokio::net::TcpStream`] and then calls this function under the hood.
pub async fn connect_stream<H, R>(
    config: Arc<Config>,
    stream: R,
    handler: H,
) -> Result<Handle<H>, H::Error>
where
    H: Handler + Send + 'static,
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pending = connect_stream_owned(config, stream, handler).await?;
    pending.establish().await?;
    pending.into_handle()
}

/// Begin a stream connection with an owned native session available before
/// key exchange completes. Identification I/O precedes task creation; on
/// return, register the owner synchronously before awaiting its establishment.
/// Callers that do not need this handoff should use [`connect_stream`].
pub async fn connect_stream_owned<H, R>(
    config: Arc<Config>,
    mut stream: R,
    handler: H,
) -> Result<PendingSession<H>, H::Error>
where
    H: Handler + Send + 'static,
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Writing SSH id.
    let mut write_buffer = SSHBuffer::new();

    debug!("ssh id = {:?}", config.as_ref().client_id);

    write_buffer.send_ssh_id(&config.as_ref().client_id);
    map_err!(stream.write_all(&write_buffer.buffer).await)?;

    // Reading SSH id and allocating a session if correct.
    let mut stream = SshRead::new(stream);
    let sshid = stream.read_ssh_id().await?;

    let (handle_sender, session_receiver) = channel(10);
    let (session_sender, handle_receiver) = channel(AUTH_REPLIES);
    if config.maximum_packet_size > 65535 {
        error!(
            "Maximum packet size ({:?}) should not larger than a TCP packet (65535)",
            config.maximum_packet_size
        );
    }
    let channel_buffer_size = config.channel_buffer_size;
    let maximum_outbound_channel_packet_size = config.maximum_outbound_channel_packet_size;
    let mut session = Session::new(
        config.window_size,
        CommonSession {
            packet_writer: PacketWriter::clear(),
            auth_user: String::new(),
            auth_attempts: 0,
            auth_method: None, // Client only.
            remote_to_local: Box::new(clear::Key),
            encrypted: None,
            config,
            wants_reply: false,
            disconnected: false,
            buffer: Vec::new(),
            strict_kex: false,
            alive_timeouts: 0,
            received_data: false,
            remote_sshid: sshid.into(),
        },
        session_receiver,
        session_sender,
    );
    let managed_close = session.managed_close.clone();
    let channel_slots = session.channel_slots.clone();
    session.begin_rekey()?;
    let (kex_done_signal, kex_done_signal_rx) = oneshot::channel();
    let (abort, registration) = futures::future::AbortHandle::new_pair();
    let join = russh_util::runtime::spawn(async move {
        futures::future::Abortable::new(
            session.run(stream, handler, Some(kex_done_signal)),
            registration,
        )
        .await
        .unwrap_or(Ok(())) // An owner-requested stop is not a session failure.
    });
    Ok(PendingSession {
        handle: Some(Handle {
            managed_close,
            sender: handle_sender,
            receiver: handle_receiver,
            channel_slots,
            maximum_outbound_channel_packet_size,
            abort,
            join,
            channel_buffer_size,
            agent_session_binding: None,
        }),
        kex_done: Some(kex_done_signal_rx),
        established: false,
        joined: false,
    })
}

async fn start_reading<R: AsyncRead + Unpin>(
    mut stream_read: R,
    mut buffer: SSHBuffer,
    mut cipher: Box<dyn OpeningKey + Send>,
) -> Result<(usize, R, SSHBuffer, Box<dyn OpeningKey + Send>), crate::Error> {
    buffer.buffer.clear();
    let n = cipher::read(&mut stream_read, &mut buffer, &mut *cipher).await?;
    Ok((n, stream_read, buffer, cipher))
}

impl Session {
    fn maybe_decompress(&mut self, buffer: &SSHBuffer) -> Result<IncomingSshPacket, Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            let mut decomp = Vec::new();
            Ok(IncomingSshPacket {
                #[allow(clippy::indexing_slicing)] // length checked
                buffer: enc.decompress.decompress(
                    &buffer.buffer[5..],
                    &mut decomp,
                )?.into(),
                seqn: buffer.seqn,
            })
        } else {
            Ok(IncomingSshPacket {
                #[allow(clippy::indexing_slicing)] // length checked
                buffer: buffer.buffer[5..].into(),
                seqn: buffer.seqn,
            })
        }
    }

    fn new(
        target_window_size: u32,
        common: CommonSession<Arc<Config>>,
        receiver: Receiver<Msg>,
        sender: Sender<Reply>,
    ) -> Self {
        let channel_slots = common.config.maximum_channels.map(crate::channels::handles::ChannelSlots::new);
        let (priority_sender, priority_receiver) = unbounded_channel();
        let (inbound_channel_sender, inbound_channel_receiver) = channel(10);
        Self {
            target_window_size,
            common,
            receiver,
            sender,
            channel_slots,
            kex: SessionKexState::Idle,
            managed_close: Arc::new(tokio::sync::Notify::new()),
            priority_sender,
            priority_receiver,
            inbound_channel_sender,
            inbound_channel_receiver,
            taken: Taken::default(),
            release_fences: HashMap::new(),
            channels: HashMap::new(),
            pending_reads: Vec::new(),
            pending_len: 0,
            pending_limit: 0,
            open_global_requests: VecDeque::new(),
            server_sig_algs: None,
            ext_info_count: 0,
            pending_auth_requests: 0,
            first_host: None,
            local_disconnect: false,
        }
    }

    async fn run<H: Handler + Send, R: AsyncRead + AsyncWrite + Unpin + Send>(
        mut self,
        stream: SshRead<R>,
        mut handler: H,
        mut kex_done_signal: Option<oneshot::Sender<KexAnswer<H::Error>>>,
    ) -> Result<(), H::Error> {
        let (stream_read, mut stream_write) = stream.split();
        let result = self
            .run_inner(
                stream_read,
                &mut stream_write,
                &mut handler,
                &mut kex_done_signal,
            )
            .await;
        let result = match result {
            Ok(LoopEnd::Received(info)) => {
                handler.session_ended(SessionEnd::Received(&info));
                Ok(info)
            }
            Ok(LoopEnd::Local) => {
                handler.session_ended(SessionEnd::Local);
                Err(crate::Error::Disconnect.into())
            }
            Ok(LoopEnd::Bare) => {
                let mut error = crate::Error::Disconnect.into();
                handler.session_ended(SessionEnd::Error(&mut error));
                Err(error)
            }
            Err(mut error) => {
                handler.session_ended(SessionEnd::Error(&mut error));
                Err(error)
            }
        };
        trace!("disconnected");

        let result = match (kex_done_signal, result) {
            (Some(signal), Err(error)) => {
                let _ = signal.send(Err(error));
                None
            }
            (Some(signal), Ok(info)) => {
                let _ = signal.send(Err(crate::Error::Disconnect.into()));
                Some(Ok(info))
            }
            (None, result) => Some(result),
        };

        self.receiver.close();
        self.priority_receiver.close();
        self.inbound_channel_receiver.close();
        // Drop native reply senders and channel refs before transport shutdown.
        // Replies already sent remain in their receivers.
        drop(self);

        // The async handler still sees the end after the shutdown attempt.
        // Its error takes precedence over the shutdown or session result.
        let shutdown = map_err!(stream_write.shutdown().await);
        match result {
            // Establishment already owns the handshake error.
            None => {
                shutdown?;
                Ok(())
            }
            Some(Ok(info)) => {
                handler
                    .disconnected(DisconnectReason::ReceivedDisconnect(info))
                    .await?;
                shutdown?;
                Ok(())
            }
            Some(Err(error)) => {
                handler.disconnected(DisconnectReason::Error(error)).await?;
                shutdown?;
                Err(crate::Error::Disconnect.into())
            }
        }
    }

    async fn run_inner<H: Handler + Send, R: AsyncRead + AsyncWrite + Unpin + Send>(
        &mut self,
        stream_read: SshRead<ReadHalf<R>>,
        stream_write: &mut WriteHalf<R>,
        handler: &mut H,
        kex_done_signal: &mut Option<oneshot::Sender<KexAnswer<H::Error>>>,
    ) -> Result<LoopEnd, H::Error> {
        let mut remote_end = None;
        self.flush()?;

        map_err!(self.common.packet_writer.flush_into(stream_write).await)?;

        let buffer = SSHBuffer::new();

        // Allow handing out references to the cipher
        let mut opening_cipher = Box::new(clear::Key) as Box<dyn OpeningKey + Send>;
        std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);

        let keepalive_timer =
            crate::future_or_pending(self.common.config.keepalive_interval, tokio::time::sleep);
        pin!(keepalive_timer);

        let inactivity_timer =
            crate::future_or_pending(self.common.config.inactivity_timeout, tokio::time::sleep);
        pin!(inactivity_timer);

        let reading = start_reading(stream_read, buffer, opening_cipher);
        pin!(reading);

        #[allow(clippy::panic)] // false positive in select! macro
        while !self.common.disconnected {
            self.common.received_data = false;
            // Set whenever the keepalive timer elapses, even if no keepalive
            // could be sent yet, so that the timer is always re-armed below.
            let mut keepalive_elapsed = false;
            // Keep reading the network for window adjustments, but leave
            // application output in its bounded receivers while a channel is
            // window-blocked.
            let managed_close = self.managed_close.clone();
            let can_receive_outbound = !self.kex.active() && !self.common.has_any_pending_data();
            let rekey_timer =
                crate::future_or_pending(self.rekey_time_remaining(), tokio::time::sleep);
            pin!(rekey_timer);
            tokio::select! {
                () = managed_close.notified(), if !self.kex.active() => {
                    self.close_released_channels(|id, window| handler.adjust_window(id, window))?;
                }
                r = &mut reading => {
                    let (stream_read, mut buffer, mut opening_cipher) = match r {
                        Ok((_, stream_read, buffer, opening_cipher)) => (stream_read, buffer, opening_cipher),
                        Err(e) => return Err(e.into())
                    };

                    std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);

                    if buffer.buffer.len() < 5 {
                        break
                    }

                    let mut pkt = self.maybe_decompress(&buffer)?;
                    if !pkt.buffer.is_empty() {
                        #[allow(clippy::indexing_slicing)] // length checked
                        if pkt.buffer[0] == crate::msg::DISCONNECT {
                            debug!("received disconnect");
                            remote_end = Some(self.process_disconnect(&pkt));
                        } else {
                            self.common.received_data = true;
                            let kex_was_active = self.kex.active();
                            reply(self, handler, kex_done_signal, &mut pkt).await?;
                            buffer.seqn = pkt.seqn; // TODO reply changes seqn internall, find cleaner way

                            if kex_was_active && !self.kex.active() {
                                buffer.bytes = 0;
                            } else if self.automatic_rekey_allowed()
                                && buffer.bytes >= self.common.config.limits.rekey_read_limit
                            {
                                debug!("rekey read limit reached after {} inbound bytes", buffer.bytes);
                                if let Some(enc) = self.common.encrypted.as_mut() {
                                    // flush checks this
                                    enc.rekey_wanted = true;
                                }
                            }
                        }
                    }

                    std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);
                    reading.set(start_reading(stream_read, buffer, opening_cipher));
                }
                () = &mut rekey_timer => {
                    // The flush after the select sees the elapsed limit.
                    debug!("rekey time limit reached");
                }
                () = &mut keepalive_timer => {
                    keepalive_elapsed = true;
                    if let Some(ref mut enc) = self.common.encrypted
                        && matches!(enc.state, EncryptedState::Authenticated)
                    {
                        self.common.alive_timeouts = self.common.alive_timeouts.saturating_add(1);
                        if self.common.config.keepalive_max != 0 && self.common.alive_timeouts > self.common.config.keepalive_max {
                            debug!("Timeout, server not responding to keepalives");
                            return Err(crate::Error::KeepaliveTimeout.into());
                        }
                        self.send_keepalive(true)?;
                    }
                }
                () = &mut inactivity_timer => {
                    debug!("timeout");
                    return Err(crate::Error::InactivityTimeout.into());
                }
                msg = self.receiver.recv(), if can_receive_outbound => {
                    match msg {
                        Some(msg) => self.handle_app_msg(AppQueue::Outbound, msg)?,
                        None => {
                            self.common.disconnected = true;
                            break
                        }
                    };

                    for _ in 1..10 {
                        if self.kex.active() || self.common.has_any_pending_data() {
                            break;
                        }
                        match self.receiver.try_recv() {
                            Ok(next) => self.handle_app_msg(AppQueue::Outbound, next)?,
                            Err(_) => break
                        }
                    }
                }
                msg = self.priority_receiver.recv(), if !self.kex.active() => {
                    match msg {
                        Some(msg) => self.handle_msg(msg)?,
                        None => (),
                    }

                    // eagerly take all outgoing messages so writes are batched
                    self.drain_priority_msgs()?;
                }
                msg = self.inbound_channel_receiver.recv(), if can_receive_outbound => {
                    match msg {
                        Some(msg) => self.handle_app_msg(AppQueue::Inbound, msg)?,
                        None => (),
                    }

                    for _ in 1..10 {
                        if self.kex.active() || self.common.has_any_pending_data() {
                            break;
                        }
                        match self.inbound_channel_receiver.try_recv() {
                            Ok(next) => self.handle_app_msg(AppQueue::Inbound, next)?,
                            Err(_) => break
                        }
                    }
                }
            };

            self.close_released_channels(|id, window| handler.adjust_window(id, window))?;
            self.flush()?;
            crate::flush_or_timeout(
                &mut self.common.packet_writer,
                stream_write,
                inactivity_timer.as_mut(),
            )
            .await?;

            if let Some(ref mut enc) = self.common.encrypted
                && let EncryptedState::InitCompression = enc.state
            {
                if enc.client_compression.is_deferred() {
                    enc.client_compression
                        .init_compress(self.common.packet_writer.compress());
                }
                enc.state = EncryptedState::Authenticated;
            }

            if self.common.received_data {
                // Reset the number of failed keepalive attempts. We don't
                // bother detecting keepalive response messages specifically
                // (OpenSSH_9.6p1 responds with REQUEST_FAILURE aka 82). Instead
                // we assume that the server is still alive if we receive any
                // data from it.
                self.common.alive_timeouts = 0;
            }
            if (self.common.received_data || keepalive_elapsed)
                && let (futures::future::Either::Right(ref mut sleep), Some(d)) = (
                    keepalive_timer.as_mut().as_pin_mut(),
                    self.common.config.keepalive_interval,
                )
            {
                sleep.as_mut().reset(tokio::time::Instant::now() + d);
            }
            if !keepalive_elapsed
                && let (futures::future::Either::Right(ref mut sleep), Some(d)) = (
                    inactivity_timer.as_mut().as_pin_mut(),
                    self.common.config.inactivity_timeout,
                )
            {
                sleep.as_mut().reset(tokio::time::Instant::now() + d);
            }
        }

        match remote_end {
            Some(result) => result.map(LoopEnd::Received).map_err(H::Error::from),
            None if self.local_disconnect => Ok(LoopEnd::Local),
            None => Ok(LoopEnd::Bare),
        }
    }

    fn process_disconnect(
        &mut self,
        pkt: &IncomingSshPacket,
    ) -> Result<RemoteDisconnectInfo, Error> {
        let mut r = Decoder::new(&pkt.buffer[..])?;
        u8::decode(&mut r)?; // skip message type
        self.common.disconnected = true;

        let reason_code = u32::decode(&mut r)?.try_into()?;
        let message = String::decode(&mut r)?;
        let lang_tag = String::decode(&mut r)?;

        Ok(RemoteDisconnectInfo {
            reason_code,
            message,
            lang_tag,
        })
    }

    fn register_channel(&mut self, id: ChannelId, channel: ChannelRef) -> Result<(), crate::Error> {
        self.common.encrypted.as_mut().ok_or(crate::Error::Inconsistent)?
            .channels.get_mut(&id).ok_or(crate::Error::Inconsistent)?
            ._handles = channel.handles.clone();
        self.channels.insert(id, channel);
        Ok(())
    }

    /// The one place the engine closes a channel on the program's behalf. A
    /// cancelled managed channel loses its unsent data and closes now. A
    /// channel the program let go of, or whose controls overflowed, closes
    /// gracefully: once the engine has taken, through its ordinary window
    /// gate, every message the application queues held when it first saw the
    /// release, and CLOSE then waits behind its pending data. A sibling the
    /// peer's window holds back holds that close back too, as upstream.
    fn close_released_channels(&mut self, mut adjust_window: impl FnMut(ChannelId, u32) -> u32) -> Result<(), crate::Error> {
        if self.kex.active() { return Ok(()); }
        if let Some(enc) = self.common.encrypted.as_mut() {
            for (id, channel) in &self.channels {
                if let Some(inbox) = &channel.inbox {
                    let consumed = inbox.take_consumed();
                    enc.replenish_window(*id, consumed)?;
                    if consumed > 0 {
                        let next_window = adjust_window(*id, self.target_window_size);
                        if next_window > 0 { self.target_window_size = next_window; }
                    }
                }
            }
        }
        let mut cancelled = Vec::new();
        let mut released = Vec::new();
        for (id, channel) in &self.channels {
            if !self.common.is_established_channel(*id) {
                continue;
            }
            if channel.managed_close.as_ref().is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
                cancelled.push(*id);
            } else if channel.inbox.as_ref().is_some_and(|inbox| inbox.overflowed())
                // A managed channel let go of is cancelled by its guard, which
                // drops after its holds.
                || (channel.managed_close.is_none()
                    && channel.handles.as_ref().is_some_and(|handles| handles.released()))
            {
                released.push(*id);
            }
        }
        for id in cancelled {
            if let Some(enc) = self.common.encrypted.as_mut() {
                enc.surrender(id, Surrender::ManagedCancel)?;
            }
            self.channels.remove(&id);
        }
        // A release is seen after everything its handles queued, so the
        // queues' lengths then cover it. The fence is never moved.
        let fence = Taken {
            outbound: self.taken.outbound + self.receiver.len() as u64,
            inbound: self.taken.inbound + self.inbound_channel_receiver.len() as u64,
        };
        for id in released {
            let fence = *self.release_fences.entry(id).or_insert(fence);
            if !self.taken.reached(&fence) {
                continue;
            }
            if let Some(enc) = self.common.encrypted.as_mut() {
                enc.surrender(id, Surrender::Release)?;
            }
            self.channels.remove(&id);
        }
        let channels = &self.channels;
        self.release_fences.retain(|id, _| channels.contains_key(id));
        Ok(())
    }

    /// The one place a message from an application queue is handled, through
    /// the window gate of whichever path took it; released channels close
    /// behind the count.
    fn handle_app_msg(&mut self, queue: AppQueue, msg: Msg) -> Result<(), crate::Error> {
        // An accept and its first request can both arrive between a priority
        // check and try_recv. Drain after taking the request, even in a batch.
        self.drain_priority_msgs()?;
        match queue {
            AppQueue::Outbound => self.taken.outbound += 1,
            AppQueue::Inbound => self.taken.inbound += 1,
        }
        // A dispatch to a closed channel succeeds without writing. Only
        // credit messages from channel writers, once, before any replay.
        let writer = match &msg {
            Msg::Channel(_, ChannelMsg::Close | ChannelMsg::HandleData { .. }) => None,
            Msg::Channel(id, message) => Some((*id, matches!(
                message, ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. }
            ))),
            _ => None,
        };
        self.handle_msg(msg)?;
        if let Some((id, data)) = writer
            && let Some(enc) = self.common.encrypted.as_mut()
            && let Some(channel) = crate::session::sendable_mut(&mut enc.channels, id)
            && !(data && (channel.close_received || channel.pending_close))
        {
            channel.applied += 1;
        }
        Ok(())
    }

    /// Data for an open channel no reader holds any more, such as one closing
    /// behind its pending data, still counts as consumed.
    pub(crate) fn credit_unread(&mut self, channel: ChannelId, bytes: usize) -> Result<(), crate::Error> {
        if let Some(enc) = self.common.encrypted.as_mut() {
            let bytes = u32::try_from(bytes).map_err(|_| crate::Error::Inconsistent)?;
            enc.replenish_window(channel, bytes)?;
        }
        Ok(())
    }

    /// Channel open replies must be dispatched before any channel traffic
    /// queued after them: the bounded receivers may hold data for a channel
    /// whose confirmation is still sitting in the priority queue, and
    /// dispatching that data first would silently drop it (the channel is
    /// only registered when its open reply is processed).
    fn drain_priority_msgs(&mut self) -> Result<(), crate::Error> {
        while !self.kex.active() {
            match self.priority_receiver.try_recv() {
                Ok(msg) => self.handle_msg(msg)?,
                Err(_) => break,
            }
        }
        Ok(())
    }

    fn handle_msg(&mut self, msg: Msg) -> Result<(), crate::Error> {
        match msg {
            Msg::Authenticate { user, method } => {
                self.write_auth_request_if_needed(&user, method)?;
            }
            Msg::Signed { .. } | Msg::SignFailed => {}
            Msg::AuthInfoResponse { .. } => {}
            Msg::AuthGssapiToken { token } => {
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.client_send_gssapi_token(&token)?;
                }
            }
            Msg::AuthGssapiMic { token, mic } => {
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.client_send_gssapi_mic(token.as_deref(), &mic)?;
                }
            }
            Msg::AuthGssapiExchangeComplete { token } => {
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.client_send_gssapi_exchange_complete(token.as_deref())?;
                }
            }
            Msg::ChannelOpenSession { channel_ref } => {
                let id = self.channel_open_session()?;
                self.register_channel(id, channel_ref)?;
            }
            Msg::ChannelOpenX11 {
                originator_address,
                originator_port,
                channel_ref,
            } => {
                let id = self.channel_open_x11(&originator_address, originator_port)?;
                self.register_channel(id, channel_ref)?;
            }
            Msg::ChannelOpenDirectTcpIp {
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
                channel_ref,
            } => {
                let id = self.channel_open_direct_tcpip(
                    &host_to_connect,
                    port_to_connect,
                    &originator_address,
                    originator_port,
                )?;
                self.register_channel(id, channel_ref)?;
            }
            Msg::ChannelOpenDirectStreamLocal {
                socket_path,
                channel_ref,
            } => {
                let id = self.channel_open_direct_streamlocal(&socket_path)?;
                self.register_channel(id, channel_ref)?;
            }
            Msg::TcpIpForward {
                reply_channel,
                address,
                port,
            } => self.tcpip_forward(reply_channel, &address, port)?,
            Msg::CancelTcpIpForward {
                reply_channel,
                address,
                port,
            } => self.cancel_tcpip_forward(reply_channel, &address, port)?,
            Msg::StreamLocalForward {
                reply_channel,
                socket_path,
            } => self.streamlocal_forward(reply_channel, &socket_path)?,
            Msg::CancelStreamLocalForward {
                reply_channel,
                socket_path,
            } => self.cancel_streamlocal_forward(reply_channel, &socket_path)?,
            Msg::TcpIpForwardWithReply {
                reply,
                address,
                port,
            } => self.tcpip_forward_reply(Some(reply), &address, port)?,
            Msg::CancelTcpIpForwardWithReply {
                reply,
                address,
                port,
            } => self.cancel_tcpip_forward_reply(Some(reply), &address, port)?,
            Msg::StreamLocalForwardWithReply { reply, socket_path } => {
                self.streamlocal_forward_reply(Some(reply), &socket_path)?
            }
            Msg::CancelStreamLocalForwardWithReply { reply, socket_path } => {
                self.cancel_streamlocal_forward_reply(Some(reply), &socket_path)?
            }
            Msg::Disconnect {
                reason,
                description,
                language_tag,
            } => {
                self.disconnect(reason, &description, &language_tag)?;
                self.local_disconnect = true;
            }
            // A writer's data took its credit when it was queued.
            Msg::Channel(id, ChannelMsg::Data { data }) => self.admitted_data(id, None, data)?,
            Msg::Channel(id, ChannelMsg::Eof) => {
                self.eof(id)?;
            }
            Msg::Channel(id, ChannelMsg::ExtendedData { data, ext }) => {
                self.admitted_data(id, Some(ext), data)?;
            }
            Msg::Channel(id, ChannelMsg::HandleData { data, ext }) => {
                self.charge(id, data.len());
                self.admitted_data(id, ext, data)?;
            }
            Msg::Channel(
                id,
                ChannelMsg::RequestPty {
                    want_reply,
                    term,
                    col_width,
                    row_height,
                    pix_width,
                    pix_height,
                    terminal_modes,
                },
            ) => self.request_pty(
                id,
                want_reply,
                &term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                &terminal_modes,
            )?,
            Msg::Channel(
                id,
                ChannelMsg::WindowChange {
                    col_width,
                    row_height,
                    pix_width,
                    pix_height,
                },
            ) => self.window_change(id, col_width, row_height, pix_width, pix_height)?,
            Msg::Channel(
                id,
                ChannelMsg::RequestX11 {
                    want_reply,
                    single_connection,
                    x11_authentication_protocol,
                    x11_authentication_cookie,
                    x11_screen_number,
                },
            ) => self.request_x11(
                id,
                want_reply,
                single_connection,
                &x11_authentication_protocol,
                &x11_authentication_cookie,
                x11_screen_number,
            )?,
            Msg::Channel(
                id,
                ChannelMsg::SetEnv {
                    want_reply,
                    variable_name,
                    variable_value,
                },
            ) => self.set_env(id, want_reply, &variable_name, &variable_value)?,
            Msg::Channel(id, ChannelMsg::RequestShell { want_reply }) => {
                self.request_shell(want_reply, id)?
            }
            Msg::Channel(
                id,
                ChannelMsg::Exec {
                    want_reply,
                    command,
                },
            ) => self.exec(id, want_reply, &command)?,
            Msg::Channel(id, ChannelMsg::Signal { signal }) => self.signal(id, signal)?,
            Msg::Channel(id, ChannelMsg::RequestSubsystem { want_reply, name }) => {
                self.request_subsystem(want_reply, id, &name)?
            }
            Msg::Channel(id, ChannelMsg::AgentForward { want_reply }) => {
                self.agent_forward(id, want_reply)?
            }
            Msg::Channel(id, ChannelMsg::Close) => self.close(id)?,
            Msg::Rekey => self.initiate_rekey()?,
            Msg::AwaitExtensionInfo {
                extension_name,
                reply_channel,
            } => {
                if let Some(ref mut enc) = self.common.encrypted {
                    // Drop if the extension has been seen already
                    if !enc.received_extensions.contains(&extension_name) {
                        // There will be no new extension info after authentication
                        // has succeeded
                        if !matches!(enc.state, EncryptedState::Authenticated) {
                            enc.extension_info_awaiters
                                .entry(extension_name)
                                .or_insert(vec![])
                                .push(reply_channel);
                        }
                    }
                }
            }
            Msg::GetServerSigAlgs { reply_channel } => {
                let _ = reply_channel.send(self.server_sig_algs.clone());
            }
            Msg::Keepalive { want_reply } => {
                let _ = self.send_keepalive(want_reply);
            }
            Msg::Ping { reply_channel } => {
                let _ = self.send_ping(reply_channel);
            }
            Msg::NoMoreSessions { want_reply } => {
                let _ = self.no_more_sessions(want_reply);
            }
            Msg::HostKeysProve {
                reply_channel,
                keys,
            } => {
                self.request_hostkeys_prove(reply_channel, keys)?;
            }
            Msg::SendGlobalRequest {
                name,
                data,
                reply_channel,
            } => {
                let _ = self.send_global_request(reply_channel, &name, &data);
            }
            Msg::ServerChannelOpenReply { pending, result } => {
                self.finalize_server_channel_open_reply(pending, result)?;
            }
            msg => {
                // should be unreachable, since the receiver only gets
                // messages from methods implemented within russh
                unimplemented!("unimplemented (server-only?) message: {:?}", msg)
            }
        }
        Ok(())
    }

    fn finalize_server_channel_open_reply(
        &mut self,
        pending: crate::PendingChannelOpen,
        result: Result<(), ChannelOpenFailure>,
    ) -> Result<(), crate::Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            match result {
                Ok(()) => {
                    push_packet!(enc.write, {
                        msg::CHANNEL_OPEN_CONFIRMATION.encode(&mut enc.write)?;
                        pending.recipient_channel.encode(&mut enc.write)?;
                        pending.sender_channel.encode(&mut enc.write)?;
                        pending.window_size.encode(&mut enc.write)?;
                        pending.packet_size.encode(&mut enc.write)?;
                    });
                    enc.channels
                        .insert(pending.sender_channel, pending.channel_params);
                    self.channels
                        .insert(pending.sender_channel, pending.channel_ref);
                }
                Err(reason) => {
                    push_packet!(enc.write, {
                        msg::CHANNEL_OPEN_FAILURE.encode(&mut enc.write)?;
                        pending.recipient_channel.encode(&mut enc.write)?;
                        reason.code().encode(&mut enc.write)?;
                        reason.description().encode(&mut enc.write)?;
                        "en".encode(&mut enc.write)?;
                    });
                }
            }
        }
        Ok(())
    }

    fn begin_rekey(&mut self) -> Result<(), crate::Error> {
        debug!("beginning re-key");
        self.pending_len = 0;
        // The peer may fill every receive window that it holds before it
        // sees our KEXINIT
        let windows = self
            .common
            .encrypted
            .as_ref()
            .map_or(0, |enc| enc.receive_window_total());
        self.pending_limit = 2 * u64::from(self.common.config.window_size).max(windows);
        let mut kex = ClientKex::new(
            self.common.config.clone(),
            &self.common.config.client_id,
            &self.common.remote_sshid,
            match &self.common.encrypted {
                None => KexCause::Initial,
                Some(enc) => KexCause::Rekey {
                    strict: self.common.strict_kex,
                    session_id: enc.session_id.clone(),
                },
            },
        );

        kex.kexinit(&mut self.common.packet_writer)?;
        self.kex = SessionKexState::InProgress(kex);
        Ok(())
    }

    fn automatic_rekey_allowed(&self) -> bool {
        !self.kex.active()
            && self
                .common
                .encrypted
                .as_ref()
                .is_some_and(|enc| matches!(enc.state, EncryptedState::Authenticated))
    }

    fn rekey_time_remaining(&self) -> Option<Duration> {
        if cfg!(target_arch = "wasm32") || !self.automatic_rekey_allowed() {
            return None;
        }
        self.common
            .encrypted
            .as_ref()?
            .rekey_time_remaining(&self.common.config.limits, &self.common.packet_writer)
    }

    /// Flush the temporary cleartext buffer into the encryption
    /// buffer. This does *not* flush to the socket.
    fn flush(&mut self) -> Result<(), crate::Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            // Tearing down: get the queued packets (incl. DISCONNECT) out in
            // order, kex or not.
            let is_rekeying = self.kex.active() && !self.common.disconnected;
            let rekey_requested = enc.rekey_wanted; // enc.flush resets rekey_wanted
            if enc.flush(
                &self.common.config.as_ref().limits,
                &mut self.common.packet_writer,
                is_rekeying,
            )? && !self.kex.active()
                && (rekey_requested || matches!(enc.state, EncryptedState::Authenticated))
            {
                self.begin_rekey()?;
            }
        }
        Ok(())
    }

    /// Immediately trigger a session re-key after flushing all pending packets
    pub fn initiate_rekey(&mut self) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            enc.rekey_wanted = true;
            self.flush()?
        }
        Ok(())
    }
}

async fn reply<H: Handler>(
    session: &mut Session,
    handler: &mut H,
    kex_done_signal: &mut Option<oneshot::Sender<KexAnswer<H::Error>>>,
    pkt: &mut IncomingSshPacket,
) -> Result<(), H::Error> {
    if let Some(message_type) = pkt.buffer.first() {
        debug!(
            "< msg type {message_type:?}, seqn {:?}, len {}",
            pkt.seqn.0,
            pkt.buffer.len()
        );
        let strict_kex = match session.kex {
            SessionKexState::InProgress(ref kex) => kex.strict_kex(),
            _ => session.common.strict_kex,
        };
        if strict_kex && session.common.encrypted.is_none() {
            let seqno = pkt.seqn.0 - 1; // was incremented after read()
            validate_server_msg_strict_kex(*message_type, seqno as usize)?;
        }

        if [msg::IGNORE, msg::UNIMPLEMENTED, msg::DEBUG].contains(message_type) {
            return Ok(());
        }
    }

    if pkt.buffer.first() == Some(&msg::KEXINIT) && session.kex == SessionKexState::Idle {
        // Not currently in a rekey but received KEXINIT
        debug!("server has initiated re-key");
        session.begin_rekey()?;
        // Kex will consume the packet right away
    }

    let is_kex_msg = pkt.buffer.first().cloned().map(is_kex_msg).unwrap_or(false);

    // RFC 4253 s7.1: after a KEXINIT, only transport (1-19) and kex (20-49)
    // messages may flow until NEWKEYS. Non-transport messages (>= 50: auth and
    // channel traffic) are the DoS vector -- their replies queue on an
    // unbounded channel that is not drained until the rekey the peer may never
    // finish completes.
    //
    //   * Once the PEER's own KEXINIT has arrived, nothing of theirs is
    //     legitimately still in flight, so such a message is a protocol
    //     violation -- reject it.
    //   * Before it arrives (we initiated the rekey; the peer may not have seen
    //     our KEXINIT yet) their in-flight messages are legal. Handle them as
    //     usual, but bound the total so a peer that stalls the rekey and floods
    //     cannot grow memory without limit. `pending_len` is reset when the
    //     rekey completes (see `begin_rekey` and the kex-done path).
    #[allow(clippy::collapsible_if)]
    if !is_kex_msg && session.common.encrypted.is_some() {
        if let (Some(&msg_type), SessionKexState::InProgress(kex)) =
            (pkt.buffer.first(), &session.kex)
        {
            if msg_type >= msg::USERAUTH_REQUEST {
                if kex.peer_kexinit_received() {
                    return Err(crate::Error::Inconsistent.into());
                }
                // Only the payload of channel data counts against the receive
                // windows that the peer was granted
                let header = match msg_type {
                    msg::CHANNEL_DATA => 9,
                    msg::CHANNEL_EXTENDED_DATA => 13,
                    _ => 0,
                };
                let len = pkt.buffer.len().saturating_sub(header);
                session.pending_len = session.pending_len.saturating_add(len as u64);
                if session.pending_len > session.pending_limit {
                    return Err(crate::Error::Pending.into());
                }
            }
        }
    }

    #[allow(clippy::collapsible_if)]
    if is_kex_msg {
        if let SessionKexState::InProgress(kex) = session.kex.take() {
            let progress = kex.step(Some(pkt), &mut session.common.packet_writer)?;

            match progress {
                KexProgress::NeedsReply { kex, reset_seqn } => {
                    debug!("kex impl continues: {kex:?}");
                    session.kex = SessionKexState::InProgress(kex);
                    if reset_seqn {
                        debug!("kex impl requests seqno reset");
                        session.common.reset_seqn();
                    }
                }
                KexProgress::Done {
                    server_host_key,
                    server_host_certificate,
                    agent_session_binding,
                    newkeys,
                } => {
                    debug!("kex impl has completed");
                    session.common.strict_kex =
                        session.common.strict_kex || newkeys.names.strict_kex();

                    if session.common.encrypted.is_some() {
                        // This is a rekey. Its host identity is checked before
                        // its keys protect any traffic, queued writes or
                        // pending reads: the first identity keeps its verdict,
                        // any other asks the handler again, as the initial
                        // exchange does.
                        let presented = FirstHost::of(
                            server_host_key.as_ref(),
                            server_host_certificate.as_ref(),
                        );
                        if presented.is_some() && presented != session.first_host {
                            let check = match (server_host_certificate, server_host_key) {
                                (Some(certificate), _) => {
                                    handler.check_server_key(&certificate.into()).await?
                                }
                                (None, Some(key)) => {
                                    handler.check_server_key(&key.into()).await?
                                }
                                (None, None) => true,
                            };
                            if !check {
                                return Err(crate::Error::UnknownKey.into());
                            }
                        }
                        handler
                            .kex_done(newkeys.kex.shared_secret_bytes(), &newkeys.names, session)
                            .await?;
                        {
                            let common = &mut session.common;
                            common.newkeys(newkeys);
                            if let Some(enc) = common.encrypted.as_mut() {
                                enc.last_rekey = Instant::now();
                                enc.flush_all_pending_with_writer(
                                    &mut common.packet_writer,
                                    false,
                                )?;
                            }
                        }

                        let mut pending = std::mem::take(&mut session.pending_reads);
                        for p in pending.drain(..) {
                            session.process_packet(handler, &p).await?;
                        }
                        session.pending_reads = pending;
                        session.pending_len = 0;
                    } else {
                        // This is the initial kex
                        // A certificate replaces the key check rather than
                        // adding to it. The key inside a certificate is not
                        // something the client was ever told to trust — asking
                        // about it as well would invite an implementation to
                        // answer yes to the wrong question.
                        let first = FirstHost::of(
                            server_host_key.as_ref(),
                            server_host_certificate.as_ref(),
                        );
                        if let Some(certificate) = server_host_certificate {
                            if !handler.check_server_key(&certificate.into()).await? {
                                return Err(crate::Error::UnknownKey.into());
                            }
                        } else if let Some(server_host_key) = server_host_key {
                            let check = handler.check_server_key(&server_host_key.into()).await?;
                            if !check {
                                return Err(crate::Error::UnknownKey.into());
                            }
                        }
                        session.first_host = first;

                        handler
                            .kex_done(newkeys.kex.shared_secret_bytes(), &newkeys.names, session)
                            .await?;

                        session
                            .common
                            .encrypted(initial_encrypted_state(session), newkeys);

                        if let Some(sender) = kex_done_signal.take() {
                            let _ = sender.send(Ok(agent_session_binding));
                        }
                    }

                    session.kex = SessionKexState::Idle;

                    if session.common.strict_kex {
                        pkt.seqn = Wrapping(0);
                    }

                    debug!("kex done");
                }
            }

            session.flush()?;

            return Ok(());
        }
    }

    session.client_read_encrypted(handler, pkt).await
}

#[cfg(test)]
mod tests {
    mod lifecycle;
    use std::collections::{HashMap, VecDeque};
    #[cfg(feature = "flate2")]
    use std::io::Write;
    use std::num::Wrapping;
    use std::sync::Arc;

    use ssh_encoding::Encode;
    use ssh_key::PrivateKey;
    use tokio::sync::mpsc::channel;

    use super::*;
    use crate::auth::{AuthRequest, Method};
    use crate::compression::{Compression, Decompress};
    use crate::helpers::EncodedExt;
    use crate::kex::{KEXES, NONE};
    use crate::session::{CommonSession, Encrypted, EncryptedState, Exchange};
    use crate::sshbuffer::{PacketWriter, SSHBuffer};
    use crate::{CryptoVec, cipher, mac};

    struct TestHandler;

    impl Handler for TestHandler {
        type Error = crate::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn keyboard_interactive_session() -> (
        Session,
        tokio::sync::mpsc::Sender<Msg>,
        tokio::sync::mpsc::Receiver<Reply>,
    ) {
        let config = Arc::new(Config::default());
        let (sender, receiver) = channel(config.channel_buffer_size);
        let (reply_sender, reply_receiver) = channel(super::AUTH_REPLIES);
        let auth_request = AuthRequest::new(&Method::KeyboardInteractive {
            submethods: String::new(),
        });
        let mut session = Session::new(
            config.window_size,
            CommonSession {
                auth_user: "user".to_owned(),
                auth_attempts: 0,
                auth_method: Some(Method::KeyboardInteractive {
                    submethods: String::new(),
                }),
                remote_to_local: Box::new(cipher::clear::Key),
                encrypted: Some(Encrypted {
                    state: EncryptedState::WaitingAuthRequest(auth_request),
                    exchange: Some(Exchange::default()),
                    kex: KEXES.get(&NONE).unwrap().make(),
                    key: 0,
                    client_mac: mac::NONE,
                    server_mac: mac::NONE,
                    session_id: CryptoVec::new(),
                    channels: HashMap::new(),
                    last_channel_id: Wrapping(0),
                    write: Vec::new(),
                    write_cursor: 0,
                    last_rekey: russh_util::time::Instant::now(),
                    server_compression: Compression::None,
                    client_compression: Compression::None,
                    decompress: Decompress::None,
                    rekey_wanted: false,
                    received_extensions: Vec::new(),
                    extension_info_awaiters: HashMap::new(),
                }),
                config,
                wants_reply: false,
                disconnected: false,
                buffer: Vec::new(),
                strict_kex: false,
                alive_timeouts: 0,
                received_data: false,
                remote_sshid: b"SSH-2.0-test".to_vec(),
                packet_writer: PacketWriter::clear(),
            },
            receiver,
            reply_sender,
        );
        session.pending_auth_requests = 1;
        (session, sender, reply_receiver)
    }

    #[tokio::test]
    async fn native_auth_reply_queue_refuses_without_waiting() {
        let (mut session, _, mut replies) = keyboard_interactive_session();
        let method = Method::GssapiWithMic { mechanism_oids: Vec::new() };
        session.common.encrypted.as_mut().unwrap().state =
            EncryptedState::WaitingAuthRequest(AuthRequest::new(&method));
        let mut packet = vec![msg::USERAUTH_GSSAPI_ERROR];
        1u32.encode(&mut packet).unwrap();
        2u32.encode(&mut packet).unwrap();
        "fixture".encode(&mut packet).unwrap();
        "en".encode(&mut packet).unwrap();
        for _ in 0..AUTH_REPLIES {
            session.process_packet(&mut TestHandler, &packet).await.unwrap();
        }
        assert!(matches!(session.process_packet(&mut TestHandler, &packet).await,
            Err(Error::AuthReplyLimit { maximum: AUTH_REPLIES })));
        for _ in 0..AUTH_REPLIES {
            assert!(matches!(replies.try_recv(), Ok(Reply::AuthGssapiError { .. })));
        }
        assert!(replies.try_recv().is_err());
    }

    #[tokio::test]
    async fn staged_open_returns_capacity_before_send() {
        let (mut session, mut handle) = global_forward_fixture();
        handle.channel_slots = Some(crate::channels::handles::ChannelSlots::new(1));
        let capacity = handle.sender.capacity();
        let held = handle.sender.reserve_many(capacity).await.unwrap();
        let mut ordinary = Box::pin(handle.reserve_channel_open_session());
        assert!(futures::poll!(&mut ordinary).is_pending());
        assert!(matches!(handle.opening(None), Err(Error::ChannelCapacity { .. })));
        drop(ordinary);
        let mut managed = Box::pin(handle.reserve_channel_open_session_managed());
        assert!(futures::poll!(&mut managed).is_pending());
        assert!(matches!(handle.opening(None), Err(Error::ChannelCapacity { .. })));
        drop(managed);
        drop(held);
        let slot = handle.reserve_channel_open_direct_streamlocal("path").await.unwrap();
        assert_eq!(handle.sender.capacity(), capacity - 1);
        drop(slot);
        assert_eq!(handle.sender.capacity(), capacity);
        assert!(session.receiver.try_recv().is_err());
        assert!(handle.opening(None).is_ok());
    }

    #[tokio::test]
    async fn staged_tunnel_keeps_its_owner_until_abandonment_or_retirement() {
        let (mut session, handle) = global_forward_fixture();
        for submit in [false, true] {
            let owner = Arc::new(());
            let retired = Arc::downgrade(&owner);
            let slot = handle.reserve_tcpip("host", 22, "origin", 42, Some(owner)).await.unwrap();
            assert!(retired.upgrade().is_some());
            assert!(session.receiver.try_recv().is_err());
            if submit {
                drop(slot.send(None));
                assert!(retired.upgrade().is_some());
                drop(session.receiver.try_recv().unwrap());
            } else {
                drop(slot);
                assert!(session.receiver.try_recv().is_err());
            }
            assert!(retired.upgrade().is_none());
        }
    }

    #[tokio::test]
    async fn staged_open_receives_original_confirmation_after_enqueue() {
        let (mut session, handle) = global_forward_fixture();
        let slot = handle.reserve_channel_open_direct_tcpip("host", 22, "origin", 42).await.unwrap();
        assert!(session.receiver.try_recv().is_err());
        let confirmation = slot.send(None);
        let msg = session.receiver.try_recv().unwrap();
        assert!(matches!(&msg, Msg::ChannelOpenDirectTcpIp {
            host_to_connect, port_to_connect: 22, originator_address, originator_port: 42, ..
        } if host_to_connect == "host" && originator_address == "origin"));
        session.handle_msg(msg).unwrap();
        let id = *session.channels.keys().next().unwrap();
        session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
        assert_eq!(confirmation.await.unwrap().unwrap().id(), id);
        assert!(session.receiver.try_recv().is_err());
        drop(session);
        assert!(matches!(handle.reserve_channel_open_session().await, Err(Error::SendError)));
    }

    #[tokio::test]
    async fn native_channel_slot_follows_pending_open_holds() {
        let (_, mut handle) = global_forward_fixture();
        handle.channel_slots = Some(crate::channels::handles::ChannelSlots::new(1));
        let (native, opening, _reader) = handle.opening(None).unwrap();
        assert!(matches!(handle.opening(None), Err(Error::ChannelCapacity { maximum: 1 })));
        drop(opening);
        assert!(matches!(handle.opening(None), Err(Error::ChannelCapacity { maximum: 1 })));
        drop(native);
        assert!(handle.opening(None).is_ok());
    }

    #[tokio::test]
    async fn native_keepalive_keeps_one_real_fifo_position() {
        let (mut session, _) = global_forward_fixture();
        session.send_keepalive(false).unwrap();
        assert!(session.open_global_requests.is_empty());
        session.send_keepalive(true).unwrap();
        session.send_keepalive(true).unwrap();
        assert_eq!(session.open_global_requests.len(), 1);
        session.process_packet(&mut TestHandler, &[msg::REQUEST_FAILURE]).await.unwrap();
        assert!(session.open_global_requests.is_empty());
        session.send_keepalive(true).unwrap();
        assert_eq!(session.open_global_requests.len(), 1);
    }

    fn global_forward_fixture() -> (Session, Handle<TestHandler>) {
        let (mut session, sender, receiver) = keyboard_interactive_session();
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let (abort, _) = futures::future::AbortHandle::new_pair();
        let handle = Handle {
            managed_close: Arc::new(tokio::sync::Notify::new()),
            sender,
            receiver,
            channel_slots: session.channel_slots.clone(),
            maximum_outbound_channel_packet_size: u32::MAX,
            abort,
            join: russh_util::runtime::spawn(async { Ok(()) }),
            channel_buffer_size: 8,
            agent_session_binding: None,
        };
        (session, handle)
    }
    async fn enqueue_global_forwards(
        handle: &Handle<TestHandler>,
    ) -> Vec<oneshot::Receiver<Result<u32, crate::Error>>> {
        let mut replies = Vec::new();
        let (send, receive) = oneshot::channel();
        handle
            .tcpip_forward_with_reply("localhost", 0, move |result| {
                let _ = send.send(result);
            })
            .await
            .unwrap();
        replies.push(receive);
        let (send, receive) = oneshot::channel();
        handle
            .cancel_tcpip_forward_with_reply("localhost", 4000, move |result| {
                let _ = send.send(result.map(|()| 0));
            })
            .await
            .unwrap();
        replies.push(receive);
        let (send, receive) = oneshot::channel();
        handle
            .streamlocal_forward_with_reply("/fixture", move |result| {
                let _ = send.send(result.map(|()| 0));
            })
            .await
            .unwrap();
        replies.push(receive);
        let (send, receive) = oneshot::channel();
        handle
            .cancel_streamlocal_forward_with_reply("/fixture", move |result| {
                let _ = send.send(result.map(|()| 0));
            })
            .await
            .unwrap();
        replies.push(receive);
        replies
    }

    #[tokio::test]
    async fn global_forward_completion_success_and_refusal_consume_the_original_fifo() {
        for success in [true, false] {
            let (mut session, handle) = global_forward_fixture();
            let replies = enqueue_global_forwards(&handle).await;
            for _ in 0..4 {
                let message = session.receiver.try_recv().unwrap();
                session.handle_msg(message).unwrap();
            }
            assert_eq!(session.open_global_requests.len(), 4);
            for (index, mut reply) in replies.into_iter().enumerate() {
                let mut packet = vec![if success {
                    crate::msg::REQUEST_SUCCESS
                } else {
                    crate::msg::REQUEST_FAILURE
                }];
                if success && index == 0 {
                    4000u32.encode(&mut packet).unwrap();
                }
                session
                    .process_packet(&mut TestHandler, &packet)
                    .await
                    .unwrap();
                let result = reply.try_recv().unwrap();
                if success {
                    assert_eq!(result.unwrap(), if index == 0 { 4000 } else { 0 });
                } else {
                    assert!(matches!(result, Err(crate::Error::RequestDenied)));
                }
                assert_eq!(session.open_global_requests.len(), 3 - index);
            }
        }
    }

    #[tokio::test]
    async fn global_forward_completion_original_retirement_is_disconnect_not_refusal() {
        for dispatched in [true, false] {
            let (mut session, handle) = global_forward_fixture();
            let replies = enqueue_global_forwards(&handle).await;
            if dispatched {
                for _ in 0..4 {
                    let message = session.receiver.try_recv().unwrap();
                    session.handle_msg(message).unwrap();
                }
            }
            // Both native FIFO retirement and native admission-queue retirement
            // consume the same one-shot sink, without fabricating peer refusal.
            drop(session);
            for mut reply in replies {
                assert!(matches!(
                    reply.try_recv().unwrap(),
                    Err(crate::Error::Disconnect)
                ));
            }
        }
    }

    #[tokio::test]
    async fn global_forward_completion_keeps_admission_error_and_malformed_success() {
        let (mut session, handle) = global_forward_fixture();
        session.receiver.close();
        let (send, mut receive) = oneshot::channel();
        let result = handle
            .tcpip_forward_with_reply("localhost", 0, move |result| {
                let _ = send.send(result);
            })
            .await;
        assert!(matches!(result, Err(crate::Error::SendError)));
        assert!(matches!(
            receive.try_recv().unwrap(),
            Err(crate::Error::SendError)
        ));

        let (mut session, handle) = global_forward_fixture();
        let (send, mut receive) = oneshot::channel();
        handle
            .tcpip_forward_with_reply("localhost", 0, move |result| {
                let _ = send.send(result);
            })
            .await
            .unwrap();
        let message = session.receiver.try_recv().unwrap();
        session.handle_msg(message).unwrap();
        assert!(
            session
                .process_packet(&mut TestHandler, &[crate::msg::REQUEST_SUCCESS, 0])
                .await
                .is_err()
        );
        assert!(matches!(
            receive.try_recv().unwrap(),
            Err(crate::Error::Disconnect)
        ));
    }

    #[tokio::test]
    async fn global_forward_completion_convenience_cancellation_keeps_fifo_correlation() {
        let (mut session, handle) = global_forward_fixture();
        let mut departed = Box::pin(handle.tcpip_forward("localhost", 0));
        assert!(futures::poll!(&mut departed).is_pending());
        drop(departed);
        let message = session.receiver.try_recv().unwrap();
        session.handle_msg(message).unwrap();
        let (send, mut receive) = oneshot::channel();
        handle
            .cancel_tcpip_forward_with_reply("localhost", 4000, move |result| {
                let _ = send.send(result);
            })
            .await
            .unwrap();
        let message = session.receiver.try_recv().unwrap();
        session.handle_msg(message).unwrap();
        let mut packet = vec![crate::msg::REQUEST_SUCCESS];
        4000u32.encode(&mut packet).unwrap();
        session
            .process_packet(&mut TestHandler, &packet)
            .await
            .unwrap();
        assert!(matches!(
            receive.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        session
            .process_packet(&mut TestHandler, &[crate::msg::REQUEST_SUCCESS])
            .await
            .unwrap();
        assert!(receive.try_recv().unwrap().is_ok());
        assert!(session.open_global_requests.is_empty());
    }

    #[tokio::test]
    #[allow(clippy::panic)] // An unexpected decoded reply must fail this native regression.
    async fn w1d3_correlated_open_failures_keep_all_peer_fields_through_confirmation() {
        let (mut session, sender, receiver) = keyboard_interactive_session();
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let (abort, _) = futures::future::AbortHandle::new_pair();
        let handle = Handle::<TestHandler> {
            channel_slots: None,
            maximum_outbound_channel_packet_size: u32::MAX,
            managed_close: Arc::new(tokio::sync::Notify::new()),
            sender,
            receiver,
            join: russh_util::runtime::spawn(async { Ok(()) }),
            abort,
            channel_buffer_size: 8,
            agent_session_binding: None,
        };
        let mut pending = Vec::new();
        for _ in 0..2 {
            let id = session.common.encrypted.as_mut().unwrap().new_channel(65536, 32768);
            let (native, opening, receiver) = handle.opening(None).unwrap();
            let window = native.window_size().clone();
            session.channels.insert(id, native);
            pending.push((id, receiver, opening, window));
        }
        for (index, (id, _, _, _)) in pending.iter().enumerate().rev() {
            let mut packet = vec![crate::msg::CHANNEL_OPEN_FAILURE];
            id.encode(&mut packet).unwrap();
            (if index == 0 { 2u32 } else { 9876u32 }).encode(&mut packet).unwrap();
            (if index == 0 { "peer route refused" } else { "" }).encode(&mut packet).unwrap();
            (if index == 0 { "fr" } else { "" }).encode(&mut packet).unwrap();
            session.process_packet(&mut TestHandler, &packet).await.unwrap();
        }
        for (index, (_, receiver, opening, window)) in pending.into_iter().enumerate() {
            let result = handle.wait_channel_confirmation(receiver, opening, window).await;
            let Err(crate::Error::ChannelOpenFailure(info)) = result else {
                panic!("expected the correlated OPEN refusal");
            };
            assert_eq!(info.reason_code, if index == 0 { 2 } else { 9876 });
            assert_eq!(info.description, if index == 0 { "peer route refused" } else { "" });
            assert_eq!(info.language, if index == 0 { "fr" } else { "" });
        }
    }

    #[tokio::test]
    #[allow(clippy::panic)] // An unexpected decoded reply must fail this native regression.
    async fn w1d3_auth_failure_hook_keeps_unknown_names_before_the_reply() {
        struct Taking {
            heard: Option<(Vec<String>, bool)>,
        }
        impl Handler for Taking {
            type Error = crate::Error;
            async fn auth_failure(
                &mut self,
                methods: &[String],
                partial_success: bool,
                _: &mut Session,
            ) -> Result<(), Self::Error> {
                self.heard = Some((methods.to_vec(), partial_success));
                Ok(())
            }
        }
        let (mut session, _sender, mut replies) = keyboard_interactive_session();
        let mut packet = vec![crate::msg::USERAUTH_FAILURE];
        "unknown@peer,password".encode(&mut packet).unwrap();
        1u8.encode(&mut packet).unwrap();
        let mut handler = Taking { heard: None };
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(handler.heard, Some((vec!["unknown@peer".into(), "password".into()], true)));
        let Reply::AuthFailure { proceed_with_methods, partial_success } = replies.try_recv().unwrap() else {
            panic!("expected USERAUTH_FAILURE");
        };
        assert!(partial_success);
        assert_eq!(&*proceed_with_methods, &[crate::MethodKind::Password]);
    }

    const HOSTKEYS_SESSION_ID: &[u8] = b"hostkeys-session-id";

    /// An authenticated session with one outstanding `hostkeys-prove-00` request.
    fn hostkeys_prove_session() -> (
        Session,
        tokio::sync::mpsc::Sender<Msg>,
        oneshot::Receiver<Result<(), crate::Error>>,
        PrivateKey,
    ) {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state = EncryptedState::Authenticated;
        enc.session_id = CryptoVec::from(HOSTKEYS_SESSION_ID);
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let (reply_channel, reply) = oneshot::channel();
        session
            .request_hostkeys_prove(reply_channel, vec![host_key.public_key().clone()])
            .unwrap();
        (session, sender, reply, host_key)
    }

    /// `SSH_MSG_REQUEST_SUCCESS` carrying one signature over the given session id.
    fn hostkeys_proof_packet(host_key: &PrivateKey, session_id: &[u8]) -> Vec<u8> {
        let mut signed = Vec::new();
        "hostkeys-prove-00@openssh.com".encode(&mut signed).unwrap();
        session_id.encode(&mut signed).unwrap();
        host_key
            .public_key()
            .to_bytes()
            .unwrap()
            .encode(&mut signed)
            .unwrap();
        let signature: ssh_key::Signature = signature::Signer::try_sign(host_key, &signed).unwrap();

        let mut packet = vec![crate::msg::REQUEST_SUCCESS];
        signature.encoded().unwrap().encode(&mut packet).unwrap();
        packet
    }

    #[test]
    fn hostkeys_prove_request_encodes_every_key_blob() {
        let (session, _sender, _reply, host_key) = hostkeys_prove_session();

        let written = session.common.encrypted.as_ref().unwrap().write.to_vec();
        let packet_len = u32::from_be_bytes(written[..4].try_into().unwrap()) as usize;
        let mut payload = Decoder::new(&written[4..4 + packet_len]).unwrap();

        assert_eq!(
            u8::decode(&mut payload).unwrap(),
            crate::msg::GLOBAL_REQUEST
        );
        assert_eq!(
            String::decode(&mut payload).unwrap(),
            "hostkeys-prove-00@openssh.com"
        );
        assert_eq!(
            u8::decode(&mut payload).unwrap(),
            1,
            "want_reply must be set"
        );
        assert_eq!(
            Vec::<u8>::decode(&mut payload).unwrap(),
            host_key.public_key().to_bytes().unwrap()
        );
        assert!(payload.is_finished());

        assert!(matches!(
            session.open_global_requests.front(),
            Some(GlobalRequestResponse::HostKeysProve { .. })
        ));
    }

    #[test]
    fn hostkeys_prove_empty_key_list_resolves_without_a_request() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        let (reply_channel, mut reply) = oneshot::channel();
        session
            .request_hostkeys_prove(reply_channel, vec![])
            .unwrap();

        assert!(matches!(reply.try_recv(), Ok(Ok(()))));
        assert!(session.common.encrypted.as_ref().unwrap().write.is_empty());
        assert!(session.open_global_requests.is_empty());
    }

    #[tokio::test]
    async fn unsolicited_userauth_failure_is_rejected() {
        let (mut session, _sender, mut replies) = keyboard_interactive_session();
        let mut packet = vec![msg::USERAUTH_FAILURE];
        "password".encode(&mut packet).unwrap();
        0u8.encode(&mut packet).unwrap();

        session
            .process_packet(&mut TestHandler, &packet)
            .await
            .unwrap();
        assert!(matches!(
            session.process_packet(&mut TestHandler, &packet).await,
            Err(crate::Error::Inconsistent)
        ));
        assert!(matches!(replies.try_recv(), Ok(Reply::AuthFailure { .. })));
        assert!(replies.try_recv().is_err());
    }

    #[tokio::test]
    async fn third_ext_info_is_rejected() {
        let (mut session, _sender, _reply) = keyboard_interactive_session();
        let mut packet = vec![msg::EXT_INFO];
        1u32.encode(&mut packet).unwrap();
        "x".encode(&mut packet).unwrap();
        b"".as_slice().encode(&mut packet).unwrap();

        for _ in 0..2 {
            session
                .process_packet(&mut TestHandler, &packet)
                .await
                .unwrap();
        }
        assert!(session
            .process_packet(&mut TestHandler, &packet)
            .await
            .is_err());
        assert_eq!(
            session.common.encrypted.as_ref().unwrap().received_extensions.len(),
            2
        );
    }

    #[tokio::test]
    async fn hostkeys_prove_reply_verifies_signature() {
        let (mut session, _sender, mut reply, host_key) = hostkeys_prove_session();
        let packet = hostkeys_proof_packet(&host_key, HOSTKEYS_SESSION_ID);
        session
            .process_packet(&mut TestHandler, &packet)
            .await
            .unwrap();

        assert!(matches!(reply.try_recv(), Ok(Ok(()))));
        assert!(session.open_global_requests.is_empty());
    }

    #[tokio::test]
    async fn hostkeys_prove_reply_rejects_signature_over_other_session() {
        let (mut session, _sender, mut reply, host_key) = hostkeys_prove_session();
        let packet = hostkeys_proof_packet(&host_key, b"some-other-session");
        session
            .process_packet(&mut TestHandler, &packet)
            .await
            .unwrap();

        assert!(matches!(
            reply.try_recv(),
            Ok(Err(crate::Error::WrongServerSig))
        ));
    }

    #[tokio::test]
    async fn hostkeys_prove_reply_rejects_missing_signature() {
        let (mut session, _sender, mut reply, _host_key) = hostkeys_prove_session();
        session
            .process_packet(&mut TestHandler, &[crate::msg::REQUEST_SUCCESS])
            .await
            .unwrap();

        assert!(matches!(reply.try_recv(), Ok(Err(_))));
    }

    #[tokio::test]
    async fn hostkeys_prove_failure_reply_is_denied() {
        let (mut session, _sender, mut reply, _host_key) = hostkeys_prove_session();
        session
            .process_packet(&mut TestHandler, &[crate::msg::REQUEST_FAILURE])
            .await
            .unwrap();

        assert!(matches!(
            reply.try_recv(),
            Ok(Err(crate::Error::RequestDenied))
        ));
    }

    #[tokio::test]
    async fn global_request_is_answered_only_if_it_wants_a_reply() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        for want_reply in [0, 1] {
            let packet = [msg::GLOBAL_REQUEST, 0, 0, 0, 1, b'x', want_reply];
            session
                .process_packet(&mut TestHandler, &packet)
                .await
                .unwrap();
        }
        assert_eq!(
            session.common.encrypted.as_ref().unwrap().write,
            [0, 0, 0, 1, msg::REQUEST_FAILURE]
        );
    }

    /// `keyboard_interactive_session` negotiates the `none` kex, which cannot
    /// be repeated; swap in one that can and install `limits`.
    fn allow_rekey(session: &mut Session, limits: crate::Limits) {
        Arc::get_mut(&mut session.common.config).unwrap().limits = limits;
        session.common.encrypted.as_mut().unwrap().kex =
            KEXES.get(&crate::kex::CURVE25519).unwrap().make();
    }

    #[tokio::test]
    async fn rekey_allows_all_inflight_windows_and_limits_control_traffic() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        allow_rekey(&mut session, crate::Limits::default());
        Arc::get_mut(&mut session.common.config).unwrap().window_size = 32;
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state = EncryptedState::Authenticated;
        let channels = [(); 3].map(|_| {
            let id = enc.new_channel(32, 32);
            enc.channels.get_mut(&id).unwrap().confirmed = true;
            id
        });
        session.initiate_rekey().unwrap();
        for (index, id) in channels.into_iter().enumerate() {
            let extended = index == 1;
            let mut buffer = vec![if extended { msg::CHANNEL_EXTENDED_DATA } else { msg::CHANNEL_DATA }];
            id.encode(&mut buffer).unwrap();
            if extended {
                1u32.encode(&mut buffer).unwrap();
            }
            32u32.encode(&mut buffer).unwrap();
            buffer.extend_from_slice(&[0; 32]);
            let mut pkt = IncomingSshPacket { buffer, seqn: Wrapping(0) };
            super::reply(&mut session, &mut TestHandler, &mut None, &mut pkt).await.unwrap();
        }
        assert_eq!(session.pending_len, 96);
        assert_eq!(session.pending_limit, 192);
        let mut pkt = IncomingSshPacket {
            buffer: vec![msg::GLOBAL_REQUEST, 0, 0, 0, 1, b'x', 0],
            seqn: Wrapping(0),
        };
        for _ in 0..13 {
            super::reply(&mut session, &mut TestHandler, &mut None, &mut pkt).await.unwrap();
        }
        assert!(matches!(
            super::reply(&mut session, &mut TestHandler, &mut None, &mut pkt).await,
            Err(crate::Error::Pending)
        ));
    }

    #[test]
    fn limit_triggered_rekey_waits_for_authentication() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        allow_rekey(&mut session, crate::Limits::new(0, 0, Duration::from_secs(3600)));

        session.flush().unwrap();
        assert!(!session.kex.active(), "write limit hit before authentication");
        assert_eq!(session.rekey_time_remaining(), None);

        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        assert_eq!(session.rekey_time_remaining(), Some(Duration::ZERO));
        session.flush().unwrap();
        assert!(session.kex.active());
    }

    #[test]
    fn explicit_rekey_is_not_gated_on_authentication() {
        // `keyboard_interactive_session` is still waiting for authentication.
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        allow_rekey(&mut session, crate::Limits::default());

        session.initiate_rekey().unwrap();
        assert!(session.kex.active());
    }

    /// Drives the client event loop on one end of an in-memory stream and
    /// returns the type of the first packet it writes.
    async fn first_packet_from_event_loop(
        mut session: Session,
        peer: &mut tokio::io::DuplexStream,
        stream: tokio::io::DuplexStream,
    ) -> Option<u8> {
        let (stream_read, mut stream_write) = SshRead::new(stream).split();
        let mut handler = TestHandler;
        let mut kex_done_signal = None;
        let event_loop = session.run_inner(
            stream_read,
            &mut stream_write,
            &mut handler,
            &mut kex_done_signal,
        );
        tokio::pin!(event_loop);
        let mut buffer = SSHBuffer::new();
        let mut opening_key = cipher::clear::Key;
        let packet = cipher::read(peer, &mut buffer, &mut opening_key);
        tokio::select! {
            r = &mut event_loop => panic!("event loop ended before rekeying: {:?}", r.map(drop)),
            r = tokio::time::timeout(Duration::from_secs(5), packet) => {
                r.ok()?.unwrap();
                buffer.buffer.get(5).copied()
            }
        }
    }

    #[tokio::test]
    async fn read_limit_starts_rekey_from_the_event_loop() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 16, Duration::from_secs(3600)),
        );
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let mut ignore = PacketWriter::clear();
        ignore.packet_raw(&[msg::IGNORE; 32]).unwrap();
        peer.write_all(&ignore.buffer().buffer).await.unwrap();

        assert_eq!(
            first_packet_from_event_loop(session, &mut peer, stream).await,
            Some(msg::KEXINIT)
        );
    }

    #[tokio::test]
    async fn time_limit_starts_rekey_from_the_event_loop() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 1 << 30, Duration::from_millis(50)),
        );
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);

        assert_eq!(
            first_packet_from_event_loop(session, &mut peer, stream).await,
            Some(msg::KEXINIT)
        );
    }

    #[cfg(feature = "flate2")]
    fn authenticated_session() -> Session {
        let config = Arc::new(Config::default());
        let (receiver_sender, receiver) = channel(config.channel_buffer_size);
        let (reply_sender, _) = channel(super::AUTH_REPLIES);
        let mut session = Session::new(
            config.window_size,
            CommonSession {
                auth_user: String::new(),
                auth_attempts: 0,
                auth_method: None,
                remote_to_local: Box::new(cipher::clear::Key),
                encrypted: Some(Encrypted {
                    state: EncryptedState::Authenticated,
                    exchange: Some(Exchange::default()),
                    kex: KEXES.get(&NONE).unwrap().make(),
                    key: 0,
                    client_mac: mac::NONE,
                    server_mac: mac::NONE,
                    session_id: CryptoVec::new(),
                    channels: HashMap::new(),
                    last_channel_id: Wrapping(0),
                    write: Vec::new(),
                    write_cursor: 0,
                    last_rekey: russh_util::time::Instant::now(),
                    server_compression: Compression::None,
                    client_compression: Compression::None,
                    decompress: Decompress::Zlib(flate2::Decompress::new(true)),
                    rekey_wanted: false,
                    received_extensions: Vec::new(),
                    extension_info_awaiters: HashMap::new(),
                }),
                config,
                wants_reply: false,
                disconnected: false,
                buffer: Vec::new(),
                strict_kex: false,
                alive_timeouts: 0,
                received_data: false,
                remote_sshid: b"SSH-2.0-test".to_vec(),
                packet_writer: PacketWriter::clear(),
            },
            receiver,
            reply_sender,
        );
        session.open_global_requests = VecDeque::new();
        let _ = receiver_sender;
        session
    }

    fn oversized_prompt_count_packet() -> Vec<u8> {
        let mut packet = Vec::new();
        msg::USERAUTH_INFO_REQUEST_OR_USERAUTH_PK_OK
            .encode(&mut packet)
            .unwrap();
        "name".encode(&mut packet).unwrap();
        "instructions".encode(&mut packet).unwrap();
        "".encode(&mut packet).unwrap();
        u32::MAX.encode(&mut packet).unwrap();
        packet
    }

    #[tokio::test]
    async fn oversized_keyboard_interactive_prompt_count_is_rejected() {
        let (mut session, _sender, mut replies) = keyboard_interactive_session();
        let mut handler = TestHandler;
        let err = session
            .process_packet(&mut handler, &oversized_prompt_count_packet())
            .await
            .expect_err("malformed prompt count must fail");

        assert!(matches!(err, crate::Error::Inconsistent));
        assert!(
            replies.try_recv().is_err(),
            "malformed packet must not emit a reply"
        );
    }

    #[cfg(feature = "flate2")]
    fn compressed_debug_payload(payload_len: usize) -> Vec<u8> {
        let mut payload = vec![b'A'; payload_len];
        payload[0] = crate::msg::DEBUG;

        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&payload).unwrap();
        encoder.flush().unwrap();
        let compressed = encoder.get_ref().clone();
        assert!(compressed.len() < 256 * 1024);
        compressed
    }

    #[cfg(feature = "flate2")]
    fn incoming_packet(compressed: Vec<u8>) -> SSHBuffer {
        let mut buffer = SSHBuffer::new();
        buffer.buffer.extend_from_slice(&[0; 5]);
        buffer.buffer.extend_from_slice(&compressed);
        buffer
    }

    #[cfg(feature = "flate2")]
    #[tokio::test]
    async fn compressed_debug_is_ignored_after_client_parses_it() {
        let mut session = authenticated_session();
        let mut handler = TestHandler;
        let mut kex_done_signal = None;
        let buffer = incoming_packet(compressed_debug_payload(200 * 1024));
        let mut pkt: IncomingSshPacket = session.maybe_decompress(&buffer).unwrap();

        super::reply(&mut session, &mut handler, &mut kex_done_signal, &mut pkt)
            .await
            .unwrap();

        assert!(!session.common.disconnected);
    }

    #[cfg(feature = "flate2")]
    #[test]
    fn oversized_compressed_debug_is_rejected_before_client_ignores_it() {
        let mut session = authenticated_session();
        let oversized = crate::cipher::MAXIMUM_DECOMPRESSED_PACKET_LEN + 1024;
        let buffer = incoming_packet(compressed_debug_payload(oversized));

        let err = session.maybe_decompress(&buffer).unwrap_err();
        assert!(
            matches!(err, crate::Error::PacketSize(len) if len > crate::cipher::MAXIMUM_DECOMPRESSED_PACKET_LEN)
        );
    }

    /// An established, inboxed channel registered with the engine, whose peer
    /// window is `outbound_window`.
    fn released_test_channel(
        session: &mut Session,
        sender: &tokio::sync::mpsc::Sender<Msg>,
        outbound_window: u32,
    ) -> Channel<Msg> {
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state = EncryptedState::Authenticated;
        let id = enc.new_channel(64, 32);
        let params = enc.channels.get_mut(&id).unwrap();
        params.confirmed = true;
        params.recipient_channel = id.0 + 100;
        params.recipient_maximum_packet_size = 32;
        params.recipient_window_size = outbound_window;
        let (mut channel, mut reference) =
            Channel::new(id, sender.clone(), 32, outbound_window, 2, session.managed_close.clone());
        let inbox = crate::channels::inbox::Inbox::new(session.managed_close.clone(), 2);
        channel.read_half.inbox = Some(inbox.clone());
        reference.inbox = Some(inbox);
        session.register_channel(id, reference).unwrap();
        channel
    }

    #[tokio::test]
    async fn a_released_stream_keeps_its_owner_through_the_fence_and_native_pending_data() {
        let (mut session, handle) = global_forward_fixture();
        let owner = Arc::new(());
        let retired = Arc::downgrade(&owner);
        // The owner attaches where channel_open_direct_tcpip_with_owner attaches it.
        let (native, opening, receiver) = handle.opening(Some(owner)).unwrap();
        let window = native.window_size().clone();
        let id = session.common.encrypted.as_mut().unwrap().new_channel(65536, 32768);
        session.register_channel(id, native).unwrap();
        // The peer confirms with no send window, so the data below stays queued.
        let mut packet = Vec::new();
        msg::CHANNEL_OPEN_CONFIRMATION.encode(&mut packet).unwrap();
        id.encode(&mut packet).unwrap();
        (id.0 + 100).encode(&mut packet).unwrap();
        0u32.encode(&mut packet).unwrap();
        32u32.encode(&mut packet).unwrap();
        session.process_packet(&mut TestHandler, &packet).await.unwrap();
        let channel = handle.wait_channel_confirmation(receiver, opening, window).await.unwrap().unwrap();
        session.handle_msg(Msg::Channel(id, ChannelMsg::Data {
            data: bytes::Bytes::from_static(b"queued native work"),
        })).unwrap();
        handle.sender.try_send(Msg::Channel(id, ChannelMsg::Eof)).unwrap();
        drop(channel.into_stream());
        session.close_released_channels(|_, window| window).unwrap();
        assert!(session.channels.contains_key(&id));
        assert!(retired.upgrade().is_some());
        let msg = session.receiver.recv().await.unwrap();
        session.handle_app_msg(AppQueue::Outbound, msg).unwrap();
        session.close_released_channels(|_, window| window).unwrap();
        assert!(!session.channels.contains_key(&id));
        let enc = session.common.encrypted.as_mut().unwrap();
        assert!(enc.channels[&id].pending_close);
        assert!(retired.upgrade().is_some());
        enc.receive_close(id).unwrap();
        assert!(!enc.channels.contains_key(&id));
        assert!(retired.upgrade().is_none());
    }

    #[tokio::test]
    async fn a_channel_closing_behind_pending_data_still_credits_what_arrives() {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let channel = released_test_channel(&mut session, &sender, 0);
        let id = channel.id();
        session
            .handle_msg(Msg::Channel(id, ChannelMsg::Data { data: bytes::Bytes::from_static(b"unsent output") }))
            .unwrap();
        drop(channel);
        session.close_released_channels(|_, window| window).unwrap();
        let enc = session.common.encrypted.as_ref().unwrap();
        assert!(enc.channels[&id].pending_close && !enc.channels[&id].close_sent);
        let mut packet = Vec::new();
        msg::CHANNEL_DATA.encode(&mut packet).unwrap();
        id.encode(&mut packet).unwrap();
        [7u8; 64][..].encode(&mut packet).unwrap();
        session.process_packet(&mut TestHandler, &packet).await.unwrap();
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].sender_window_size, 64);
    }

    #[tokio::test]
    async fn an_overflowed_channel_waiting_at_its_fence_still_credits_what_arrives() {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let channel = released_test_channel(&mut session, &sender, 0);
        let id = channel.id();
        // The reader stays; the peer floods controls past the inbox limit while
        // an EOF the program queued keeps the fence ahead.
        sender.try_send(Msg::Channel(id, ChannelMsg::Eof)).unwrap();
        let inbox = session.channels[&id].inbox.clone().unwrap();
        while !inbox.overflowed() {
            let _ = inbox.send(ChannelMsg::XonXoff { client_can_do: false });
        }
        session.close_released_channels(|_, window| window).unwrap();
        assert!(session.channels.contains_key(&id));
        let mut packet = Vec::new();
        msg::CHANNEL_DATA.encode(&mut packet).unwrap();
        id.encode(&mut packet).unwrap();
        [7u8; 64][..].encode(&mut packet).unwrap();
        session.process_packet(&mut TestHandler, &packet).await.unwrap();
        session.close_released_channels(|_, window| window).unwrap();
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].sender_window_size, 64);
        drop(channel);
    }

    #[tokio::test]
    async fn a_managed_channel_let_go_is_cancelled_though_its_holds_drop_first() {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let channel = released_test_channel(&mut session, &sender, 0);
        let id = channel.id();
        let guard = crate::channels::managed::CloseGuard::new(session.managed_close.clone());
        session.channels.get_mut(&id).unwrap().managed_close = Some(guard.flag.clone());
        session
            .handle_msg(Msg::Channel(id, ChannelMsg::Data { data: bytes::Bytes::from_static(b"managed output") }))
            .unwrap();
        // A managed channel drops its channel before its guard; the engine may
        // run between the two.
        drop(channel);
        session.close_released_channels(|_, window| window).unwrap();
        drop(guard);
        session.close_released_channels(|_, window| window).unwrap();
        let params = &session.common.encrypted.as_ref().unwrap().channels[&id];
        assert!(params.close_sent && params.pending_data.is_empty());
    }

    fn pending_messages(session: &Session, id: ChannelId) -> usize {
        session.common.encrypted.as_ref().unwrap().channels[&id].pending_data.len()
    }

    #[tokio::test]
    async fn releases_never_take_messages_past_a_blocked_siblings_window() {
        let (mut session, _sender, _replies) = keyboard_interactive_session();
        let (outbound, receiver) = channel(2);
        let (inbound, inbound_receiver) = channel(2);
        session.receiver = receiver;
        session.inbound_channel_receiver = inbound_receiver;
        // A sibling on each application queue, held by a closed peer window,
        // with data written past it by id.
        let held = released_test_channel(&mut session, &outbound, 0);
        let held_inbound = released_test_channel(&mut session, &inbound, 0);
        for (id, queue) in [(held.id(), &outbound), (held_inbound.id(), &inbound)] {
            session
                .handle_msg(Msg::Channel(id, ChannelMsg::Data { data: bytes::Bytes::from(vec![1; 64]) }))
                .unwrap();
            while queue
                .try_send(Msg::Channel(id, ChannelMsg::Data { data: bytes::Bytes::from(vec![2; 64]) }))
                .is_ok()
            {}
        }
        for _ in 0..8 {
            let released = released_test_channel(&mut session, &outbound, 32);
            let id = released.id();
            drop(released);
            session.close_released_channels(|_, window| window).unwrap();
            assert_eq!(pending_messages(&session, held.id()), 1);
            assert_eq!(pending_messages(&session, held_inbound.id()), 1);
            assert_eq!((session.receiver.len(), session.inbound_channel_receiver.len()), (2, 2));
            assert!(!session.common.encrypted.as_ref().unwrap().channels[&id].close_sent);
        }
    }

    #[tokio::test]
    async fn a_window_adjust_never_lets_writers_queue_past_the_window() {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let channel = released_test_channel(&mut session, &sender, 64);
        let id = channel.id();
        // The whole window is queued, not yet taken by the engine, when the
        // peer adds 32 bytes to it.
        channel.data_bytes(bytes::Bytes::from(vec![1; 64])).await.unwrap();
        let mut packet = Vec::new();
        msg::CHANNEL_WINDOW_ADJUST.encode(&mut packet).unwrap();
        id.encode(&mut packet).unwrap();
        32u32.encode(&mut packet).unwrap();
        session.process_packet(&mut TestHandler, &packet).await.unwrap();

        // Writers may queue the 32 bytes added, and no more.
        let mut write = Box::pin(channel.data_bytes(bytes::Bytes::from(vec![2; 96])));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        while let Ok(queued) = session.receiver.try_recv() {
            session.handle_app_msg(AppQueue::Outbound, queued).unwrap();
        }
        // Nothing waits beyond the window, so the session's outbound queue
        // stays open to every other channel.
        assert!(!session.common.has_any_pending_data());
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].recipient_window_size, 0);
    }

    /// A pending open as the Handle starts one, registered with the session.
    fn pending_open(
        session: &mut Session,
        handle: &Handle<TestHandler>,
    ) -> (ChannelId, Receiver<ChannelMsg>, Opening, SendCredit) {
        let (native, opening, receiver) = handle.opening(None).unwrap();
        let window = native.window_size().clone();
        let id = session.common.encrypted.as_mut().unwrap().new_channel(65536, 32768);
        session.register_channel(id, native).unwrap();
        (id, receiver, opening, window)
    }

    fn open_confirmation(id: ChannelId, window: u32) -> Vec<u8> {
        let mut packet = Vec::new();
        msg::CHANNEL_OPEN_CONFIRMATION.encode(&mut packet).unwrap();
        id.encode(&mut packet).unwrap();
        (id.0 + 100).encode(&mut packet).unwrap();
        window.encode(&mut packet).unwrap();
        32u32.encode(&mut packet).unwrap();
        packet
    }

    #[tokio::test]
    async fn a_first_open_confirmation_completes_the_open_with_its_window() {
        let (mut session, handle) = global_forward_fixture();
        let (id, receiver, opening, window) = pending_open(&mut session, &handle);
        session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
        let channel = handle.wait_channel_confirmation(receiver, opening, window).await.unwrap().unwrap();
        assert_eq!(channel.id(), id);
        assert!(session.common.is_established_channel(id));
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].recipient_window_size, 64);
        // Writers may queue the confirmed window, and no more.
        let mut write = Box::pin(channel.data_bytes(bytes::Bytes::from(vec![1; 128])));
        assert!(futures::poll!(write.as_mut()).is_pending());
        drop(write);
        while let Ok(queued) = session.receiver.try_recv() {
            session.handle_app_msg(AppQueue::Outbound, queued).unwrap();
        }
        assert!(!session.common.has_any_pending_data());
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].recipient_window_size, 0);
    }

    #[tokio::test]
    async fn a_repeated_open_confirmation_ends_the_session() {
        let (mut session, handle) = global_forward_fixture();
        let (id, receiver, opening, window) = pending_open(&mut session, &handle);
        session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
        let _channel = handle.wait_channel_confirmation(receiver, opening, window).await.unwrap().unwrap();
        assert!(matches!(
            session.process_packet(&mut TestHandler, &open_confirmation(id, 1 << 20)).await,
            Err(crate::Error::Inconsistent)
        ));
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].recipient_window_size, 64);
    }

    #[tokio::test]
    async fn a_late_open_failure_leaves_the_established_channel_working() {
        let (mut session, handle) = global_forward_fixture();
        let (id, receiver, opening, window) = pending_open(&mut session, &handle);
        session.process_packet(&mut TestHandler, &open_confirmation(id, 64)).await.unwrap();
        let channel = handle.wait_channel_confirmation(receiver, opening, window).await.unwrap().unwrap();
        let mut failure = vec![msg::CHANNEL_OPEN_FAILURE];
        id.encode(&mut failure).unwrap();
        2u32.encode(&mut failure).unwrap();
        "late".encode(&mut failure).unwrap();
        "".encode(&mut failure).unwrap();
        session.process_packet(&mut TestHandler, &failure).await.unwrap();
        assert!(session.common.is_established_channel(id));
        assert!(session.channels.contains_key(&id));
        channel.data_bytes(bytes::Bytes::from_static(b"still open")).await.unwrap();
        let queued = session.receiver.try_recv().unwrap();
        session.handle_app_msg(AppQueue::Outbound, queued).unwrap();
        assert_eq!(session.common.encrypted.as_ref().unwrap().channels[&id].recipient_window_size, 54);
    }

    #[tokio::test]
    async fn a_release_during_kex_closes_after_it_behind_its_fixed_fence() {
        let (mut session, sender, _replies) = keyboard_interactive_session();
        let channel = released_test_channel(&mut session, &sender, 64);
        let id = channel.id();
        session.common.encrypted.as_mut().unwrap().kex = KEXES.get(&crate::kex::CURVE25519).unwrap().make();
        sender.try_send(Msg::Channel(id, ChannelMsg::Eof)).unwrap();
        drop(channel);
        session.handle_msg(Msg::Rekey).unwrap();
        assert!(session.kex.active());
        session.close_released_channels(|_, window| window).unwrap();
        assert!(session.channels.contains_key(&id));
        // The exchange ends; the queue held the EOF when the release was seen.
        session.kex = SessionKexState::Idle;
        session.close_released_channels(|_, window| window).unwrap();
        assert!(session.channels.contains_key(&id));
        // A message queued after the release does not move the fence.
        sender.try_send(Msg::Channel(ChannelId(999), ChannelMsg::Eof)).unwrap();
        let eof = session.receiver.try_recv().unwrap();
        session.handle_app_msg(AppQueue::Outbound, eof).unwrap();
        session.close_released_channels(|_, window| window).unwrap();
        let enc = session.common.encrypted.as_ref().unwrap();
        assert!(enc.channels[&id].close_sent);
        assert_eq!(session.receiver.len(), 1);
        let mut types = Vec::new();
        let mut cursor = 0;
        while cursor < enc.write.len() {
            let len = u32::from_be_bytes(enc.write[cursor..cursor + 4].try_into().unwrap()) as usize;
            types.push(enc.write[cursor + 4]);
            cursor += 4 + len;
        }
        types.retain(|t| [msg::CHANNEL_EOF, msg::CHANNEL_CLOSE].contains(t));
        assert_eq!(types, [msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]);
    }
}

fn initial_encrypted_state(session: &Session) -> EncryptedState {
    if session.common.config.anonymous {
        EncryptedState::Authenticated
    } else {
        EncryptedState::WaitingAuthServiceRequest {
            accepted: false,
            sent: false,
        }
    }
}

/// Parameters for dynamic group Diffie-Hellman key exchanges.
#[derive(Debug, Clone)]
pub struct GexParams {
    /// Minimum DH group size (in bits)
    min_group_size: usize,
    /// Preferred DH group size (in bits)
    preferred_group_size: usize,
    /// Maximum DH group size (in bits)
    max_group_size: usize,
}

impl GexParams {
    pub fn new(
        min_group_size: usize,
        preferred_group_size: usize,
        max_group_size: usize,
    ) -> Result<Self, Error> {
        Self::for_client_config(min_group_size, preferred_group_size, max_group_size)
    }

    pub fn for_client_config(
        min_group_size: usize,
        preferred_group_size: usize,
        max_group_size: usize,
    ) -> Result<Self, Error> {
        Self::build(
            min_group_size,
            preferred_group_size,
            max_group_size,
            ValidationKind::ClientConfig,
        )
    }

    fn validate(&self, kind: ValidationKind) -> Result<(), Error> {
        match kind {
            ValidationKind::ClientConfig => {
                if self.min_group_size < 2048 {
                    return Err(Error::InvalidConfig(format!(
                        "min_group_size must be at least 2048 bits. We got {} bits",
                        self.min_group_size
                    )));
                }
            }
            ValidationKind::PeerRequest => {
                if self.max_group_size < 2048 {
                    return Err(Error::InvalidConfig(format!(
                        "max_group_size must be at least 2048 bits. We got {} bits",
                        self.max_group_size
                    )));
                }
            }
        }

        if self.preferred_group_size < self.min_group_size {
            return Err(Error::InvalidConfig(format!(
                "preferred_group_size must be at least as large as min_group_size. We have preferred_group_size = {} < min_group_size = {}",
                self.preferred_group_size, self.min_group_size
            )));
        }
        if self.max_group_size < self.preferred_group_size {
            return Err(Error::InvalidConfig(format!(
                "max_group_size must be at least as large as preferred_group_size. We have max_group_size = {} < preferred_group_size = {}",
                self.max_group_size, self.preferred_group_size
            )));
        }

        Ok(())
    }

    pub(crate) fn from_peer_request(
        min_group_size: usize,
        preferred_group_size: usize,
        max_group_size: usize,
    ) -> Result<Self, Error> {
        Self::build(
            min_group_size,
            preferred_group_size,
            max_group_size,
            ValidationKind::PeerRequest,
        )
    }

    fn build(
        min_group_size: usize,
        preferred_group_size: usize,
        max_group_size: usize,
        kind: ValidationKind,
    ) -> Result<Self, Error> {
        let this = Self {
            min_group_size,
            preferred_group_size,
            max_group_size,
        };
        this.validate(kind)?;
        Ok(this)
    }

    pub fn min_group_size(&self) -> usize {
        self.min_group_size
    }

    pub fn preferred_group_size(&self) -> usize {
        self.preferred_group_size
    }

    pub fn max_group_size(&self) -> usize {
        self.max_group_size
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ValidationKind {
    ClientConfig,
    PeerRequest,
}

impl Default for GexParams {
    fn default() -> GexParams {
        GexParams {
            min_group_size: 3072,
            preferred_group_size: 8192,
            max_group_size: 8192,
        }
    }
}

/// The configuration of clients.
#[derive(Debug)]
pub struct Config {
    /// The client ID string sent at the beginning of the protocol.
    pub client_id: SshId,
    /// The bytes and time limits before key re-exchange.
    pub limits: Limits,
    /// The initial size of a channel (used for flow control).
    pub window_size: u32,
    /// The maximal size of a single packet.
    pub maximum_packet_size: u32,
    /// Buffer size for each channel (a number of unprocessed messages to store before propagating backpressure to the TCP stream)
    pub channel_buffer_size: usize,
    /// Maximum total incoming and outgoing channels, including all pending opens.
    pub maximum_channels: Option<usize>,
    /// Maximum payload admitted to the channel DATA writers.
    pub maximum_outbound_channel_packet_size: u32,
    /// Lists of preferred algorithms.
    pub preferred: negotiation::Preferred,
    /// Time after which the connection is garbage-collected.
    pub inactivity_timeout: Option<std::time::Duration>,
    /// If nothing is received from the server for this amount of time, send a keepalive message.
    pub keepalive_interval: Option<std::time::Duration>,
    /// If this many keepalives have been sent without reply, close the connection.
    pub keepalive_max: usize,
    /// Whether to expect and wait for an authentication call.
    pub anonymous: bool,
    /// DH dynamic group exchange parameters.
    pub gex: GexParams,
    /// If active, invoke `set_nodelay(true)` on the ssh socket; disabled by default (i.e. Nagle's algorithm is active).
    pub nodelay: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            client_id: SshId::Standard(Cow::Borrowed(concat!(
                "SSH-2.0-",
                env!("CARGO_PKG_NAME"),
                "_",
                env!("CARGO_PKG_VERSION")
            ))),
            limits: Limits::default(),
            window_size: 2097152,
            maximum_packet_size: 32768,
            channel_buffer_size: 100,
            maximum_channels: None,
            maximum_outbound_channel_packet_size: u32::MAX,
            preferred: Default::default(),
            inactivity_timeout: None,
            keepalive_interval: None,
            keepalive_max: 3,
            anonymous: false,
            gex: Default::default(),
            nodelay: false,
        }
    }
}

/// A client handler. Note that messages can be received from the
/// server at any time during a session.
///
/// You must at the very least implement the `check_server_key` fn.
/// The default implementation rejects all keys.
///
/// Note: this is an async trait. The trait functions return `impl Future`,
/// and you can simply define them as `async fn` instead.
pub trait Handler: Sized + Send {
    type Error: From<crate::Error> + Send + core::fmt::Debug;

    /// The complete USERAUTH_FAILURE method list, before known-method filtering
    /// and before the corresponding authentication result becomes visible.
    #[allow(unused_variables)]
    fn auth_failure(
        &mut self,
        remaining_methods: &[String],
        partial_success: bool,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server sends us an authentication banner. This
    /// is usually meant to be shown to the user, see
    /// [RFC4252](https://tools.ietf.org/html/rfc4252#section-5.4) for
    /// more details.
    #[allow(unused_variables)]
    fn auth_banner(
        &mut self,
        banner: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called to check the server's public key or certificate.
    /// This is a very important step to help prevent man-in-the-middle attacks.
    /// The default implementation rejects all keys, and you must override it.
    ///
    /// The library verifies the key exchange signature before this call,
    /// but it's up to the implementation to decide whether the key or certificate
    /// is trusted.
    #[allow(unused_variables)]
    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        async { Ok(false) }
    }

    /// Called when key exchange has completed.
    ///
    /// For the initial key exchange this runs only after
    /// [`check_server_key`](Self::check_server_key) has accepted the server,
    /// so the shared secret never reaches the application for a server that
    /// is about to be rejected.
    ///
    /// This callback provides access to the raw shared secret from the KEX,
    /// which is useful for protocols that derive additional keys from the
    /// SSH shared secret (e.g., for secondary encrypted channels).
    ///
    /// The `names` parameter contains all negotiated algorithms (kex, cipher, mac, etc.).
    ///
    /// **Security Warning:** The shared secret is sensitive cryptographic material.
    /// Handle it with care and zero it after use if stored.
    ///
    /// # Arguments
    ///
    /// * `kex_algorithm` - Name of the key exchange algorithm used
    /// * `shared_secret` - The raw shared secret bytes from the key exchange.
    ///   For some algorithms (like `none`), this may be `None`.
    /// * `names` - The negotiated algorithm names
    /// * `session` - The current session
    #[allow(unused_variables)]
    fn kex_done(
        &mut self,
        shared_secret: Option<&[u8]>,
        names: &negotiation::Names,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server confirmed our request to open a
    /// channel. A channel can only be written to after receiving this
    /// message (this library panics otherwise).
    #[allow(unused_variables)]
    fn channel_open_confirmation(
        &mut self,
        id: ChannelId,
        max_packet_size: u32,
        window_size: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server replies to a channel request, before the
    /// channel's reader can read the reply: returns whether the reply still
    /// reaches the reader as [`ChannelMsg::Success`] or
    /// [`ChannelMsg::Failure`]. The default calls [`Self::channel_success`]
    /// or [`Self::channel_failure`] and lets the reply through.
    #[allow(unused_variables)]
    fn channel_reply(
        &mut self,
        channel: ChannelId,
        success: bool,
        session: &mut Session,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        async move {
            if success {
                self.channel_success(channel, session).await?;
            } else {
                self.channel_failure(channel, session).await?;
            }
            Ok(true)
        }
    }

    /// Called when the server signals success.
    #[allow(unused_variables)]
    fn channel_success(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server signals failure.
    #[allow(unused_variables)]
    fn channel_failure(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server closes a channel.
    #[allow(unused_variables)]
    fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server sends EOF to a channel.
    #[allow(unused_variables)]
    fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server rejected our request to open a channel.
    #[allow(unused_variables)]
    fn channel_open_failure(
        &mut self,
        channel: ChannelId,
        reason: ChannelOpenFailure,
        description: &str,
        language: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Reports an incoming open declined by the configured channel limit.
    /// A forwarded TCP address and port, or a forwarded streamlocal path and
    /// no port, identifies the listener when one exists.
    #[allow(unused_variables)]
    fn server_channel_open_at_capacity(
        &mut self,
        forwarded: Option<(&str, Option<u32>)>,
        maximum: usize,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server opens a channel for a new remote port forwarding connection.
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    #[allow(clippy::too_many_arguments)]
    fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server opens a channel for a new remote UDS forwarding connection.
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server opens an agent forwarding channel.
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server attempts to open a channel of unknown type. It may return `true`,
    /// if the channel of unknown type should be accepted. In this case,
    /// [Handler::server_channel_open_unknown] will be called soon after. If it returns `false`,
    /// the channel will not be created and a rejection message will be sent to the server.
    #[allow(unused_variables)]
    fn should_accept_unknown_server_channel(
        &mut self,
        id: ChannelId,
        channel_type: &str,
    ) -> impl Future<Output = bool> + Send {
        async { false }
    }

    /// Called when the server opens an unknown channel (after
    /// [`should_accept_unknown_server_channel`](Handler::should_accept_unknown_server_channel)
    /// returned `true`).
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_unknown(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server opens a session channel.
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server opens a direct tcp/ip channel (non-standard).
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    #[allow(clippy::too_many_arguments)]
    fn server_channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server opens a direct-streamlocal channel (non-standard).
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server opens an X11 channel.
    ///
    /// Call [`reply.accept().await`](ChannelOpenHandle::accept) to confirm, or
    /// [`reply.reject(reason).await`](ChannelOpenHandle::reject) to decline.
    /// Dropping `reply` automatically rejects.
    #[allow(unused_variables)]
    fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            reply.accept().await?;
            Ok(())
        }
    }

    /// Called when the server sends us data. The `extended_code`
    /// parameter is a stream identifier, `None` is usually the
    /// standard output, and `Some(1)` is the standard error. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-5.2).
    #[allow(unused_variables)]
    fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the server sends us data. The `extended_code`
    /// parameter is a stream identifier, `None` is usually the
    /// standard output, and `Some(1)` is the standard error. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-5.2).
    #[allow(unused_variables)]
    fn extended_data(
        &mut self,
        channel: ChannelId,
        ext: u32,
        data: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// The server informs this client of whether the client may
    /// perform control-S/control-Q flow control. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-6.8).
    #[allow(unused_variables)]
    fn xon_xoff(
        &mut self,
        channel: ChannelId,
        client_can_do: bool,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// The remote process has exited, with the given exit status.
    #[allow(unused_variables)]
    fn exit_status(
        &mut self,
        channel: ChannelId,
        exit_status: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// The remote process exited upon receiving a signal.
    #[allow(unused_variables)]
    fn exit_signal(
        &mut self,
        channel: ChannelId,
        signal_name: Sig,
        core_dumped: bool,
        error_message: &str,
        lang_tag: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when the network window is adjusted, meaning that we
    /// can send more bytes. This is useful if this client wants to
    /// send huge amounts of data, for instance if we have called
    /// `Session::data` before, and it returned less than the
    /// full amount of data.
    #[allow(unused_variables)]
    fn window_adjusted(
        &mut self,
        channel: ChannelId,
        new_size: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Called when this client adjusts the network window. Return the
    /// next target window and maximum packet size.
    #[allow(unused_variables)]
    fn adjust_window(&mut self, channel: ChannelId, window: u32) -> u32 {
        window
    }

    /// Called when the server announces its host keys
    /// (`hostkeys-00@openssh.com`, sent by OpenSSH after authentication).
    ///
    /// Announced keys must not be trusted until the server proves it holds
    /// them: hand them to [`Handle::hostkeys_prove`] from another task, or
    /// call [`Session::request_hostkeys_prove`] here and forward the receiver.
    /// Do not await the proof inside this callback.
    #[allow(unused_variables)]
    fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            debug!("openssh_ext_hostkeys_announced: {keys:?}");
            Ok(())
        }
    }

    /// Called once when the loop returns, before closing command queues,
    /// releasing pending replies, or attempting transport shutdown.
    /// Record the end here for callers the session is about to release.
    /// This hook must return immediately. [`Self::disconnected`] still
    /// follows the shutdown attempt for established sessions.
    #[allow(unused_variables)]
    fn session_ended(&mut self, end: SessionEnd<'_, Self::Error>) {}

    /// Called when the server sent a disconnect message
    ///
    /// If reason is an Error, this function should re-return the error so the join can also evaluate it
    #[allow(unused_variables)]
    fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async {
            debug!("disconnected: {reason:?}");
            match reason {
                DisconnectReason::ReceivedDisconnect(_) => Ok(()),
                DisconnectReason::Error(e) => Err(e),
            }
        }
    }
}
