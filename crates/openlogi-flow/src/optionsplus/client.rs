//! Async Tokio peer session driver (dialer and optional listener) for Options+
//! Flow LAN.
//!
//! Each session:
//! - Runs the device-master-key authenticated TCP X25519 handshake bounded by
//!   `handshake_timeout` (default 10 s).
//! - Serializes all outbound frames through a single writer task so per-direction
//!   wrapping `u64` sequence numbers advance atomically without gaps.
//! - Emits a client-form `HeartbeatPacket` every 1 s independently of inbound
//!   traffic (TCP close is the sole liveness signal).
//! - Dispatches `DeviceDataPacket` (device-key inner frames, preserving the
//!   load-bearing wrapper `channel`) and `GlobalDataPacket` (plain inner
//!   `SetOwnerPacket` and all 9 clipboard/file packets).
//! - Correlates outbound clipboard/file requests on `request_id` with a 300 s
//!   timeout ([`SYNC_OP_TIMEOUT`]) and enforces [`ClipboardPolicy`] opt-ins.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc, oneshot},
    time,
};
use tracing::{debug, trace, warn};

use super::{
    clipboard::{
        ClipboardError, ClipboardPacket, ClipboardUpdatePacket, DEFAULT_MAX_DECOMPRESSED_SIZE,
        ErrorPacket, FileDataPacket, FileDescriptor, FileDescriptorsPacket, FormatDataPacket,
        GetFileDataPacket, GetFileDescriptorsPacket, GetFolderFileDescriptorsPacket,
        GetFormatDataPacket, SYNC_OP_TIMEOUT, generate_guid_hex,
    },
    crypto::{
        CryptoError, DEFAULT_MAX_FRAME_LEN, DeviceMasterKey, MAX_CLIPBOARD_FRAME_LEN,
        SequenceCounter, SessionKey, decrypt_frame, encrypt_frame, read_encrypted_frame,
    },
    fars::FarsError,
    handshake::{
        ClientHelloPacket, EstablishedSession, HANDSHAKE_TIMEOUT, HandshakeError,
        InitiatorHandshake, PromoteConnectionPacket, ResponderHandshake, ServerHelloPacket,
    },
    session::{
        ClientDeviceConnectPacket, ClipboardPolicy, DeviceDataInner, DeviceDataPacket, FlowEdge,
        GlobalDataPacket, HEARTBEAT_INTERVAL, HeartbeatPacket, InboundSetCurrentHost,
        InitiateFlowPacket, OuterSessionPacket, SESSION_PACKET_VERSION, ServerDeviceConnectPacket,
        SessionError, SetCurrentHostPacket, SetOwnerPacket, SettingsPacket, TYPE_SET_OWNER,
        validate_own_host_id,
    },
};

/// Configuration for an Options+ Flow LAN peer session.
#[derive(Clone, Debug)]
pub struct OptionsFlowConfig {
    /// Local host identifier (must be non-empty and not `"--remove-from-flow"`).
    pub host_id: String,
    /// Local host's 0-based Easy-Switch channel on the shared pointing device.
    pub own_channel: u32,
    /// Optional local host's 0-based Easy-Switch channel on a linked keyboard.
    pub own_keyboard_channel: Option<u32>,
    /// Shared device master key derived from HID++ `0x0003` and `0x0021`.
    pub master_key: DeviceMasterKey,
    /// Explicit clipboard/file opt-in policy (both disabled by default).
    pub clipboard_policy: ClipboardPolicy,
    /// Maximum encrypted frame length for handshake and inner `DeviceData` frames (default 64 KiB).
    pub max_control_frame_len: usize,
    /// Maximum outer session frame length (default 16 MiB if clipboard/files opted in, else 64 KiB).
    pub max_session_frame_len: usize,
    /// Maximum decompressed payload size for `FormatDataPacket`/`FileDataPacket` (default 16 MiB).
    pub max_decompressed_size: usize,
    /// Timeout for TCP connect and each handshake stage (default 10 s).
    pub handshake_timeout: Duration,
    /// Outbound heartbeat cadence (default 1 s).
    pub heartbeat_interval: Duration,
    /// Synchronous timeout for clipboard/file RPC requests (default 300 s).
    pub sync_op_timeout: Duration,
}

impl OptionsFlowConfig {
    /// Creates a configuration with secure defaults (clipboard and file sync
    /// disabled, 64 KiB control cap, 10 s handshake timeout, 1 s heartbeat,
    /// 300 s sync op timeout).
    pub fn new(
        host_id: impl Into<String>,
        own_channel: u32,
        master_key: DeviceMasterKey,
    ) -> Result<Self, ClientError> {
        let host_id = host_id.into();
        validate_own_host_id(&host_id)?;
        Ok(Self {
            host_id,
            own_channel,
            own_keyboard_channel: None,
            master_key,
            clipboard_policy: ClipboardPolicy::default(),
            max_control_frame_len: DEFAULT_MAX_FRAME_LEN,
            max_session_frame_len: DEFAULT_MAX_FRAME_LEN,
            max_decompressed_size: DEFAULT_MAX_DECOMPRESSED_SIZE,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            heartbeat_interval: HEARTBEAT_INTERVAL,
            sync_op_timeout: SYNC_OP_TIMEOUT,
        })
    }

    /// Applies an explicit [`ClipboardPolicy`], raising `max_session_frame_len`
    /// to [`MAX_CLIPBOARD_FRAME_LEN`] (16 MiB) whenever clipboard or file
    /// transfer is enabled.
    #[must_use]
    pub const fn with_clipboard_policy(mut self, policy: ClipboardPolicy) -> Self {
        self.clipboard_policy = policy;
        if (policy.copy_paste || policy.drag_drop)
            && self.max_session_frame_len < MAX_CLIPBOARD_FRAME_LEN
        {
            self.max_session_frame_len = MAX_CLIPBOARD_FRAME_LEN;
        }
        self
    }
}

/// Errors returned by [`PeerSessionHandle`] and connection establishment.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Underlying TCP I/O error.
    #[error("TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// FARS encoding or decoding error.
    #[error("FARS error: {0}")]
    Fars(#[from] FarsError),
    /// Cryptographic or framing error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Handshake validation error.
    #[error("handshake error: {0}")]
    Handshake(#[from] HandshakeError),
    /// Session packet error.
    #[error("session packet error: {0}")]
    Session(#[from] SessionError),
    /// Clipboard/file packet error.
    #[error("clipboard packet error: {0}")]
    Clipboard(#[from] ClipboardError),
    /// Handshake timed out before completion.
    #[error("handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
    /// Inbound initiator `host_id` was not in the listener's allowed peer table.
    #[error("rejecting initiator {0:?}: not in allowed peer table")]
    UnauthorizedPeer(String),
    /// Session background writer/reader has already shut down.
    #[error("peer session is closed")]
    SessionClosed,
    /// Clipboard or file operation attempted while disabled by [`ClipboardPolicy`].
    #[error("clipboard or file operation disabled by local policy")]
    ClipboardDisabled,
    /// Synchronous clipboard/file RPC timed out after `sync_op_timeout`.
    #[error("clipboard/file request timed out after {0:?}")]
    SyncOpTimeout(Duration),
    /// Peer answered a clipboard/file request with `ErrorPacket`.
    #[error("peer returned clipboard ErrorPacket for request {request_id:?}")]
    RemoteClipboardError {
        /// Request GUID echoed by the peer.
        request_id: String,
        /// Full decoded `ErrorPacket`.
        packet: Box<ErrorPacket>,
    },
    /// Peer answered a clipboard/file request with an unexpected response type.
    #[error("unexpected clipboard response packet type for request {0:?}")]
    UnexpectedClipboardResponse(String),
}

/// Events emitted by an active Options+ Flow peer session.
#[derive(Clone, Debug, PartialEq)]
pub enum PeerSessionEvent {
    /// Peer completed the `ClientDeviceConnect` / `ServerDeviceConnect` exchange.
    DeviceConnected {
        /// Peer host identifier.
        host_id: String,
        /// Peer Easy-Switch channel.
        channel: u32,
    },
    /// Peer sent an updated `SettingsPacket` arrangement.
    SettingsUpdated {
        /// Latest shared arrangement.
        settings: SettingsPacket,
        /// `true` if our host ID was present earlier in this session and is now
        /// absent (removal / unpair signal).
        removed_self: bool,
    },
    /// Peer requested a pointer flow-in crossing.
    InitiateFlow {
        /// Sender's own Easy-Switch channel from `DeviceDataPacket::channel`.
        sender_channel: u32,
        /// Exit edge and normalized position.
        packet: InitiateFlowPacket,
    },
    /// Peer replied with `SetCurrentHostPacket` (paired with load-bearing wrapper channel).
    SetCurrentHost(InboundSetCurrentHost),
    /// Peer sent `SetOwnerPacket` inside `GlobalDataPacket`.
    SetOwner(SetOwnerPacket),
    /// Peer announced a clipboard update (only emitted when `copy_paste` is opted in).
    ClipboardUpdated(ClipboardUpdatePacket),
    /// Peer sent an inbound clipboard/file request (`GetFormatData`,
    /// `GetFileDescriptors`, `GetFolderFileDescriptors`, or `GetFileData`;
    /// only emitted when permitted by [`ClipboardPolicy`]).
    ClipboardRequest(ClipboardPacket),
    /// Session terminated due to EOF, protocol error, or shutdown.
    Disconnected {
        /// Human-readable reason.
        reason: String,
    },
}

type PendingRequests = Arc<Mutex<HashMap<String, oneshot::Sender<ClipboardPacket>>>>;

/// Handle to a live Options+ Flow peer session.
#[derive(Clone, Debug)]
pub struct PeerSessionHandle {
    peer_host_id: String,
    config: Arc<OptionsFlowConfig>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    pending_requests: PendingRequests,
}

impl PeerSessionHandle {
    /// Dials `addr` as the TCP initiator, runs the authenticated X25519
    /// handshake, starts heartbeat + reader/writer tasks, and sends the initial
    /// `ClientDeviceConnectPacket`.
    pub async fn connect(
        addr: SocketAddr,
        config: OptionsFlowConfig,
    ) -> Result<(Self, mpsc::Receiver<PeerSessionEvent>), ClientError> {
        validate_own_host_id(&config.host_id)?;
        let mut stream = time::timeout(config.handshake_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ClientError::HandshakeTimeout(config.handshake_timeout))??;
        let _ = stream.set_nodelay(true);

        let established = time::timeout(
            config.handshake_timeout,
            run_initiator_handshake(&mut stream, &config),
        )
        .await
        .map_err(|_| ClientError::HandshakeTimeout(config.handshake_timeout))??;

        let (handle, events) = spawn_session(stream, config, established, true);

        // Immediately send ClientDeviceConnectPacket wrapped in DeviceDataPacket.
        let cdc = ClientDeviceConnectPacket {
            devid: handle.config.master_key.devid,
            serial: handle.config.master_key.serial,
            channel: handle.config.own_channel,
            host_id: handle.config.host_id.clone(),
        };
        handle.send_device_data(&cdc.encode()?).await?;

        Ok((handle, events))
    }

    /// Accepts an inbound TCP connection as the responder, optionally verifying
    /// that the initiator's `host_id` is in `allowed_host_ids`, completes the
    /// X25519 handshake, and starts the session tasks.
    pub async fn accept(
        mut stream: TcpStream,
        config: OptionsFlowConfig,
        allowed_host_ids: Option<&HashSet<String>>,
    ) -> Result<(Self, mpsc::Receiver<PeerSessionEvent>), ClientError> {
        validate_own_host_id(&config.host_id)?;
        let _ = stream.set_nodelay(true);

        let established = time::timeout(
            config.handshake_timeout,
            run_responder_handshake(&mut stream, &config, allowed_host_ids),
        )
        .await
        .map_err(|_| ClientError::HandshakeTimeout(config.handshake_timeout))??;

        Ok(spawn_session(stream, config, established, false))
    }

    /// Returns the authenticated peer's host identifier.
    #[must_use]
    pub fn peer_host_id(&self) -> &str {
        &self.peer_host_id
    }

    /// Sends an `InitiateFlowPacket` wrapped in a `DeviceDataPacket` carrying
    /// our own Easy-Switch channel.
    pub async fn send_initiate_flow(
        &self,
        edge: FlowEdge,
        position: f32,
    ) -> Result<(), ClientError> {
        let pkt = InitiateFlowPacket { edge, position };
        self.send_device_data(&pkt.encode()?).await
    }

    /// Sends a `SetCurrentHostPacket` reply carrying our own Easy-Switch
    /// channel in **both** the outer `DeviceDataPacket::channel` (load-bearing)
    /// and the inner `SetCurrentHostPacket::host`.
    pub async fn send_set_current_host(&self) -> Result<(), ClientError> {
        let pkt = SetCurrentHostPacket {
            host: self.config.own_channel,
        };
        self.send_device_data(&pkt.encode()?).await
    }

    /// Sends a `SettingsPacket` arrangement update wrapped in `DeviceDataPacket`.
    pub async fn send_settings(&self, settings: &SettingsPacket) -> Result<(), ClientError> {
        self.send_device_data(&settings.encode()?).await
    }

    /// Announces a local clipboard change (`ClipboardUpdatePacket`) inside
    /// `GlobalDataPacket`. Returns [`ClientError::ClipboardDisabled`] unless
    /// `clipboard_policy.copy_paste` is enabled.
    pub async fn announce_clipboard(
        &self,
        content_id: impl Into<String>,
        mime_types: Vec<String>,
    ) -> Result<(), ClientError> {
        if !self.config.clipboard_policy.copy_paste {
            return Err(ClientError::ClipboardDisabled);
        }
        let pkt = ClipboardUpdatePacket {
            host_id: self.config.host_id.clone(),
            content_id: content_id.into(),
            mime_types,
        };
        self.send_global_data(pkt.encode()?).await
    }

    /// Sends `GetFormatDataPacket` and awaits the correlated `FormatDataPacket`
    /// within `sync_op_timeout` (default 300 s).
    pub async fn request_format_data(
        &self,
        owner_host_id: impl Into<String>,
        content_id: impl Into<String>,
        mime_type: impl Into<String>,
    ) -> Result<FormatDataPacket, ClientError> {
        if !self.config.clipboard_policy.copy_paste {
            return Err(ClientError::ClipboardDisabled);
        }
        let request_id = generate_guid_hex()?;
        let req = GetFormatDataPacket {
            host_id: owner_host_id.into(),
            content_id: content_id.into(),
            request_id: request_id.clone(),
            mime_type: mime_type.into(),
        };
        match self
            .send_clipboard_request(request_id.clone(), req.encode()?)
            .await?
        {
            ClipboardPacket::FormatData(pkt) => Ok(pkt),
            ClipboardPacket::Error(err) => Err(ClientError::RemoteClipboardError {
                request_id,
                packet: Box::new(err),
            }),
            _ => Err(ClientError::UnexpectedClipboardResponse(request_id)),
        }
    }

    /// Sends `GetFileDescriptorsPacket` and awaits `FileDescriptorsPacket`
    /// within `sync_op_timeout` (default 300 s).
    pub async fn request_file_descriptors(
        &self,
        owner_host_id: impl Into<String>,
        content_id: impl Into<String>,
        top_level_only: bool,
    ) -> Result<FileDescriptorsPacket, ClientError> {
        if !self.config.clipboard_policy.drag_drop && !self.config.clipboard_policy.copy_paste {
            return Err(ClientError::ClipboardDisabled);
        }
        let request_id = generate_guid_hex()?;
        let req = GetFileDescriptorsPacket {
            host_id: owner_host_id.into(),
            content_id: content_id.into(),
            request_id: request_id.clone(),
            top_level_only,
        };
        match self
            .send_clipboard_request(request_id.clone(), req.encode()?)
            .await?
        {
            ClipboardPacket::FileDescriptors(pkt) => Ok(pkt),
            ClipboardPacket::Error(err) => Err(ClientError::RemoteClipboardError {
                request_id,
                packet: Box::new(err),
            }),
            _ => Err(ClientError::UnexpectedClipboardResponse(request_id)),
        }
    }

    /// Sends `GetFolderFileDescriptorsPacket` and awaits `FileDescriptorsPacket`
    /// within `sync_op_timeout` (default 300 s).
    pub async fn request_folder_file_descriptors(
        &self,
        owner_host_id: impl Into<String>,
        content_id: impl Into<String>,
        folder_path: impl Into<String>,
        top_level_only: bool,
    ) -> Result<FileDescriptorsPacket, ClientError> {
        if !self.config.clipboard_policy.drag_drop && !self.config.clipboard_policy.copy_paste {
            return Err(ClientError::ClipboardDisabled);
        }
        let request_id = generate_guid_hex()?;
        let req = GetFolderFileDescriptorsPacket {
            host_id: owner_host_id.into(),
            content_id: content_id.into(),
            request_id: request_id.clone(),
            folder_path: folder_path.into(),
            top_level_only,
        };
        match self
            .send_clipboard_request(request_id.clone(), req.encode()?)
            .await?
        {
            ClipboardPacket::FileDescriptors(pkt) => Ok(pkt),
            ClipboardPacket::Error(err) => Err(ClientError::RemoteClipboardError {
                request_id,
                packet: Box::new(err),
            }),
            _ => Err(ClientError::UnexpectedClipboardResponse(request_id)),
        }
    }

    /// Sends `GetFileDataPacket` (length ≤ 8 MiB) and awaits `FileDataPacket`
    /// within `sync_op_timeout` (default 300 s).
    pub async fn request_file_data(
        &self,
        owner_host_id: impl Into<String>,
        content_id: impl Into<String>,
        descriptor: FileDescriptor,
        offset: u64,
        length: u32,
    ) -> Result<FileDataPacket, ClientError> {
        if !self.config.clipboard_policy.drag_drop && !self.config.clipboard_policy.copy_paste {
            return Err(ClientError::ClipboardDisabled);
        }
        let request_id = generate_guid_hex()?;
        let req = GetFileDataPacket {
            host_id: owner_host_id.into(),
            content_id: content_id.into(),
            request_id: request_id.clone(),
            descriptor,
            offset,
            length,
        };
        match self
            .send_clipboard_request(request_id.clone(), req.encode()?)
            .await?
        {
            ClipboardPacket::FileData(pkt) => Ok(pkt),
            ClipboardPacket::Error(err) => Err(ClientError::RemoteClipboardError {
                request_id,
                packet: Box::new(err),
            }),
            _ => Err(ClientError::UnexpectedClipboardResponse(request_id)),
        }
    }

    /// Sends any clipboard response packet (`FormatData`, `FileDescriptors`,
    /// `FileData`, or `Error`) inside `GlobalDataPacket`.
    pub async fn send_clipboard_packet(&self, packet: &ClipboardPacket) -> Result<(), ClientError> {
        self.send_global_data(packet.encode()?).await
    }

    async fn send_clipboard_request(
        &self,
        request_id: String,
        encoded_packet: Vec<u8>,
    ) -> Result<ClipboardPacket, ClientError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending_requests.lock().await;
            pending.insert(request_id.clone(), tx);
        }
        if let Err(err) = self.send_global_data(encoded_packet).await {
            let mut pending = self.pending_requests.lock().await;
            pending.remove(&request_id);
            return Err(err);
        }

        match time::timeout(self.config.sync_op_timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(ClientError::SessionClosed),
            Err(_) => {
                let mut pending = self.pending_requests.lock().await;
                pending.remove(&request_id);
                Err(ClientError::SyncOpTimeout(self.config.sync_op_timeout))
            }
        }
    }

    async fn send_device_data(&self, inner_serializable: &[u8]) -> Result<(), ClientError> {
        let dd = DeviceDataPacket::wrap_inner(
            &self.config.master_key,
            self.config.own_channel,
            inner_serializable,
        )?;
        self.send_outer_payload(dd.encode()?).await
    }

    async fn send_global_data(&self, inner_serializable: Vec<u8>) -> Result<(), ClientError> {
        let gd = GlobalDataPacket::wrap_inner(self.config.host_id.clone(), inner_serializable);
        self.send_outer_payload(gd.encode()?).await
    }

    async fn send_outer_payload(&self, payload: Vec<u8>) -> Result<(), ClientError> {
        self.outbound_tx
            .send(payload)
            .await
            .map_err(|_| ClientError::SessionClosed)
    }
}

/// Optional TCP responder listener (`59869` by default) for higher-slot hosts
/// dialed by lower-channel peers.
#[derive(Debug)]
pub struct OptionsFlowListener {
    listener: TcpListener,
}

impl OptionsFlowListener {
    /// Binds a TCP listener on `addr`.
    pub async fn bind(addr: SocketAddr) -> Result<Self, ClientError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, ClientError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accepts one TCP peer and completes the responder handshake.
    pub async fn accept(
        &self,
        config: OptionsFlowConfig,
        allowed_host_ids: Option<&HashSet<String>>,
    ) -> Result<
        (
            PeerSessionHandle,
            mpsc::Receiver<PeerSessionEvent>,
            SocketAddr,
        ),
        ClientError,
    > {
        let (stream, peer_addr) = self.listener.accept().await?;
        let (handle, events) = PeerSessionHandle::accept(stream, config, allowed_host_ids).await?;
        Ok((handle, events, peer_addr))
    }
}

async fn run_initiator_handshake(
    stream: &mut TcpStream,
    config: &OptionsFlowConfig,
) -> Result<EstablishedSession, ClientError> {
    let (init_state, client_hello) = InitiatorHandshake::start(config.host_id.clone())?;
    let ch_frame = encrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        None,
        &client_hello.encode()?,
    )?;
    stream.write_all(&ch_frame).await?;
    stream.flush().await?;

    let sh_raw = read_encrypted_frame(stream, config.max_control_frame_len).await?;
    let sh_dec = decrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        &sh_raw,
        config.max_control_frame_len,
        false,
    )?;
    let server_hello = ServerHelloPacket::decode(&sh_dec.payload)?;
    let (promote, established) = init_state.finish(&server_hello)?;

    let promote_frame = encrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        None,
        &promote.encode()?,
    )?;
    stream.write_all(&promote_frame).await?;
    stream.flush().await?;

    Ok(established)
}

async fn run_responder_handshake(
    stream: &mut TcpStream,
    config: &OptionsFlowConfig,
    allowed_host_ids: Option<&HashSet<String>>,
) -> Result<EstablishedSession, ClientError> {
    let ch_raw = read_encrypted_frame(stream, config.max_control_frame_len).await?;
    let ch_dec = decrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        &ch_raw,
        config.max_control_frame_len,
        false,
    )?;
    let client_hello = ClientHelloPacket::decode(&ch_dec.payload)?;
    if let Some(allowed) = allowed_host_ids
        && !allowed.contains(&client_hello.host_id)
    {
        return Err(ClientError::UnauthorizedPeer(client_hello.host_id));
    }

    let (resp_state, server_hello) =
        ResponderHandshake::accept(config.host_id.clone(), &client_hello)?;
    let sh_frame = encrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        None,
        &server_hello.encode()?,
    )?;
    stream.write_all(&sh_frame).await?;
    stream.flush().await?;

    let promote_raw = read_encrypted_frame(stream, config.max_control_frame_len).await?;
    let promote_dec = decrypt_frame(
        &config.master_key.key_id,
        config.master_key.key_bytes(),
        &promote_raw,
        config.max_control_frame_len,
        false,
    )?;
    let promote = PromoteConnectionPacket::decode(&promote_dec.payload)?;
    Ok(resp_state.finish(&promote)?)
}

fn spawn_session(
    stream: TcpStream,
    config: OptionsFlowConfig,
    established: EstablishedSession,
    is_initiator: bool,
) -> (PeerSessionHandle, mpsc::Receiver<PeerSessionEvent>) {
    let config = Arc::new(config);
    let peer_host_id = established.peer_host_id;
    let session_key = established.session_key;
    let outbound_seq = established.outbound_seq;
    let inbound_seq = established.inbound_seq;

    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(64);
    let (event_tx, event_rx) = mpsc::channel::<PeerSessionEvent>(64);
    let pending_requests: PendingRequests = Arc::new(Mutex::new(HashMap::new()));

    // Writer task: sole owner of `outbound_seq` so sequence numbers advance atomically.
    let writer_key = session_key.clone();
    tokio::spawn(async move {
        let mut seq = outbound_seq;
        while let Some(payload) = outbound_rx.recv().await {
            let hdr = seq.next_outbound();
            let frame = match encrypt_frame(
                &writer_key.key_id,
                writer_key.key_bytes(),
                Some(hdr),
                &payload,
            ) {
                Ok(f) => f,
                Err(err) => {
                    warn!(?err, "failed to encrypt outbound Options+ session frame");
                    break;
                }
            };
            if let Err(err) = tcp_write.write_all(&frame).await {
                debug!(?err, "Options+ TCP session write failed");
                break;
            }
            if let Err(err) = tcp_write.flush().await {
                debug!(?err, "Options+ TCP session flush failed");
                break;
            }
        }
    });

    // Heartbeat task: emits client-form HeartbeatPacket every 1 s independently of inbound traffic.
    let hb_tx = outbound_tx.clone();
    let hb_host_id = config.host_id.clone();
    let hb_interval = config.heartbeat_interval;
    tokio::spawn(async move {
        let mut ticker = time::interval(hb_interval);
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let now_ms = unix_epoch_ms();
            let hb = HeartbeatPacket::client(hb_host_id.clone(), now_ms);
            let Ok(encoded) = hb.encode() else {
                break;
            };
            if hb_tx.send(encoded).await.is_err() {
                break;
            }
        }
    });

    // Reader task: validates inbound sequence numbers and dispatches session packets.
    let reader_config = Arc::clone(&config);
    let reader_outbound_tx = outbound_tx.clone();
    let reader_pending = Arc::clone(&pending_requests);
    tokio::spawn(async move {
        let reason = run_reader_loop(
            &mut tcp_read,
            &reader_config,
            &session_key,
            inbound_seq,
            is_initiator,
            &reader_outbound_tx,
            &event_tx,
            &reader_pending,
        )
        .await;
        // Clear pending clipboard RPC waiters on disconnect.
        reader_pending.lock().await.clear();
        let _ = event_tx
            .send(PeerSessionEvent::Disconnected { reason })
            .await;
    });

    let handle = PeerSessionHandle {
        peer_host_id,
        config,
        outbound_tx,
        pending_requests,
    };
    (handle, event_rx)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal reader loop binds split stream, session state, and channels"
)]
async fn run_reader_loop(
    tcp_read: &mut tokio::net::tcp::OwnedReadHalf,
    config: &OptionsFlowConfig,
    session_key: &SessionKey,
    mut inbound_seq: SequenceCounter,
    is_initiator: bool,
    outbound_tx: &mpsc::Sender<Vec<u8>>,
    event_tx: &mpsc::Sender<PeerSessionEvent>,
    pending_requests: &PendingRequests,
) -> String {
    let mut seen_self_in_arrangement = false;

    loop {
        let raw_frame = match read_encrypted_frame(tcp_read, config.max_session_frame_len).await {
            Ok(frame) => frame,
            Err(err) => return format!("read failed: {err}"),
        };

        let decrypted = match decrypt_frame(
            &session_key.key_id,
            session_key.key_bytes(),
            &raw_frame,
            config.max_session_frame_len,
            true,
        ) {
            Ok(dec) => dec,
            Err(err) => return format!("decrypt failed: {err}"),
        };

        let Some(session_hdr) = decrypted.session_header else {
            return "missing session header on session frame".to_owned();
        };
        if let Err(err) = inbound_seq.verify_inbound(session_hdr) {
            return format!("sequence error: {err}");
        }

        let outer = match OuterSessionPacket::decode(&decrypted.payload) {
            Ok(pkt) => pkt,
            Err(err) => {
                debug!(?err, "dropping malformed outer session packet");
                continue;
            }
        };

        match outer {
            OuterSessionPacket::Heartbeat(hb) => {
                trace!(?hb, "received Options+ HeartbeatPacket");
            }
            OuterSessionPacket::DeviceData(dd) => {
                if let Some(reason) = handle_device_data(
                    &dd,
                    config,
                    is_initiator,
                    &mut seen_self_in_arrangement,
                    outbound_tx,
                    event_tx,
                )
                .await
                {
                    return reason;
                }
            }
            OuterSessionPacket::GlobalData(gd) => {
                if let Some(reason) =
                    handle_global_data(&gd, config, pending_requests, event_tx).await
                {
                    return reason;
                }
            }
            OuterSessionPacket::Unknown(env) => {
                trace!(
                    type_name = %env.type_name,
                    version = env.version,
                    "skipping unknown outer session packet"
                );
            }
        }
    }
}

async fn handle_device_data(
    dd: &DeviceDataPacket,
    config: &OptionsFlowConfig,
    is_initiator: bool,
    seen_self_in_arrangement: &mut bool,
    outbound_tx: &mpsc::Sender<Vec<u8>>,
    event_tx: &mpsc::Sender<PeerSessionEvent>,
) -> Option<String> {
    if dd.devid != config.master_key.devid || dd.serial != config.master_key.serial {
        debug!("dropping DeviceDataPacket for mismatched device");
        return None;
    }
    let inner_env = match dd.unwrap_inner(&config.master_key, config.max_control_frame_len) {
        Ok(env) => env,
        Err(err) => {
            debug!(?err, "dropping invalid DeviceDataPacket inner frame");
            return None;
        }
    };
    let inner = match DeviceDataInner::from_envelope(dd.channel, inner_env) {
        Ok(inner) => inner,
        Err(err) => {
            debug!(?err, "dropping malformed DeviceData inner packet");
            return None;
        }
    };
    match inner {
        DeviceDataInner::ClientDeviceConnect(cdc) => {
            if !is_initiator {
                send_server_device_connect(config, outbound_tx).await;
            }
            if event_tx
                .send(PeerSessionEvent::DeviceConnected {
                    host_id: cdc.host_id,
                    channel: cdc.channel,
                })
                .await
                .is_err()
            {
                return Some("event receiver dropped".to_owned());
            }
        }
        DeviceDataInner::ServerDeviceConnect(sdc) => {
            if event_tx
                .send(PeerSessionEvent::DeviceConnected {
                    host_id: sdc.host_id,
                    channel: sdc.channel,
                })
                .await
                .is_err()
            {
                return Some("event receiver dropped".to_owned());
            }
        }
        DeviceDataInner::Settings(settings) => {
            let present_now = settings.find_host_index(&config.host_id).is_some();
            let removed_self = *seen_self_in_arrangement && !present_now;
            if present_now {
                *seen_self_in_arrangement = true;
            }
            if event_tx
                .send(PeerSessionEvent::SettingsUpdated {
                    settings,
                    removed_self,
                })
                .await
                .is_err()
            {
                return Some("event receiver dropped".to_owned());
            }
            if removed_self {
                return Some("local host removed from Flow arrangement".to_owned());
            }
        }
        DeviceDataInner::InitiateFlow(packet) => {
            if event_tx
                .send(PeerSessionEvent::InitiateFlow {
                    sender_channel: dd.channel,
                    packet,
                })
                .await
                .is_err()
            {
                return Some("event receiver dropped".to_owned());
            }
        }
        DeviceDataInner::SetCurrentHost(sch) => {
            if event_tx
                .send(PeerSessionEvent::SetCurrentHost(sch))
                .await
                .is_err()
            {
                return Some("event receiver dropped".to_owned());
            }
        }
        DeviceDataInner::Unknown(env) => {
            trace!(
                type_name = %env.type_name,
                version = env.version,
                "skipping unknown DeviceData inner packet"
            );
        }
    }
    None
}

async fn send_server_device_connect(
    config: &OptionsFlowConfig,
    outbound_tx: &mpsc::Sender<Vec<u8>>,
) {
    let sdc = ServerDeviceConnectPacket {
        devid: config.master_key.devid,
        serial: config.master_key.serial,
        channel: config.own_channel,
        host_id: config.host_id.clone(),
    };
    if let Ok(inner_bytes) = sdc.encode()
        && let Ok(reply_dd) =
            DeviceDataPacket::wrap_inner(&config.master_key, config.own_channel, &inner_bytes)
        && let Ok(outer_bytes) = reply_dd.encode()
    {
        let _ = outbound_tx.send(outer_bytes).await;
    }
}

async fn handle_global_data(
    gd: &GlobalDataPacket,
    config: &OptionsFlowConfig,
    pending_requests: &PendingRequests,
    event_tx: &mpsc::Sender<PeerSessionEvent>,
) -> Option<String> {
    let inner_env = match gd.unwrap_inner() {
        Ok(env) => env,
        Err(err) => {
            debug!(?err, "dropping invalid GlobalDataPacket");
            return None;
        }
    };
    if inner_env.type_name == TYPE_SET_OWNER && inner_env.version == SESSION_PACKET_VERSION {
        if let Ok(owner) = SetOwnerPacket::decode_body(&inner_env.body)
            && event_tx
                .send(PeerSessionEvent::SetOwner(owner))
                .await
                .is_err()
        {
            return Some("event receiver dropped".to_owned());
        }
        return None;
    }

    match ClipboardPacket::try_from_envelope(&inner_env, config.max_decompressed_size) {
        Ok(Some(cb_pkt)) => {
            if !dispatch_clipboard_packet(
                cb_pkt,
                config.clipboard_policy,
                pending_requests,
                event_tx,
            )
            .await
            {
                return Some("event receiver dropped".to_owned());
            }
        }
        Ok(None) => {
            trace!(
                type_name = %inner_env.type_name,
                version = inner_env.version,
                "skipping unknown GlobalData inner packet"
            );
        }
        Err(err) => {
            debug!(?err, "dropping invalid clipboard packet");
        }
    }
    None
}

async fn dispatch_clipboard_packet(
    packet: ClipboardPacket,
    policy: ClipboardPolicy,
    pending_requests: &PendingRequests,
    event_tx: &mpsc::Sender<PeerSessionEvent>,
) -> bool {
    match packet {
        ClipboardPacket::Update(update) => {
            if !policy.copy_paste {
                return true;
            }
            event_tx
                .send(PeerSessionEvent::ClipboardUpdated(update))
                .await
                .is_ok()
        }
        ClipboardPacket::FormatData(_)
        | ClipboardPacket::FileDescriptors(_)
        | ClipboardPacket::FileData(_)
        | ClipboardPacket::Error(_) => {
            if let Some(req_id) = packet.request_id() {
                let waiter = pending_requests.lock().await.remove(req_id);
                if let Some(tx) = waiter {
                    let _ = tx.send(packet);
                }
            }
            true
        }
        ClipboardPacket::GetFormatData(_) => {
            if !policy.copy_paste {
                return true;
            }
            event_tx
                .send(PeerSessionEvent::ClipboardRequest(packet))
                .await
                .is_ok()
        }
        ClipboardPacket::GetFileDescriptors(_)
        | ClipboardPacket::GetFolderFileDescriptors(_)
        | ClipboardPacket::GetFileData(_) => {
            if !policy.drag_drop && !policy.copy_paste {
                return true;
            }
            event_tx
                .send(PeerSessionEvent::ClipboardRequest(packet))
                .await
                .is_ok()
        }
    }
}

fn unix_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use super::{
        ClientError, OptionsFlowConfig, OptionsFlowListener, PeerSessionEvent, PeerSessionHandle,
    };
    use crate::optionsplus::{
        clipboard::{
            ClipboardPacket, DirectoryEntry, DirectoryEntryPermissions, DirectoryEntryType,
            DirectoryFileSystem, FileDataPacket, FileDescriptor, FormatDataPacket, MIME_TEXT_PLAIN,
            generate_guid_hex,
        },
        crypto::derive_master_key,
        session::{ClipboardPolicy, FlowEdge},
    };

    fn test_master_key() -> crate::optionsplus::crypto::DeviceMasterKey {
        derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
    }

    async fn connected_pair(
        policy: ClipboardPolicy,
    ) -> (
        PeerSessionHandle,
        tokio::sync::mpsc::Receiver<PeerSessionEvent>,
        PeerSessionHandle,
        tokio::sync::mpsc::Receiver<PeerSessionEvent>,
    ) {
        let mk = test_master_key();
        let listener =
            OptionsFlowListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let mut server_cfg = OptionsFlowConfig::new("hostA", 1, mk.clone())
            .unwrap()
            .with_clipboard_policy(policy);
        server_cfg.heartbeat_interval = Duration::from_millis(200);

        let mut client_cfg = OptionsFlowConfig::new("hostB", 0, mk)
            .unwrap()
            .with_clipboard_policy(policy);
        client_cfg.heartbeat_interval = Duration::from_millis(200);

        let mut allowed = HashSet::new();
        allowed.insert("hostB".to_owned());

        let server_task =
            tokio::spawn(async move { listener.accept(server_cfg, Some(&allowed)).await.unwrap() });

        let (client_handle, mut client_events) =
            PeerSessionHandle::connect(listen_addr, client_cfg)
                .await
                .unwrap();
        let (server_handle, mut server_events, _peer_addr) = server_task.await.unwrap();

        assert_eq!(
            server_events.recv().await.unwrap(),
            PeerSessionEvent::DeviceConnected {
                host_id: "hostB".to_owned(),
                channel: 0,
            }
        );
        assert_eq!(
            client_events.recv().await.unwrap(),
            PeerSessionEvent::DeviceConnected {
                host_id: "hostA".to_owned(),
                channel: 1,
            }
        );

        (client_handle, client_events, server_handle, server_events)
    }

    #[tokio::test]
    async fn full_tcp_session_handshake_and_edge_crossing() {
        let (client_handle, mut client_events, server_handle, mut server_events) =
            connected_pair(ClipboardPolicy::default()).await;

        assert_eq!(client_handle.peer_host_id(), "hostA");
        assert_eq!(server_handle.peer_host_id(), "hostB");

        // Clipboard disabled by default.
        assert!(matches!(
            client_handle
                .announce_clipboard(
                    "00000000000000000000000000000001",
                    vec![MIME_TEXT_PLAIN.to_owned()]
                )
                .await,
            Err(ClientError::ClipboardDisabled)
        ));

        client_handle
            .send_initiate_flow(FlowEdge::Right, 0.35)
            .await
            .unwrap();
        match server_events.recv().await.unwrap() {
            PeerSessionEvent::InitiateFlow {
                sender_channel,
                packet,
            } => {
                assert_eq!(sender_channel, 0);
                assert_eq!(packet.edge, FlowEdge::Right);
                assert!((packet.position - 0.35).abs() < 1e-6);
            }
            other => panic!("expected InitiateFlow, got {other:?}"),
        }

        server_handle.send_set_current_host().await.unwrap();
        match client_events.recv().await.unwrap() {
            PeerSessionEvent::SetCurrentHost(sch) => {
                assert_eq!(sch.target_channel(), 1);
                assert_eq!(sch.wrapper_channel, 1);
                assert_eq!(sch.inner_host, 1);
            }
            other => panic!("expected SetCurrentHost, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn live_session_clipboard_and_large_file_transfer() {
        let policy = ClipboardPolicy {
            copy_paste: true,
            drag_drop: true,
        };
        let (client_handle, _client_events, server_handle, mut server_events) =
            connected_pair(policy).await;

        let content_id = generate_guid_hex().unwrap();
        let expected_blob: Vec<u8> = (0..120_000usize)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let expected_blob_server = expected_blob.clone();
        let server_responder = server_handle.clone();
        let responder_task = tokio::spawn(async move {
            while let Some(ev) = server_events.recv().await {
                if let PeerSessionEvent::ClipboardRequest(req) = ev {
                    match req {
                        ClipboardPacket::GetFormatData(gfd) => {
                            let resp = ClipboardPacket::FormatData(FormatDataPacket {
                                host_id: gfd.host_id,
                                content_id: gfd.content_id,
                                request_id: gfd.request_id,
                                mime_type: gfd.mime_type,
                                data: b"clipboard text payload".to_vec(),
                            });
                            server_responder.send_clipboard_packet(&resp).await.unwrap();
                        }
                        ClipboardPacket::GetFileData(gfd) => {
                            let resp = ClipboardPacket::FileData(FileDataPacket {
                                host_id: gfd.host_id,
                                content_id: gfd.content_id,
                                request_id: gfd.request_id,
                                descriptor: gfd.descriptor,
                                offset: gfd.offset,
                                length: gfd.length,
                                data: expected_blob_server.clone(),
                            });
                            server_responder.send_clipboard_packet(&resp).await.unwrap();
                            break;
                        }
                        _ => {}
                    }
                }
            }
        });

        let fmt_resp = client_handle
            .request_format_data("hostA", content_id.clone(), MIME_TEXT_PLAIN)
            .await
            .unwrap();
        assert_eq!(fmt_resp.data, b"clipboard text payload");

        let desc = FileDescriptor {
            relative_path: "archive.bin".to_owned(),
            entry: DirectoryEntry {
                filesystem: DirectoryFileSystem::Posix,
                entry_type: DirectoryEntryType::File,
                name: "archive.bin".to_owned(),
                permissions: DirectoryEntryPermissions::PosixMode(0o100_644),
                timestamps: [1, 2, 3],
                size: expected_blob.len() as u64,
            },
        };
        let file_resp = client_handle
            .request_file_data(
                "hostA",
                content_id,
                desc,
                0,
                u32::try_from(expected_blob.len()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(file_resp.data, expected_blob);
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn listener_rejects_unknown_peer() {
        let mk = test_master_key();
        let listener =
            OptionsFlowListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let server_cfg = OptionsFlowConfig::new("hostA", 1, mk.clone()).unwrap();
        let client_cfg = OptionsFlowConfig::new("stranger", 0, mk).unwrap();

        let mut allowed = HashSet::new();
        allowed.insert("knownPeer".to_owned());

        let server_task =
            tokio::spawn(async move { listener.accept(server_cfg, Some(&allowed)).await });

        let _ = PeerSessionHandle::connect(listen_addr, client_cfg)
            .await
            .unwrap_err();
        let server_res = server_task.await.unwrap();
        assert!(matches!(
            server_res,
            Err(ClientError::UnauthorizedPeer(ref host)) if host == "stranger"
        ));
    }
}
