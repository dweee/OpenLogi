//! UDP `59870` / `59871` LAN discovery packets and transport helpers for
//! Options+ Flow.
//!
//! Discovery datagrams carry one device-master-key encrypted frame with no
//! session header (`flags = 0`). Replies to a `BeaconPacket` are always sent
//! to the UDP port advertised in `BeaconPacket::port` (`59870` or `59871`),
//! never to the sender's ephemeral source port.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::net::UdpSocket;
use tracing::trace;

use super::{
    crypto::{CryptoError, DEFAULT_MAX_FRAME_LEN, DeviceMasterKey, decrypt_frame, encrypt_frame},
    fars::{FarsError, MAX_HOST_ID_LEN, Reader, SerializableEnvelope, Writer},
};

/// Fixed TCP session port advertised in `PingPacket::port`.
pub const TCP_SESSION_PORT: u16 = 59869;

/// Fixed UDP broadcast discovery port.
pub const UDP_BROADCAST_PORT: u16 = 59870;

/// Fixed UDP unicast discovery port.
pub const UDP_UNICAST_PORT: u16 = 59871;

/// Maximum valid Easy-Switch channel index in discovery packets (`0..=2`).
pub const MAX_DISCOVERY_CHANNEL: u32 = 2;

/// Wire type name of `InitiateDiscoveryPacket`.
pub const TYPE_INITIATE_DISCOVERY: &str = "InitiateDiscoveryPacket";
/// Wire version of `InitiateDiscoveryPacket`.
pub const VERSION_INITIATE_DISCOVERY: u16 = 1;

/// Wire type name of `BeaconPacket`.
pub const TYPE_BEACON: &str = "BeaconPacket";
/// Wire version of `BeaconPacket`.
pub const VERSION_BEACON: u16 = 2;

/// Wire type name of `PingPacket`.
pub const TYPE_PING: &str = "PingPacket";
/// Wire version of `PingPacket`.
pub const VERSION_PING: u16 = 2;

/// Errors returned by discovery codec or UDP socket operations.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// FARS encoding or decoding error.
    #[error("FARS error in discovery packet: {0}")]
    Fars(#[from] FarsError),
    /// Encryption or decryption error on a discovery datagram.
    #[error("crypto error in discovery datagram: {0}")]
    Crypto(#[from] CryptoError),
    /// Host ID was empty or exceeded `MAX_HOST_ID_LEN`.
    #[error("invalid discovery host_id length {0}")]
    InvalidHostIdLen(usize),
    /// Underlying UDP socket I/O error.
    #[error("UDP discovery I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// `InitiateDiscoveryPacket` v1: the only unsolicited discovery packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitiateDiscoveryPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// Sender's 0-based Easy-Switch channel.
    pub channel: u32,
    /// Discovery flag (`1` while setup/add flow is open, `0` in steady state).
    pub flag: u8,
}

impl InitiateDiscoveryPacket {
    /// Encodes this packet as a complete `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, DiscoveryError> {
        let mut body = Writer::with_capacity(13);
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_u8(self.flag);
        Ok(SerializableEnvelope::new(
            TYPE_INITIATE_DISCOVERY,
            VERSION_INITIATE_DISCOVERY,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes the body of a `InitiateDiscoveryPacket` v1 envelope.
    pub fn decode_body(body: &[u8]) -> Result<Self, DiscoveryError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let flag = reader.read_u8()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            flag,
        })
    }
}

/// `BeaconPacket` v2: response to `InitiateDiscoveryPacket`.
///
/// `port` MUST carry the UDP discovery port the beacon is addressed to
/// (`59870` or `59871`), never the TCP session port (`59869`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeaconPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// Sender's 0-based Easy-Switch channel.
    pub channel: u32,
    /// Sender's host identifier.
    pub host_id: String,
    /// Flag copied from the answered `InitiateDiscoveryPacket`.
    pub flag: u8,
    /// UDP port this beacon is addressed to (`59870` or `59871`).
    pub port: u16,
}

impl BeaconPacket {
    /// Encodes this packet as a complete `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, DiscoveryError> {
        validate_host_id(&self.host_id)?;
        let mut body = Writer::with_capacity(20 + self.host_id.len());
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_string(&self.host_id)?;
        body.write_u8(self.flag);
        body.write_u16(self.port);
        Ok(SerializableEnvelope::new(TYPE_BEACON, VERSION_BEACON, body.into_bytes()).encode()?)
    }

    /// Decodes the body of a `BeaconPacket` v2 envelope.
    pub fn decode_body(body: &[u8]) -> Result<Self, DiscoveryError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let host_id = reader.read_string()?;
        validate_host_id(&host_id)?;
        let flag = reader.read_u8()?;
        let port = reader.read_u16()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            host_id,
            flag,
            port,
        })
    }
}

/// `PingPacket` v2: unicast response to `BeaconPacket`, addressed to the
/// Beacon's advertised UDP `port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// Sender's 0-based Easy-Switch channel.
    pub channel: u32,
    /// Sender's host identifier.
    pub host_id: String,
    /// Flag copied from the answered `BeaconPacket` (`1` = force discover).
    pub flag: u8,
    /// Sender's TCP session listening port (`59869`).
    pub port: u16,
}

impl PingPacket {
    /// Encodes this packet as a complete `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, DiscoveryError> {
        validate_host_id(&self.host_id)?;
        let mut body = Writer::with_capacity(20 + self.host_id.len());
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_string(&self.host_id)?;
        body.write_u8(self.flag);
        body.write_u16(self.port);
        Ok(SerializableEnvelope::new(TYPE_PING, VERSION_PING, body.into_bytes()).encode()?)
    }

    /// Decodes the body of a `PingPacket` v2 envelope.
    pub fn decode_body(body: &[u8]) -> Result<Self, DiscoveryError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let host_id = reader.read_string()?;
        validate_host_id(&host_id)?;
        let flag = reader.read_u8()?;
        let port = reader.read_u16()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            host_id,
            flag,
            port,
        })
    }
}

fn validate_host_id(host_id: &str) -> Result<(), DiscoveryError> {
    if host_id.is_empty() || host_id.len() > MAX_HOST_ID_LEN {
        return Err(DiscoveryError::InvalidHostIdLen(host_id.len()));
    }
    Ok(())
}

/// Decoded UDP discovery packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryPacket {
    /// `InitiateDiscoveryPacket` v1.
    InitiateDiscovery(InitiateDiscoveryPacket),
    /// `BeaconPacket` v2.
    Beacon(BeaconPacket),
    /// `PingPacket` v2.
    Ping(PingPacket),
    /// Any unknown packet type/version, preserved and skipped by `body_length`.
    Unknown(SerializableEnvelope),
}

impl DiscoveryPacket {
    /// Encodes this discovery packet into a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, DiscoveryError> {
        match self {
            Self::InitiateDiscovery(pkt) => pkt.encode(),
            Self::Beacon(pkt) => pkt.encode(),
            Self::Ping(pkt) => pkt.encode(),
            Self::Unknown(env) => Ok(env.encode()?),
        }
    }

    /// Decodes one `FARS` `Serializable` payload into a [`DiscoveryPacket`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let envelope = SerializableEnvelope::decode_exact(bytes)?;
        match (envelope.type_name.as_str(), envelope.version) {
            (TYPE_INITIATE_DISCOVERY, VERSION_INITIATE_DISCOVERY) => Ok(Self::InitiateDiscovery(
                InitiateDiscoveryPacket::decode_body(&envelope.body)?,
            )),
            (TYPE_BEACON, VERSION_BEACON) => {
                Ok(Self::Beacon(BeaconPacket::decode_body(&envelope.body)?))
            }
            (TYPE_PING, VERSION_PING) => Ok(Self::Ping(PingPacket::decode_body(&envelope.body)?)),
            _ => Ok(Self::Unknown(envelope)),
        }
    }
}

/// Encrypts a discovery packet into one UDP datagram under `master_key` with
/// no session header.
pub fn encode_discovery_datagram(
    master_key: &DeviceMasterKey,
    packet: &DiscoveryPacket,
) -> Result<Vec<u8>, DiscoveryError> {
    let payload = packet.encode()?;
    Ok(encrypt_frame(
        &master_key.key_id,
        master_key.key_bytes(),
        None,
        &payload,
    )?)
}

/// Decrypts and parses one UDP discovery datagram under `master_key`.
pub fn decode_discovery_datagram(
    master_key: &DeviceMasterKey,
    datagram: &[u8],
) -> Result<DiscoveryPacket, DiscoveryError> {
    let decrypted = decrypt_frame(
        &master_key.key_id,
        master_key.key_bytes(),
        datagram,
        DEFAULT_MAX_FRAME_LEN,
        false,
    )?;
    DiscoveryPacket::decode(&decrypted.payload)
}

/// Action produced by [`DiscoveryPolicy::handle_inbound`] for an accepted
/// discovery datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryAction {
    /// Reply to an `InitiateDiscoveryPacket` with a unicast `BeaconPacket`
    /// addressed to `target` (same UDP port the request arrived on).
    SendBeacon {
        /// Destination address `(peer_ip, received_on_port)`.
        target: SocketAddr,
        /// Outbound `BeaconPacket` whose `port` equals `target.port()`.
        packet: BeaconPacket,
    },
    /// Reply to a `BeaconPacket` with a unicast `PingPacket` addressed to
    /// `(peer_ip, beacon.port)` — never to the Beacon's ephemeral source port.
    SendPing {
        /// Destination address `(peer_ip, beacon.port)`.
        target: SocketAddr,
        /// Outbound `PingPacket` advertising our TCP session port.
        packet: PingPacket,
        /// Peer host ID from the beacon.
        peer_host_id: String,
        /// Peer Easy-Switch channel from the beacon.
        peer_channel: u32,
    },
    /// A `PingPacket` passed device/channel/flag checks.
    PingAccepted {
        /// Peer host ID.
        peer_host_id: String,
        /// Peer Easy-Switch channel.
        peer_channel: u32,
        /// Peer TCP session address `(peer_ip, ping.port)`.
        tcp_addr: SocketAddr,
        /// Wire `flag` (`1` = force discover).
        flag: u8,
        /// `true` when `flag == 1` and the peer was not yet in `known_peers`.
        is_add_trigger: bool,
        /// Native lower-channel dial rule (`own_channel < ping.channel`).
        lower_channel_should_dial: bool,
    },
}

/// Sans-I/O discovery validation and reply rules for one shared device.
#[derive(Clone, Debug)]
pub struct DiscoveryPolicy {
    /// Shared device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared device `unit_id`.
    pub serial: u32,
    /// Local host's 0-based Easy-Switch channel.
    pub own_channel: u32,
    /// Local host identifier.
    pub own_host_id: String,
    /// Local TCP session port advertised in `PingPacket::port` (default `59869`).
    pub tcp_port: u16,
    /// Stored host IDs indexed by peer Easy-Switch channel (`0..=2`).
    pub known_hosts_by_channel: HashMap<u32, String>,
}

impl DiscoveryPolicy {
    /// Evaluates one inbound discovery packet received from `src` on local UDP
    /// port `received_on_port`, returning the required reply or event, or
    /// `None` if the packet should be dropped silently.
    #[must_use]
    pub fn handle_inbound(
        &self,
        src: SocketAddr,
        received_on_port: u16,
        packet: DiscoveryPacket,
    ) -> Option<DiscoveryAction> {
        match packet {
            DiscoveryPacket::InitiateDiscovery(init) => {
                if init.devid != self.devid
                    || init.serial != self.serial
                    || init.channel == self.own_channel
                {
                    return None;
                }
                let target = SocketAddr::new(src.ip(), received_on_port);
                Some(DiscoveryAction::SendBeacon {
                    target,
                    packet: BeaconPacket {
                        devid: self.devid,
                        serial: self.serial,
                        channel: self.own_channel,
                        host_id: self.own_host_id.clone(),
                        flag: init.flag,
                        port: received_on_port,
                    },
                })
            }
            DiscoveryPacket::Beacon(beacon) => {
                if beacon.devid != self.devid
                    || beacon.serial != self.serial
                    || beacon.channel == self.own_channel
                    || beacon.channel > MAX_DISCOVERY_CHANNEL
                    || beacon.port == 0
                {
                    return None;
                }
                let host_matches = self
                    .known_hosts_by_channel
                    .get(&beacon.channel)
                    .is_some_and(|known| known == &beacon.host_id);
                if beacon.flag == 0 && !host_matches {
                    return None;
                }
                // Always reply to the port advertised inside BeaconPacket, never src.port().
                let target = SocketAddr::new(src.ip(), beacon.port);
                Some(DiscoveryAction::SendPing {
                    target,
                    packet: PingPacket {
                        devid: self.devid,
                        serial: self.serial,
                        channel: self.own_channel,
                        host_id: self.own_host_id.clone(),
                        flag: beacon.flag,
                        port: self.tcp_port,
                    },
                    peer_host_id: beacon.host_id,
                    peer_channel: beacon.channel,
                })
            }
            DiscoveryPacket::Ping(ping) => {
                if ping.devid != self.devid
                    || ping.serial != self.serial
                    || ping.channel == self.own_channel
                    || ping.channel > MAX_DISCOVERY_CHANNEL
                    || ping.port == 0
                {
                    return None;
                }
                let host_matches = self
                    .known_hosts_by_channel
                    .get(&ping.channel)
                    .is_some_and(|known| known == &ping.host_id);
                if ping.flag != 1 && !host_matches {
                    return None;
                }
                let already_known = self
                    .known_hosts_by_channel
                    .values()
                    .any(|known| known == &ping.host_id);
                Some(DiscoveryAction::PingAccepted {
                    peer_host_id: ping.host_id,
                    peer_channel: ping.channel,
                    tcp_addr: SocketAddr::new(src.ip(), ping.port),
                    flag: ping.flag,
                    is_add_trigger: ping.flag == 1 && !already_known,
                    lower_channel_should_dial: self.own_channel < ping.channel,
                })
            }
            DiscoveryPacket::Unknown(_) => None,
        }
    }
}

/// Dual-port UDP discovery listener (`59870` + `59871`) paired with an
/// ephemeral sender socket.
#[derive(Debug)]
pub struct DiscoveryTransport {
    broadcast_rx: UdpSocket,
    broadcast_port: u16,
    unicast_rx: UdpSocket,
    unicast_port: u16,
    sender: UdpSocket,
}

impl DiscoveryTransport {
    /// Binds both standard Options+ Flow UDP ports (`59870` and `59871`) on
    /// `0.0.0.0` plus an ephemeral UDP sender socket.
    pub fn bind_default() -> Result<Self, DiscoveryError> {
        Self::bind(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            UDP_BROADCAST_PORT,
            UDP_UNICAST_PORT,
        )
    }

    /// Binds custom UDP listener ports (for example `0` in unit tests) plus an
    /// ephemeral sender socket.
    pub fn bind(
        bind_ip: IpAddr,
        broadcast_port: u16,
        unicast_port: u16,
    ) -> Result<Self, DiscoveryError> {
        let broadcast_rx = bind_udp_listener(SocketAddr::new(bind_ip, broadcast_port), true)?;
        let bound_broadcast_port = broadcast_rx.local_addr()?.port();
        let unicast_rx = bind_udp_listener(SocketAddr::new(bind_ip, unicast_port), true)?;
        let bound_unicast_port = unicast_rx.local_addr()?.port();
        let sender = bind_udp_listener(SocketAddr::new(bind_ip, 0), true)?;
        Ok(Self {
            broadcast_rx,
            broadcast_port: bound_broadcast_port,
            unicast_rx,
            unicast_port: bound_unicast_port,
            sender,
        })
    }

    /// Returns the local UDP port bound for broadcast discovery (`59870` by default).
    #[must_use]
    pub const fn broadcast_port(&self) -> u16 {
        self.broadcast_port
    }

    /// Returns the local UDP port bound for unicast discovery (`59871` by default).
    #[must_use]
    pub const fn unicast_port(&self) -> u16 {
        self.unicast_port
    }

    /// Sends one encrypted discovery packet from the ephemeral sender socket
    /// to `target`.
    pub async fn send_packet(
        &self,
        target: SocketAddr,
        master_key: &DeviceMasterKey,
        packet: &DiscoveryPacket,
    ) -> Result<(), DiscoveryError> {
        let datagram = encode_discovery_datagram(master_key, packet)?;
        self.sender.send_to(&datagram, target).await?;
        Ok(())
    }

    /// Receives the next valid encrypted discovery packet on either bound UDP
    /// port, silently dropping datagrams with unknown `key_id` or bad tags.
    ///
    /// Returns `(source_addr, received_on_local_port, packet)`.
    pub async fn recv_packet(
        &self,
        master_key: &DeviceMasterKey,
    ) -> Result<(SocketAddr, u16, DiscoveryPacket), DiscoveryError> {
        let mut bcast_buf = vec![0u8; DEFAULT_MAX_FRAME_LEN + 64];
        let mut ucast_buf = vec![0u8; DEFAULT_MAX_FRAME_LEN + 64];
        loop {
            let (len, src, local_port, slice) = tokio::select! {
                res = self.broadcast_rx.recv_from(&mut bcast_buf) => {
                    let (len, src) = res?;
                    (len, src, self.broadcast_port, &bcast_buf[..len])
                }
                res = self.unicast_rx.recv_from(&mut ucast_buf) => {
                    let (len, src) = res?;
                    (len, src, self.unicast_port, &ucast_buf[..len])
                }
            };
            match decode_discovery_datagram(master_key, slice) {
                Ok(packet) => return Ok((src, local_port, packet)),
                Err(err) => {
                    trace!(
                        %src,
                        local_port,
                        len,
                        ?err,
                        "dropping unauthenticated or malformed Options+ discovery datagram"
                    );
                }
            }
        }
    }
}

fn bind_udp_listener(addr: SocketAddr, broadcast: bool) -> Result<UdpSocket, std::io::Error> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if broadcast && addr.is_ipv4() {
        socket.set_broadcast(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
    };

    use super::{
        BeaconPacket, DiscoveryAction, DiscoveryPacket, DiscoveryPolicy, DiscoveryTransport,
        InitiateDiscoveryPacket, PingPacket, TCP_SESSION_PORT, UDP_BROADCAST_PORT,
        UDP_UNICAST_PORT,
    };
    use crate::optionsplus::crypto::{derive_master_key, encrypt_frame_with_iv_and_padding};

    fn test_master_key() -> crate::optionsplus::crypto::DeviceMasterKey {
        derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
    }

    #[test]
    fn discovery_packets_match_ch4_and_serializable_vectors() {
        // From vectors.json: serializable.PingPacket
        let ping_vec = PingPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            host_id: "testhost".to_owned(),
            flag: 0,
            port: TCP_SESSION_PORT,
        };
        let ping_vec_bytes = ping_vec.encode().unwrap();
        assert_eq!(
            hex::encode(&ping_vec_bytes),
            "464152531550696e675061636b657400023100021234deadbeef000000011174657374686f737400e9dd"
        );
        assert_eq!(
            DiscoveryPacket::decode(&ping_vec_bytes).unwrap(),
            DiscoveryPacket::Ping(ping_vec)
        );

        // From vectors.json: ch4_discovery.initiate
        let initiate = InitiateDiscoveryPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 0,
            flag: 1,
        };
        let init_bytes = initiate.encode().unwrap();
        assert_eq!(
            hex::encode(&init_bytes),
            "464152532f496e697469617465446973636f766572795061636b657400011b00021234deadbeef0000000001"
        );
        assert_eq!(
            DiscoveryPacket::decode(&init_bytes).unwrap(),
            DiscoveryPacket::InitiateDiscovery(initiate)
        );

        // From vectors.json: ch4_discovery.beacon
        let beacon = BeaconPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            host_id: "hostB".to_owned(),
            flag: 1,
            port: UDP_BROADCAST_PORT,
        };
        let beacon_bytes = beacon.encode().unwrap();
        assert_eq!(
            hex::encode(&beacon_bytes),
            "4641525319426561636f6e5061636b657400022b00021234deadbeef000000010b686f73744201e9de"
        );
        assert_eq!(
            DiscoveryPacket::decode(&beacon_bytes).unwrap(),
            DiscoveryPacket::Beacon(beacon)
        );

        // From vectors.json: ch4_discovery.ping
        let ping = PingPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 0,
            host_id: "hostA".to_owned(),
            flag: 1,
            port: TCP_SESSION_PORT,
        };
        let ping_bytes = ping.encode().unwrap();
        assert_eq!(
            hex::encode(&ping_bytes),
            "464152531550696e675061636b657400022b00021234deadbeef000000000b686f73744101e9dd"
        );
        assert_eq!(
            DiscoveryPacket::decode(&ping_bytes).unwrap(),
            DiscoveryPacket::Ping(ping)
        );

        // From vectors.json: ch4_discovery.initiate_frame (119 bytes)
        let mk = test_master_key();
        let iv: [u8; 12] = hex::decode("000102030405060708090a0b")
            .unwrap()
            .try_into()
            .unwrap();
        let frame = encrypt_frame_with_iv_and_padding(
            &mk.key_id,
            mk.key_bytes(),
            iv,
            &[0xaa],
            None,
            &init_bytes,
        )
        .unwrap();
        assert_eq!(frame.len(), 119);
        assert_eq!(
            hex::encode(&frame),
            "4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36\
             00000053000c0000002f0010000102030405060708090a0b\
             8979e5c94e5d2cd6b1fd05f8c17bb03e4380651a1816289a8cb45e5d09290f77\
             f047905949c27dd341b469f1fd613486e6266d458ee51f9e1ea827d8493022"
        );
    }

    #[test]
    fn beacon_reply_uses_advertised_port_never_ephemeral_source_port() {
        let policy = DiscoveryPolicy {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            own_channel: 0,
            own_host_id: "hostA".to_owned(),
            tcp_port: TCP_SESSION_PORT,
            known_hosts_by_channel: HashMap::new(),
        };

        let ephemeral_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 41234);
        let beacon = BeaconPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            host_id: "hostB".to_owned(),
            flag: 1,
            port: UDP_UNICAST_PORT,
        };

        let action = policy
            .handle_inbound(
                ephemeral_src,
                UDP_BROADCAST_PORT,
                DiscoveryPacket::Beacon(beacon),
            )
            .unwrap();
        match action {
            DiscoveryAction::SendPing { target, packet, .. } => {
                assert_eq!(target.port(), UDP_UNICAST_PORT);
                assert_ne!(target.port(), ephemeral_src.port());
                assert_eq!(packet.port, TCP_SESSION_PORT);
                assert_eq!(packet.flag, 1);
            }
            other => panic!("expected SendPing, got {other:?}"),
        }

        // Same-channel packets (own broadcast echo) are silently ignored.
        let own_echo = InitiateDiscoveryPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 0,
            flag: 1,
        };
        assert_eq!(
            policy.handle_inbound(
                ephemeral_src,
                UDP_BROADCAST_PORT,
                DiscoveryPacket::InitiateDiscovery(own_echo)
            ),
            None
        );
    }

    #[tokio::test]
    async fn udp_transport_exchanges_encrypted_packets_and_drops_bad_keys() {
        let mk = test_master_key();
        let wrong_mk = derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        )
        .unwrap();

        let transport = DiscoveryTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0).unwrap();
        let ucast_target =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), transport.unicast_port());

        let bad_packet = DiscoveryPacket::InitiateDiscovery(InitiateDiscoveryPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            flag: 0,
        });
        let good_packet = DiscoveryPacket::Beacon(BeaconPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            host_id: "hostB".to_owned(),
            flag: 1,
            port: transport.unicast_port(),
        });

        // First send an invalid-key datagram, then a valid one; receiver must drop the first silently.
        transport
            .send_packet(ucast_target, &wrong_mk, &bad_packet)
            .await
            .unwrap();
        transport
            .send_packet(ucast_target, &mk, &good_packet)
            .await
            .unwrap();

        let (_src, local_port, received) = transport.recv_packet(&mk).await.unwrap();
        assert_eq!(local_port, transport.unicast_port());
        assert_eq!(received, good_packet);
    }
}
