//! The kernel's WireGuard over netlink: `ip` and `wg`, without running either.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV6;

use futures::StreamExt;
use futures::TryStreamExt;
use genetlink::GenetlinkHandle;
use interfaces::frame::Mac;
use netlink_packet_core::NLM_F_ACK;
use netlink_packet_core::NLM_F_DUMP;
use netlink_packet_core::NLM_F_REQUEST;
use netlink_packet_core::NetlinkMessage;
use netlink_packet_core::NetlinkPayload;
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::WireguardAddressFamily;
use netlink_packet_wireguard::WireguardAllowedIp;
use netlink_packet_wireguard::WireguardAllowedIpAttr;
use netlink_packet_wireguard::WireguardAttribute;
use netlink_packet_wireguard::WireguardCmd;
use netlink_packet_wireguard::WireguardMessage;
use netlink_packet_wireguard::WireguardPeer;
use netlink_packet_wireguard::WireguardPeerAttribute;
use netlink_packet_wireguard::WireguardPeerFlags;
use rtnetlink::Handle;
use rtnetlink::LinkUnspec;
use rtnetlink::LinkWireguard;
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::address::AddressFlags;
use rtnetlink::packet_route::address::AddressHeaderFlags;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::link::LinkMessage;
use thiserror::Error;
use tokio::task::AbortHandle;

use crate::HandshakeStamp;
use crate::Kernel;
use crate::MIN_TAP_MTU;
use crate::OwnIdentity;
use crate::Peer;
use crate::TUNNEL_OVERHEAD;
use crate::addr;

/// Marks an interface as ours (`ip link` shows it as `alias`), so that one left
/// behind by a crash is replaced and one an operator made is not.
const ALIAS: &str = "wayfinder tunnel";

/// Where the tunnel sits.
#[derive(Clone, Debug)]
pub struct TunnelConfig {
    /// The WireGuard interface to create.
    pub device_name: String,
    /// The UDP port WireGuard uses. The same on every node of the mesh, since
    /// no node is told another's.
    pub port: u16,
    /// The mesh's TAP device, which must exist and be up.
    pub tap_name: String,
    /// That device's MTU.
    pub tap_mtu: u16,
    /// This node's mesh address, which is the TAP's hardware address.
    pub mac: Mac,
}

/// Why the tunnel could not be created.
#[derive(Debug, Error)]
pub enum SetupError {
    /// The TAP is too small to carry the tunnel's IPv6.
    #[error("the TAP's MTU is {0}, and a WireGuard tunnel needs at least {MIN_TAP_MTU}")]
    MtuTooSmall(u16),
    /// The TAP named in the configuration does not exist.
    #[error("no network interface is called {0}")]
    NoTap(String),
    /// The name is taken by an interface this program did not create.
    #[error("{0} already exists and was not created by wayfinder; pick another device_name")]
    NameTaken(String),
    /// The kernel refused to make a WireGuard interface.
    #[error("cannot create {device}: {source} (does this kernel have WireGuard?)")]
    NoWireGuard {
        /// The interface asked for.
        device: String,
        /// What the kernel said.
        source: rtnetlink::Error,
    },
    /// The kernel refused the TAP an IPv6 address.
    #[error("cannot give {device} an IPv6 address: {source} (is net.ipv6.conf.all.disable_ipv6 set?)")]
    NoIpv6 {
        /// The interface asked for.
        device: String,
        /// What the kernel said.
        source: rtnetlink::Error,
    },
    /// Any other request the kernel refused.
    #[error(transparent)]
    Netlink(#[from] rtnetlink::Error),
    /// A WireGuard request, or a netlink socket, failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The tunnel's interface in the running kernel. Dropping this leaves the
/// interface; [`delete`](Self::delete) takes it down.
pub struct LinuxKernel {
    route: Handle,
    genl: GenetlinkHandle,
    /// The tasks that drive the two netlink sockets.
    connections: [AbortHandle; 2],
    config: TunnelConfig,
    tap_index: u32,
    tunnel_index: u32,
    /// The tunnel address set at present.
    address: Option<Ipv6Addr>,
}

impl LinuxKernel {
    /// Create the tunnel interface, with no key, address or peers yet.
    ///
    /// Needs `CAP_NET_ADMIN`, which creating the TAP needed too.
    pub async fn create(config: TunnelConfig) -> Result<Self, SetupError> {
        if config.tap_mtu < MIN_TAP_MTU {
            return Err(SetupError::MtuTooSmall(config.tap_mtu));
        }
        let (connection, route, _) = rtnetlink::new_connection()?;
        let route_task = tokio::spawn(connection).abort_handle();
        let (connection, genl, _) = genetlink::new_connection()?;
        let genl_task = tokio::spawn(connection).abort_handle();

        let tap_index = find_link(&route, &config.tap_name)
            .await?
            .ok_or_else(|| SetupError::NoTap(config.tap_name.clone()))?
            .header
            .index;

        let device = &config.device_name;
        delete_ours(&route, device).await?;

        add_address(&route, tap_index, addr::link_local(config.mac), 64)
            .await
            .map_err(|source| SetupError::NoIpv6 {
                device: config.tap_name.clone(),
                source,
            })?;

        let mtu = u32::from(config.tap_mtu - TUNNEL_OVERHEAD);
        route
            .link()
            .add(LinkWireguard::new(device).mtu(mtu).build())
            .execute()
            .await
            .map_err(|source| SetupError::NoWireGuard {
                device: device.clone(),
                source,
            })?;
        let tunnel_index = find_link(&route, device)
            .await?
            .ok_or_else(|| SetupError::NoTap(device.clone()))?
            .header
            .index;
        // The alias in a second request, because the kernel ignores it in the
        // first.
        route
            .link()
            .set(
                LinkUnspec::new_with_index(tunnel_index)
                    .append_extra_attribute(LinkAttribute::IfAlias(ALIAS.into()))
                    .up()
                    .build(),
            )
            .execute()
            .await?;
        // One route for every tunnel address there could be, so that traffic to
        // a node without a peer is refused here and never leaves in the clear by
        // a default route.
        route
            .route()
            .add(
                RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(addr::tunnel_prefix(), addr::PREFIX_LEN)
                    .output_interface(tunnel_index)
                    .build(),
            )
            .replace()
            .execute()
            .await?;

        let mut this = Self {
            route,
            genl,
            connections: [route_task, genl_task],
            config,
            tap_index,
            tunnel_index,
            address: None,
        };
        this.set_device(vec![WireguardAttribute::ListenPort(this.config.port)])
            .await?;
        Ok(this)
    }

    /// Delete the tunnel interface called `device_name`, and with it the
    /// private key the kernel holds. Fine if it is already gone.
    ///
    /// By name rather than on a `LinuxKernel`, because at shutdown the task
    /// that owned one has been cancelled.
    pub async fn delete(device_name: &str) -> Result<(), SetupError> {
        let (connection, route, _) = rtnetlink::new_connection()?;
        let task = tokio::spawn(connection);
        let outcome = delete_ours(&route, device_name).await;
        task.abort();
        outcome
    }

    /// Change the WireGuard interface.
    async fn set_device(&mut self, change: Vec<WireguardAttribute>) -> io::Result<()> {
        let mut attributes = vec![WireguardAttribute::IfIndex(self.tunnel_index)];
        attributes.extend(change);
        self.request(WireguardCmd::SetDevice, attributes, NLM_F_ACK)
            .await
            .map(|_| ())
    }

    /// Send one WireGuard request and collect what comes back.
    async fn request(
        &mut self,
        cmd: WireguardCmd,
        attributes: Vec<WireguardAttribute>,
        flags: u16,
    ) -> io::Result<Vec<WireguardMessage>> {
        let message = GenlMessage::from_payload(WireguardMessage { cmd, attributes });
        let mut message = NetlinkMessage::from(message);
        message.header.flags = NLM_F_REQUEST | flags;
        let mut replies = self
            .genl
            .request(message)
            .await
            .map_err(io::Error::other)?;
        let mut out = Vec::new();
        while let Some(reply) = replies.next().await {
            match reply.map_err(io::Error::other)?.payload {
                // An acknowledgement is an "error" with no code.
                NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                NetlinkPayload::InnerMessage(m) => out.push(m.payload),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The outer address `mac` listens on.
    fn endpoint(&self, mac: Mac) -> SocketAddr {
        SocketAddrV6::new(addr::link_local(mac), self.config.port, 0, self.tap_index).into()
    }
}

impl Drop for LinuxKernel {
    fn drop(&mut self) {
        for task in &self.connections {
            task.abort();
        }
    }
}

impl Kernel for LinuxKernel {
    type Error = SetupError;

    async fn set_identity(&mut self, own: Option<&OwnIdentity>) -> Result<(), SetupError> {
        // An all-zero key is how the kernel is told to forget one.
        let private_key = own.map_or([0; 32], |o| o.private_key);
        self.set_device(vec![
            WireguardAttribute::Flags(
                netlink_packet_wireguard::WireguardDeviceFlags::ReplacePeers,
            ),
            WireguardAttribute::PrivateKey(private_key),
            WireguardAttribute::Peers(Vec::new()),
        ])
        .await?;
        let wanted = own.map(|o| addr::tunnel_address(&o.ed_pubkey));
        if self.address != wanted {
            if let Some(old) = self.address.take() {
                del_address(&self.route, self.tunnel_index, old).await?;
            }
            if let Some(new) = wanted {
                add_address(&self.route, self.tunnel_index, new, 128).await?;
                self.address = Some(new);
                tracing::info!(
                    device = %self.config.device_name,
                    address = %new,
                    "wireguard: tunnel address set"
                );
            }
        }
        Ok(())
    }

    async fn add_peer(&mut self, peer: &Peer) -> Result<(), SetupError> {
        // Named by hand so that the tunnel never asks the mesh who has an
        // address: the question is a flood, and the answer is in the address.
        self.route
            .neighbours()
            .add(self.tap_index, addr::link_local(peer.mac).into())
            .link_layer_address(&peer.mac.0)
            .replace()
            .execute()
            .await?;
        self.set_device(vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(peer.public_key),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::ReplaceAllowedIps),
            WireguardPeerAttribute::Endpoint(self.endpoint(peer.mac)),
            WireguardPeerAttribute::AllowedIps(vec![WireguardAllowedIp(vec![
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
                WireguardAllowedIpAttr::IpAddr(IpAddr::V6(peer.address)),
                WireguardAllowedIpAttr::Cidr(128),
            ])]),
        ])])])
        .await?;
        Ok(())
    }

    async fn remove_peer(&mut self, peer: &Peer) -> Result<(), SetupError> {
        // The peer's neighbour entry stays: it is only where the address is, it
        // is derived rather than learned, and it admits nothing.
        self.set_device(vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(peer.public_key),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
        ])])])
        .await?;
        Ok(())
    }

    async fn last_handshakes(&mut self) -> Result<HashMap<[u8; 32], HandshakeStamp>, SetupError> {
        let device = vec![WireguardAttribute::IfIndex(self.tunnel_index)];
        let replies = self
            .request(WireguardCmd::GetDevice, device, NLM_F_DUMP)
            .await?;
        let mut stamps = HashMap::new();
        for peer in replies
            .into_iter()
            .flat_map(|m| m.attributes)
            .filter_map(|a| match a {
                WireguardAttribute::Peers(peers) => Some(peers),
                _ => None,
            })
            .flatten()
        {
            let mut key = None;
            let mut stamp = None;
            for attribute in &peer.0 {
                match attribute {
                    WireguardPeerAttribute::PublicKey(k) => key = Some(*k),
                    WireguardPeerAttribute::LastHandshake(t) => {
                        stamp = Some((t.seconds, t.nano_seconds));
                    }
                    _ => {}
                }
            }
            if let (Some(key), Some(stamp)) = (key, stamp.filter(|s| *s != (0, 0))) {
                stamps.insert(key, stamp);
            }
        }
        Ok(stamps)
    }
}

/// The interface called `name`, if there is one.
async fn find_link(route: &Handle, name: &str) -> Result<Option<LinkMessage>, rtnetlink::Error> {
    const ENODEV: i32 = 19;
    match route
        .link()
        .get()
        .match_name(name)
        .execute()
        .try_next()
        .await
    {
        Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -ENODEV => Ok(None),
        other => other,
    }
}

/// Delete the interface called `name` if this program made it, and refuse if
/// something else did.
async fn delete_ours(route: &Handle, name: &str) -> Result<(), SetupError> {
    let Some(old) = find_link(route, name).await? else {
        return Ok(());
    };
    let ours = old
        .attributes
        .iter()
        .any(|a| matches!(a, LinkAttribute::IfAlias(s) if s == ALIAS));
    if !ours {
        return Err(SetupError::NameTaken(name.into()));
    }
    Ok(route.link().del(old.header.index).execute().await?)
}

/// Give interface `index` an address, usable at once: the check for a duplicate
/// is a multicast, and a derived address needs none.
async fn add_address(
    route: &Handle,
    index: u32,
    address: Ipv6Addr,
    prefix_len: u8,
) -> Result<(), rtnetlink::Error> {
    let mut request = route
        .address()
        .add(index, address.into(), prefix_len)
        .replace();
    let message = request.message_mut();
    message.header.flags |= AddressHeaderFlags::Nodad;
    message
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Nodad));
    request.execute().await
}

/// Take `address` off interface `index`.
async fn del_address(
    route: &Handle,
    index: u32,
    address: Ipv6Addr,
) -> Result<(), rtnetlink::Error> {
    let message = rtnetlink::AddressMessageBuilder::<Ipv6Addr>::new()
        .index(index)
        .address(address, 128)
        .build();
    route.address().del(message).execute().await
}
