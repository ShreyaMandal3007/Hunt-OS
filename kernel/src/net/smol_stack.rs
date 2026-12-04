// ============================================================================
// Hunt OS - smoltcp TCP/IP Stack Integration (no_std, Zero-Alloc)
// Protocols: Ethernet/ARP, IPv4, IPv6/NDISC, DHCPv4, DNS, TCP, UDP
// Security: Every outbound Ethernet frame passes through `KernelKillSwitch`.
// ============================================================================

use smoltcp::iface::{Config, Interface, SocketSet, SocketStorage};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, dns, tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    DnsQueryType, EthernetAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address,
};

use super::killswitch::{EgressVerdict, KernelKillSwitch};
use crate::serial_print;

const MAX_FRAME_LEN: usize = 1536;
const RING_SLOTS: usize = 16;

/// Zero-alloc virtual Ethernet PHY bridging smoltcp to Hunt OS's KernelKillSwitch
pub struct KillSwitchEthernetPhy {
    rx_queue: [[u8; MAX_FRAME_LEN]; RING_SLOTS],
    rx_lens: [usize; RING_SLOTS],
    rx_head: usize,
    rx_tail: usize,
    rx_count: usize,
    pub local_mac: [u8; 6],
    pub killswitch: KernelKillSwitch,
    pub uses_tor: bool,
    pub app_authorized: bool,
    pub arp_seen: bool,
    pub dhcp_discover_seen: bool,
    pub dns_query_seen: bool,
    pub ipv6_packet_seen: bool,
}

impl KillSwitchEthernetPhy {
    pub const fn new() -> Self {
        Self {
            rx_queue: [[0u8; MAX_FRAME_LEN]; RING_SLOTS],
            rx_lens: [0; RING_SLOTS],
            rx_head: 0,
            rx_tail: 0,
            rx_count: 0,
            local_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            killswitch: KernelKillSwitch::new(),
            uses_tor: false,
            app_authorized: true,
            arp_seen: false,
            dhcp_discover_seen: false,
            dns_query_seen: false,
            ipv6_packet_seen: false,
        }
    }

    fn push_rx(&mut self, frame: &[u8]) {
        if frame.len() > MAX_FRAME_LEN || self.rx_count >= RING_SLOTS {
            return;
        }
        self.rx_queue[self.rx_tail][..frame.len()].copy_from_slice(frame);
        self.rx_lens[self.rx_tail] = frame.len();
        self.rx_tail = (self.rx_tail + 1) % RING_SLOTS;
        self.rx_count += 1;
    }

    fn enqueue_loopback(&mut self, frame: &[u8]) {
        if frame.len() > MAX_FRAME_LEN {
            return;
        }

        // Enforce Kernel Kill Switch before allowing ANY frame onto the virtual wire
        if self.killswitch.check_egress(self.uses_tor, self.app_authorized)
            != EgressVerdict::AllowTunnel
        {
            return;
        }

        // Inspect EtherType telemetry: 0x0800 = IPv4, 0x86DD = IPv6, 0x0806 = ARP
        if frame.len() >= 14 {
            if frame[12] == 0x86 && frame[13] == 0xDD {
                self.ipv6_packet_seen = true;
            } else if frame[12] == 0x08 && frame[13] == 0x06 && frame.len() >= 42 {
                // ARP Request (opcode == 1) -> synthesize virtual gateway ARP Reply for 10.100.2.1
                let opcode = u16::from_be_bytes([frame[20], frame[21]]);
                if opcode == 1 {
                    self.arp_seen = true;
                    let target_ip = &frame[38..42];
                    let responder_mac: [u8; 6] = if target_ip == [10, 100, 2, 20] {
                        self.local_mac
                    } else {
                        [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE]
                    };
                    let mut reply = [0u8; 42];
                    reply[0..6].copy_from_slice(&frame[6..12]);   // dst MAC = requester
                    reply[6..12].copy_from_slice(&responder_mac); // src MAC = responder
                    reply[12..14].copy_from_slice(&[0x08, 0x06]); // ARP
                    reply[14..16].copy_from_slice(&[0x00, 0x01]); // Ethernet
                    reply[16..18].copy_from_slice(&[0x08, 0x00]); // IPv4
                    reply[18] = 6;
                    reply[19] = 4;
                    reply[20..22].copy_from_slice(&[0x00, 0x02]); // Reply
                    reply[22..28].copy_from_slice(&responder_mac); // sender MAC
                    reply[28..32].copy_from_slice(&frame[38..42]); // sender IP = target IP
                    reply[32..38].copy_from_slice(&frame[22..28]); // target MAC
                    reply[38..42].copy_from_slice(&frame[28..32]); // target IP
                    self.push_rx(&reply);
                    return;
                }
            } else if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x00 && frame[23] == 17 {
                let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
                if dst_port == 67 {
                    self.dhcp_discover_seen = true;
                } else if dst_port == 53 {
                    self.dns_query_seen = true;
                }
            }
        }

        self.push_rx(frame);
    }
}

pub struct HuntRxToken {
    buf: [u8; MAX_FRAME_LEN],
    len: usize,
}

impl RxToken for HuntRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.buf[..self.len])
    }
}

pub struct HuntTxToken<'a> {
    phy: &'a mut KillSwitchEthernetPhy,
}

impl<'a> TxToken for HuntTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut tmp = [0u8; MAX_FRAME_LEN];
        let clamped = len.min(MAX_FRAME_LEN);
        let res = f(&mut tmp[..clamped]);
        self.phy.enqueue_loopback(&tmp[..clamped]);
        res
    }
}

impl Device for KillSwitchEthernetPhy {
    type RxToken<'a> = HuntRxToken;
    type TxToken<'a> = HuntTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_count == 0 {
            return None;
        }
        let len = self.rx_lens[self.rx_head];
        let mut buf = [0u8; MAX_FRAME_LEN];
        buf[..len].copy_from_slice(&self.rx_queue[self.rx_head][..len]);
        self.rx_head = (self.rx_head + 1) % RING_SLOTS;
        self.rx_count -= 1;

        Some((HuntRxToken { buf, len }, HuntTxToken { phy: self }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(HuntTxToken { phy: self })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

// Static socket buffers so zero stack overflow or heap alloc occurs in bare-metal kernel
static mut PHY_STORAGE: KillSwitchEthernetPhy = KillSwitchEthernetPhy::new();
static mut TCP_SRV_RX: [u8; 512] = [0; 512];
static mut TCP_SRV_TX: [u8; 512] = [0; 512];
static mut TCP_CLI_RX: [u8; 512] = [0; 512];
static mut TCP_CLI_TX: [u8; 512] = [0; 512];
static mut UDP_RX_BUF: [u8; 512] = [0; 512];
static mut UDP_TX_BUF: [u8; 512] = [0; 512];

/// Run smoltcp verification across ARP, IPv4, IPv6, DHCPv4, DNS, UDP, TCP & mid-transfer Kill Switch
pub fn verify_smoltcp_stack_and_killswitch(
    session_mac: [u8; 6],
    session_seed: u64,
) -> Result<(u64, u64), &'static str> {
    // SAFETY: Serialized single-core boot verification over static socket buffers.
    // Logged as UNSAFE-0016 in docs/UNSAFE.md.
    let phy = unsafe { &mut *core::ptr::addr_of_mut!(PHY_STORAGE) };
    *phy = KillSwitchEthernetPhy::new();
    phy.local_mac = session_mac;
    phy.killswitch.set_wireguard_state(true);

    let mut config = Config::new(EthernetAddress(session_mac).into());
    config.random_seed = session_seed;

    let mut now = Instant::from_millis(1000);
    let mut iface = Interface::new(config, phy, now);
    iface.update_ip_addrs(|ip_addrs| {
        let _ = ip_addrs.push(IpCidr::new(IpAddress::v4(10, 100, 2, 20), 24));
        let _ = ip_addrs.push(IpCidr::new(IpAddress::v6(0xfdaa, 0, 0, 0, 0, 0, 0, 2), 64));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 100, 2, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfdaa, 0, 0, 0, 0, 0, 0, 1));

    // Create TCP Server, TCP Client, UDP, DHCPv4, and DNS sockets
    let (tcp_srv_rx, tcp_srv_tx, tcp_cli_rx, tcp_cli_tx, udp_rx_b, udp_tx_b) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(TCP_SRV_RX),
            &mut *core::ptr::addr_of_mut!(TCP_SRV_TX),
            &mut *core::ptr::addr_of_mut!(TCP_CLI_RX),
            &mut *core::ptr::addr_of_mut!(TCP_CLI_TX),
            &mut *core::ptr::addr_of_mut!(UDP_RX_BUF),
            &mut *core::ptr::addr_of_mut!(UDP_TX_BUF),
        )
    };

    let tcp_srv = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tcp_srv_rx[..]),
        tcp::SocketBuffer::new(&mut tcp_srv_tx[..]),
    );
    let tcp_cli = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tcp_cli_rx[..]),
        tcp::SocketBuffer::new(&mut tcp_cli_tx[..]),
    );

    let mut udp_rx_meta = [udp::PacketMetadata::EMPTY; 4];
    let mut udp_tx_meta = [udp::PacketMetadata::EMPTY; 4];
    let udp_sock = udp::Socket::new(
        udp::PacketBuffer::new(&mut udp_rx_meta[..], &mut udp_rx_b[..]),
        udp::PacketBuffer::new(&mut udp_tx_meta[..], &mut udp_tx_b[..]),
    );

    let dhcp_sock = dhcpv4::Socket::new();
    let dns_servers = [IpAddress::v4(10, 100, 2, 1)];
    let mut dns_queries: [Option<dns::DnsQuery>; 2] = [const { None }; 2];
    let dns_sock = dns::Socket::new(&dns_servers, &mut dns_queries[..]);

    let mut socket_storage: [SocketStorage; 5] = Default::default();
    let mut sockets = SocketSet::new(&mut socket_storage[..]);
    let srv_h = sockets.add(tcp_srv);
    let cli_h = sockets.add(tcp_cli);
    let udp_h = sockets.add(udp_sock);
    let _dhcp_h = sockets.add(dhcp_sock);
    let dns_h = sockets.add(dns_sock);

    // 1. Trigger DNS query, UDP datagram (IPv4 + IPv6 NDISC), and TCP connection
    {
        let sock = sockets.get_mut::<dns::Socket>(dns_h);
        let _ = sock
            .start_query(iface.context(), "hunt.internal", DnsQueryType::A)
            .map_err(|_| "DNS start_query failed")?;
    }
    {
        let sock = sockets.get_mut::<udp::Socket>(udp_h);
        sock.bind(5500).map_err(|_| "UDP bind failed")?;
        sock.send_slice(b"HUNT_UDP_OK", (IpAddress::v4(10, 100, 2, 20), 5500))
            .map_err(|_| "UDP send failed")?;
        // Also emit an IPv6 packet so NDISC/IPv6 egress is exercised
        let _ = sock.send_slice(
            b"HUNT_V6",
            (IpAddress::v6(0xfdaa, 0, 0, 0, 0, 0, 0, 2), 5500),
        );
    }
    {
        let sock = sockets.get_mut::<tcp::Socket>(srv_h);
        sock.listen(8080).map_err(|_| "TCP listen failed")?;
    }
    {
        let sock = sockets.get_mut::<tcp::Socket>(cli_h);
        sock.connect(iface.context(), (IpAddress::v4(10, 100, 2, 20), 8080), 49152)
            .map_err(|_| "TCP connect failed")?;
    }

    let mut tcp_received = false;
    let mut udp_received = false;

    // 2. Bounded poll loop with Tunnel UP
    for _step in 0..80 {
        while iface.poll(now, phy, &mut sockets) {}

        while sockets.get::<udp::Socket>(udp_h).can_recv() {
            let _ = sockets
                .get_mut::<udp::Socket>(udp_h)
                .recv()
                .map(|(data, _)| {
                    if data == b"HUNT_UDP_OK" {
                        udp_received = true;
                    }
                });
        }

        if sockets.get::<tcp::Socket>(cli_h).can_send() {
            let _ = sockets.get_mut::<tcp::Socket>(cli_h).send_slice(b"HUNT_TCP_WG");
        }
        if sockets.get::<tcp::Socket>(srv_h).can_recv() {
            let _ = sockets.get_mut::<tcp::Socket>(srv_h).recv(|buf| {
                if buf == b"HUNT_TCP_WG" {
                    tcp_received = true;
                }
                (buf.len(), ())
            });
        }

        if tcp_received
            && udp_received
            && phy.arp_seen
            && phy.dhcp_discover_seen
            && phy.dns_query_seen
            && phy.ipv6_packet_seen
        {
            break;
        }
        now += Duration::from_millis(50);
    }

    if !tcp_received {
        return Err("smoltcp failed TCP loopback transfer");
    }
    if !udp_received {
        return Err("smoltcp failed UDP loopback transfer");
    }
    if !phy.arp_seen {
        return Err("smoltcp did not exercise ARP resolution");
    }
    if !phy.dhcp_discover_seen {
        return Err("smoltcp did not emit DHCPv4 discover");
    }
    if !phy.dns_query_seen {
        return Err("smoltcp did not emit DNS query");
    }
    if !phy.ipv6_packet_seen {
        return Err("smoltcp did not emit IPv6 packet");
    }

    let forwarded_before_kill = phy.killswitch.packets_forwarded;
    serial_print("[SMOLTCP] Ethernet/ARP, IPv4/IPv6, DHCPv4, DNS, UDP & TCP transfer PASSED\n")?;

    // 3. MID-TRANSFER KILL SWITCH TEST: Kill WireGuard tunnel and attempt packet egress
    phy.killswitch.set_wireguard_state(false);
    let dropped_before = phy.killswitch.packets_dropped;

    for _ in 0..5 {
        let _ = sockets
            .get_mut::<udp::Socket>(udp_h)
            .send_slice(b"LEAK_TEST", (IpAddress::v4(10, 100, 2, 1), 9999));
        now += Duration::from_millis(50);
        iface.poll(now, phy, &mut sockets);
    }

    let dropped_after = phy.killswitch.packets_dropped;
    if phy.killswitch.packets_forwarded != forwarded_before_kill || dropped_after <= dropped_before {
        return Err("SECURITY BREACH: Kill switch failed to drop outbound packets after tunnel kill!");
    }

    serial_print("[KILLSWITCH] Mid-transfer tunnel kill verified: 100% egress packets DROPPED\n")?;
    Ok((forwarded_before_kill, dropped_after - dropped_before))
}
