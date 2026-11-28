//! End-to-end integration tests for `serial-nat` covering ICMP, UDP/DNS,
//! inbound TCP port-forwarding, outbound TCP NAT, flow control, retransmits,
//! and real POSIX PTY transport.

use std::ffi::{CStr, OsStr};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use serial_nat::bridge::{Bridge, BridgeConfig};
use serial_nat::icmp::{build_icmp_echo, IcmpEcho, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST};
use serial_nat::ip::{
    build_ipv4_packet, Ipv4Packet, DEFAULT_TTL, PROTO_ICMP, PROTO_TCP, PROTO_UDP,
};
use serial_nat::slip::{encode, SlipDecoder, END, ESC, ESC_END, ESC_ESC};
use serial_nat::tcp::{
    build_tcp_segment, PortForward, TcpBuildArgs, TcpSegment, FLAG_ACK, FLAG_FIN, FLAG_PSH,
    FLAG_RST, FLAG_SYN, INITIAL_RTO, MAX_BRIDGE_MSS,
};
use serial_nat::transport::{SerialPort, SerialTxQueue};
use serial_nat::udp::{build_udp_packet, UdpDatagram};

const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

fn slip_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
    encode(&ip)
}

fn drain_ip_frames(bridge: &mut Bridge, dec: &mut SlipDecoder) -> Vec<Vec<u8>> {
    let wire = bridge.take_tx_bytes();
    dec.push_bytes(&wire)
}

#[test]
fn end_to_end_icmp_echo_gateway_and_external_ip() {
    let mut bridge = Bridge::new(BridgeConfig::default()).unwrap();
    let mut dec = SlipDecoder::default();
    let now = Instant::now();

    for (idx, dst) in [GATEWAY_IP, Ipv4Addr::new(1, 1, 1, 1)]
        .into_iter()
        .enumerate()
    {
        let payload = [END, ESC, ESC_END, ESC_ESC, b'P', b'S', b'2', idx as u8];
        let icmp_req = build_icmp_echo(ICMP_ECHO_REQUEST, 0x4242, (idx + 1) as u16, &payload);
        let wire = slip_ipv4(GUEST_IP, dst, PROTO_ICMP, 10 + idx as u16, &icmp_req);

        bridge.feed_slip_bytes(&wire, now);
        let frames = drain_ip_frames(&mut bridge, &mut dec);
        assert_eq!(frames.len(), 1);

        let ip = Ipv4Packet::parse(&frames[0]).unwrap();
        assert_eq!(ip.src, dst);
        assert_eq!(ip.dst, GUEST_IP);
        assert_eq!(ip.protocol, PROTO_ICMP);

        let reply = IcmpEcho::parse(ip.payload).unwrap();
        assert_eq!(reply.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(reply.code, 0);
        assert_eq!(reply.id, 0x4242);
        assert_eq!(reply.seq, (idx + 1) as u16);
        assert_eq!(reply.payload, &payload);
    }

    assert_eq!(bridge.stats.icmp_replies, 2);
}

#[test]
fn end_to_end_inbound_tcp_port_forward_http_elks_ktcp() {
    let cfg = BridgeConfig {
        guest_ip: GUEST_IP,
        gateway_ip: GATEWAY_IP,
        forwards: vec![PortForward {
            bind_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            guest_port: 80,
        }],
        ..BridgeConfig::default()
    };
    let mut bridge = Bridge::new(cfg).unwrap();
    let (fwd_addr, guest_port) = bridge.bound_forwards()[0];
    assert_eq!(guest_port, 80);

    let expected_req = b"GET / HTTP/1.0\r\nHost: ps2\r\n\r\n";
    let http_resp = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nHello from ELKS v0.9.2 on IBM PS/2 Model 25!\r\n";

    // Host client connects to forwarded port, sends HTTP GET, reads response until EOF.
    let client_handle = thread::spawn(move || {
        let mut sock = TcpStream::connect(fwd_addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.write_all(expected_req).unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).unwrap();
        resp
    });

    let mut dec = SlipDecoder::default();
    let mut ip_id: u16 = 1;

    // 1. Wait for bridge to accept host client and send SYN to guest:80.
    let mut syn_src_port = None;
    let mut bridge_seq = 0u32;
    let deadline = Instant::now() + Duration::from_secs(3);
    while syn_src_port.is_none() && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            assert_eq!(ip.src, GATEWAY_IP);
            assert_eq!(ip.dst, GUEST_IP);
            assert_eq!(ip.protocol, PROTO_TCP);
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if tcp.flags & FLAG_SYN != 0 && tcp.flags & FLAG_ACK == 0 {
                assert_eq!(tcp.dst_port, 80);
                assert_eq!(tcp.mss, Some(MAX_BRIDGE_MSS));
                syn_src_port = Some(tcp.src_port);
                bridge_seq = tcp.seq;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    let remote_port = syn_src_port.expect("bridge never emitted SYN");

    // 2. Simulated ELKS ktcp replies SYN-ACK with small 1024-byte window & MSS 512.
    let guest_isn: u32 = 0x1000_0000;
    let mut guest_seq = guest_isn;
    let mut guest_ack = bridge_seq.wrapping_add(1);

    let syn_ack = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: 80,
        dst_port: remote_port,
        seq: guest_seq,
        ack: guest_ack,
        flags: FLAG_SYN | FLAG_ACK,
        window: 1024,
        mss: Some(512),
        payload: &[],
    });
    guest_seq = guest_seq.wrapping_add(1);
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &syn_ack),
        Instant::now(),
    );
    ip_id += 1;

    // 3. Receive ACK + HTTP GET request from bridge.
    let mut received_req = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while received_req.len() < expected_req.len() && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            assert_eq!(tcp.src_port, remote_port);
            assert_eq!(tcp.dst_port, 80);
            if !tcp.payload.is_empty() {
                assert_eq!(tcp.seq, guest_ack);
                received_req.extend_from_slice(tcp.payload);
                guest_ack = guest_ack.wrapping_add(tcp.payload.len() as u32);
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(received_req, expected_req);

    // 4. Guest sends HTTP 200 response + FIN|ACK.
    let resp_seg = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: 80,
        dst_port: remote_port,
        seq: guest_seq,
        ack: guest_ack,
        flags: FLAG_PSH | FLAG_ACK | FLAG_FIN,
        window: 1024,
        mss: None,
        payload: http_resp,
    });
    guest_seq = guest_seq.wrapping_add(http_resp.len() as u32 + 1);
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &resp_seg),
        Instant::now(),
    );
    ip_id += 1;

    // 5. Pump bridge until host client finishes reading and closes, producing host FIN|ACK.
    let mut got_host_fin = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !got_host_fin && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if tcp.flags & FLAG_FIN != 0 {
                assert_eq!(tcp.ack, guest_seq);
                guest_ack = tcp.seq.wrapping_add(1);
                got_host_fin = true;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(got_host_fin, "expected FIN from bridge after host closed");

    // 6. Guest sends final ACK -> LastAck transitions to Closed cleanly.
    let final_ack = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: 80,
        dst_port: remote_port,
        seq: guest_seq,
        ack: guest_ack,
        flags: FLAG_ACK,
        window: 1024,
        mss: None,
        payload: &[],
    });
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &final_ack),
        Instant::now(),
    );
    assert_eq!(bridge.active_tcp_connections(), 0);

    let client_got = client_handle.join().unwrap();
    assert_eq!(client_got, http_resp);
}

#[test]
fn end_to_end_outbound_tcp_nat_with_mss_and_window_flow_control() {
    // Local HTTP-like server on host 127.0.0.1:<port>.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_port = listener.local_addr().unwrap().port();

    // Large payload (> 2x MSS and > guest window) to verify segmentation and flow control.
    let mut server_body = Vec::with_capacity(1400);
    for i in 0..1400u16 {
        server_body.push((i % 251) as u8);
    }
    let server_body_clone = server_body.clone();
    let expected_req = b"GET /big.bin HTTP/1.0\r\n\r\n";

    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut req_buf = vec![0u8; expected_req.len()];
        stream.read_exact(&mut req_buf).unwrap();
        assert_eq!(req_buf, expected_req);
        stream.write_all(&server_body_clone).unwrap();
        // Dropping stream closes connection (sends FIN).
    });

    let mut bridge = Bridge::new(BridgeConfig::default()).unwrap();
    let mut dec = SlipDecoder::default();
    let mut ip_id = 1u16;

    // Guest connects to gateway_ip:server_port (mapped -> 127.0.0.1:server_port).
    let guest_port: u16 = 32000;
    let guest_wnd: u16 = 600; // Small ELKS-like receive window
    let mut guest_seq: u32 = 0x5555_0001;

    let syn = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: guest_port,
        dst_port: server_port,
        seq: guest_seq,
        ack: 0,
        flags: FLAG_SYN,
        window: guest_wnd,
        mss: Some(1024), // Bridge must still clamp to <= 512!
        payload: &[],
    });
    guest_seq = guest_seq.wrapping_add(1);
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &syn),
        Instant::now(),
    );
    ip_id += 1;

    // Wait for SYN-ACK from bridge.
    let mut guest_ack = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while guest_ack.is_none() && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            assert_eq!(ip.src, GATEWAY_IP);
            assert_eq!(ip.dst, GUEST_IP);
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if tcp.flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK) {
                assert_eq!(tcp.ack, guest_seq);
                assert_eq!(tcp.mss, Some(MAX_BRIDGE_MSS));
                guest_ack = Some(tcp.seq.wrapping_add(1));
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    let mut guest_ack = guest_ack.expect("never received SYN-ACK");

    // Send 3rd-handshake ACK piggybacking the HTTP request!
    let ack_req = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: guest_port,
        dst_port: server_port,
        seq: guest_seq,
        ack: guest_ack,
        flags: FLAG_ACK | FLAG_PSH,
        window: guest_wnd,
        mss: None,
        payload: expected_req,
    });
    guest_seq = guest_seq.wrapping_add(expected_req.len() as u32);
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &ack_req),
        Instant::now(),
    );
    ip_id += 1;

    // Receive full 1400-byte response + FIN, verifying every segment respects MSS <= 512 and window <= 600.
    let mut received = Vec::new();
    let mut got_fin = false;
    let mut segment_count = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !got_fin && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        let mut window_start = guest_ack;
        let frames = drain_ip_frames(&mut bridge, &mut dec);
        let mut need_guest_ack = false;

        for frame in frames {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if !tcp.payload.is_empty() {
                assert!(
                    tcp.payload.len() <= usize::from(MAX_BRIDGE_MSS),
                    "segment len {} exceeded MAX_BRIDGE_MSS",
                    tcp.payload.len()
                );
                assert_eq!(tcp.seq, guest_ack);
                let end_offset = tcp
                    .seq
                    .wrapping_add(tcp.payload.len() as u32)
                    .wrapping_sub(window_start);
                assert!(
                    end_offset <= u32::from(guest_wnd),
                    "in-flight bytes {end_offset} exceeded advertised window {guest_wnd}"
                );
                received.extend_from_slice(tcp.payload);
                guest_ack = guest_ack.wrapping_add(tcp.payload.len() as u32);
                segment_count += 1;
                need_guest_ack = true;
            }
            if tcp.flags & FLAG_FIN != 0 {
                assert_eq!(tcp.seq, guest_ack);
                guest_ack = guest_ack.wrapping_add(1);
                got_fin = true;
                need_guest_ack = true;
            }
        }

        if need_guest_ack {
            window_start = guest_ack;
            let _ = window_start;
            let flags = if got_fin {
                FLAG_FIN | FLAG_ACK
            } else {
                FLAG_ACK
            };
            let ack = build_tcp_segment(TcpBuildArgs {
                src_ip: GUEST_IP,
                dst_ip: GATEWAY_IP,
                src_port: guest_port,
                dst_port: server_port,
                seq: guest_seq,
                ack: guest_ack,
                flags,
                window: guest_wnd,
                mss: None,
                payload: &[],
            });
            if got_fin {
                guest_seq = guest_seq.wrapping_add(1);
            }
            bridge.feed_slip_bytes(
                &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, ip_id, &ack),
                Instant::now(),
            );
            ip_id += 1;
        } else {
            thread::sleep(Duration::from_millis(2));
        }
    }

    assert!(got_fin, "expected FIN from bridge");
    assert_eq!(received, server_body);
    assert!(
        segment_count >= 3,
        "1400 B with 512 B MSS must span >= 3 segments (got {segment_count})"
    );
    server_handle.join().unwrap();
}

#[test]
fn end_to_end_outbound_tcp_nat_refused_returns_rst_ack() {
    // Obtain a port that is immediately closed.
    let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = tmp.local_addr().unwrap().port();
    drop(tmp);

    let mut bridge = Bridge::new(BridgeConfig::default()).unwrap();
    let mut dec = SlipDecoder::default();

    let syn_seq = 0x2222_3333;
    let syn = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: 33000,
        dst_port: closed_port,
        seq: syn_seq,
        ack: 0,
        flags: FLAG_SYN,
        window: 2048,
        mss: Some(512),
        payload: &[],
    });
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, 1, &syn),
        Instant::now(),
    );

    let mut got_rst = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !got_rst && Instant::now() < deadline {
        bridge.poll_network(Instant::now());
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if tcp.flags & FLAG_RST != 0 {
                assert_eq!(tcp.flags & (FLAG_RST | FLAG_ACK), FLAG_RST | FLAG_ACK);
                assert_eq!(tcp.ack, syn_seq.wrapping_add(1));
                got_rst = true;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(got_rst, "expected RST|ACK on refused host port");
    assert_eq!(bridge.active_tcp_connections(), 0);
}

#[test]
fn end_to_end_tcp_retransmit_on_rto_and_fast_retransmit() {
    let cfg = BridgeConfig {
        guest_ip: GUEST_IP,
        gateway_ip: GATEWAY_IP,
        forwards: vec![PortForward {
            bind_ip: Ipv4Addr::LOCALHOST,
            host_port: 0,
            guest_port: 23,
        }],
        ..BridgeConfig::default()
    };
    let mut bridge = Bridge::new(cfg).unwrap();
    let (fwd_addr, _) = bridge.bound_forwards()[0];

    let mut client = TcpStream::connect(fwd_addr).unwrap();
    client.set_nonblocking(true).unwrap();

    let mut dec = SlipDecoder::default();
    let mut now = Instant::now();

    // Complete handshake.
    let mut remote_port = 0u16;
    let mut bridge_isn = 0u32;
    for _ in 0..100 {
        bridge.poll_network(now);
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if tcp.flags & FLAG_SYN != 0 {
                remote_port = tcp.src_port;
                bridge_isn = tcp.seq;
            }
        }
        if remote_port != 0 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
        now = Instant::now();
    }
    assert_ne!(remote_port, 0);

    let guest_isn = 0x7777_0001u32;
    let bridge_data_seq = bridge_isn.wrapping_add(1);
    let syn_ack = build_tcp_segment(TcpBuildArgs {
        src_ip: GUEST_IP,
        dst_ip: GATEWAY_IP,
        src_port: 23,
        dst_port: remote_port,
        seq: guest_isn,
        ack: bridge_data_seq,
        flags: FLAG_SYN | FLAG_ACK,
        window: 2048,
        mss: Some(512),
        payload: &[],
    });
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, 1, &syn_ack),
        now,
    );
    let _ = drain_ip_frames(&mut bridge, &mut dec); // discard handshake ACK

    // Host sends telnet text; we intentionally DROP the first transmission.
    let msg = b"ls -la\r\n";
    client.write_all(msg).unwrap();

    let mut first_tx = None;
    for _ in 0..100 {
        bridge.poll_network(now);
        for frame in drain_ip_frames(&mut bridge, &mut dec) {
            let ip = Ipv4Packet::parse(&frame).unwrap();
            let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
            if !tcp.payload.is_empty() {
                first_tx = Some((tcp.seq, tcp.payload.to_vec()));
            }
        }
        if first_tx.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(2));
        now = Instant::now();
    }
    assert_eq!(first_tx, Some((bridge_data_seq, msg.to_vec())));

    // 1. Trigger RTO retransmit by advancing logical clock past INITIAL_RTO.
    let after_rto = now + INITIAL_RTO + Duration::from_millis(50);
    bridge.poll_network(after_rto);
    let rtx_frames = drain_ip_frames(&mut bridge, &mut dec);
    assert_eq!(rtx_frames.len(), 1);
    let ip = Ipv4Packet::parse(&rtx_frames[0]).unwrap();
    let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload).unwrap();
    assert_eq!(tcp.seq, bridge_data_seq);
    assert_eq!(tcp.payload, msg);

    // 2. Also test fast retransmit via 3 duplicate ACKs before the next RTO fires!
    for i in 0..3u16 {
        let dup_ack = build_tcp_segment(TcpBuildArgs {
            src_ip: GUEST_IP,
            dst_ip: GATEWAY_IP,
            src_port: 23,
            dst_port: remote_port,
            seq: guest_isn.wrapping_add(1),
            ack: bridge_data_seq,
            flags: FLAG_ACK,
            window: 2048,
            mss: None,
            payload: &[],
        });
        bridge.feed_slip_bytes(
            &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_TCP, 10 + i, &dup_ack),
            after_rto + Duration::from_millis(10),
        );
    }
    let fast_rtx = drain_ip_frames(&mut bridge, &mut dec);
    assert_eq!(fast_rtx.len(), 1);
    let ip2 = Ipv4Packet::parse(&fast_rtx[0]).unwrap();
    let tcp2 = TcpSegment::parse(ip2.src, ip2.dst, ip2.payload).unwrap();
    assert_eq!(tcp2.seq, bridge_data_seq);
    assert_eq!(tcp2.payload, msg);
}

#[test]
fn end_to_end_udp_dns_proxy_through_bridge() {
    let mock_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    mock_dns.set_nonblocking(true).unwrap();
    let dns_addr = match mock_dns.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!(),
    };

    let cfg = BridgeConfig {
        guest_ip: GUEST_IP,
        gateway_ip: GATEWAY_IP,
        dns_target: dns_addr,
        ..BridgeConfig::default()
    };
    let mut bridge = Bridge::new(cfg).unwrap();
    let mut dec = SlipDecoder::default();

    let dns_query = b"\xAB\xCD\x01\x00\x00\x01example.org";
    let udp = build_udp_packet(GUEST_IP, GATEWAY_IP, 50000, 53, dns_query);
    bridge.feed_slip_bytes(
        &slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_UDP, 1, &udp),
        Instant::now(),
    );

    let mut rx = [0u8; 256];
    let mut sender = None;
    for _ in 0..100 {
        if let Ok((n, from)) = mock_dns.recv_from(&mut rx) {
            assert_eq!(&rx[..n], dns_query);
            sender = Some(from);
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let sender = sender.expect("mock DNS never received query");
    let dns_resp = b"\xAB\xCD\x81\x80\x00\x01\x00\x01\x5D\xB8\xD8\x22";
    mock_dns.send_to(dns_resp, sender).unwrap();

    let mut reply_frame = None;
    for _ in 0..100 {
        bridge.poll_network(Instant::now());
        let frames = drain_ip_frames(&mut bridge, &mut dec);
        if let Some(f) = frames.into_iter().next() {
            reply_frame = Some(f);
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let frame = reply_frame.expect("bridge never emitted DNS UDP reply");
    let ip = Ipv4Packet::parse(&frame).unwrap();
    assert_eq!(ip.src, GATEWAY_IP);
    assert_eq!(ip.dst, GUEST_IP);
    assert_eq!(ip.protocol, PROTO_UDP);
    let parsed = UdpDatagram::parse(ip.src, ip.dst, ip.payload).unwrap();
    assert_eq!(parsed.src_port, 53);
    assert_eq!(parsed.dst_port, 50000);
    assert_eq!(parsed.payload, dns_resp);
}

#[test]
fn end_to_end_real_pty_pair_bridge_icmp_ping() {
    let (master, slave_path) = unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0);
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let p = libc::ptsname(m);
        assert!(!p.is_null());
        let path = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(p).to_bytes()));
        let flags = libc::fcntl(m, libc::F_GETFL);
        assert!(flags >= 0);
        assert_eq!(libc::fcntl(m, libc::F_SETFL, flags | libc::O_NONBLOCK), 0);
        (m, path)
    };

    let mut serial = SerialPort::open(&slave_path, 38400).unwrap();
    let mut txq = SerialTxQueue::new(Duration::ZERO);
    let mut bridge = Bridge::new(BridgeConfig {
        dns_target: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53),
        ..BridgeConfig::default()
    })
    .unwrap();

    // Guest writes SLIP-framed ICMP Echo Request into PTY master.
    let ping_data = [END, ESC, 0x03, 0x11, 0x13, b'E', b'L', b'K', b'S'];
    let req = build_icmp_echo(ICMP_ECHO_REQUEST, 0xCAFE, 7, &ping_data);
    let wire = slip_ipv4(GUEST_IP, GATEWAY_IP, PROTO_ICMP, 99, &req);
    let w = unsafe { libc::write(master, wire.as_ptr().cast(), wire.len()) };
    assert_eq!(w as usize, wire.len());

    // Pump serial -> bridge -> serial -> PTY master.
    let mut master_dec = SlipDecoder::default();
    let mut rx_buf = [0u8; 256];
    let mut master_buf = [0u8; 256];
    let mut got_frames = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);

    while got_frames.is_empty() && Instant::now() < deadline {
        let now = Instant::now();
        let n = serial.read_nonblocking(&mut rx_buf).unwrap();
        if n > 0 {
            bridge.feed_slip_bytes(&rx_buf[..n], now);
        }
        bridge.poll_network(now);
        if bridge.has_tx_bytes() {
            txq.enqueue(&bridge.take_tx_bytes());
        }
        txq.flush(&mut serial, Instant::now()).unwrap();

        let mn = unsafe { libc::read(master, master_buf.as_mut_ptr().cast(), master_buf.len()) };
        if mn > 0 {
            got_frames.extend(master_dec.push_bytes(&master_buf[..mn as usize]));
        } else {
            thread::sleep(Duration::from_millis(2));
        }
    }

    assert_eq!(got_frames.len(), 1);
    let ip = Ipv4Packet::parse(&got_frames[0]).unwrap();
    assert_eq!(ip.src, GATEWAY_IP);
    assert_eq!(ip.dst, GUEST_IP);
    assert_eq!(ip.protocol, PROTO_ICMP);
    let reply = IcmpEcho::parse(ip.payload).unwrap();
    assert_eq!(reply.icmp_type, ICMP_ECHO_REPLY);
    assert_eq!(reply.id, 0xCAFE);
    assert_eq!(reply.seq, 7);
    assert_eq!(reply.payload, &ping_data);

    drop(serial);
    unsafe {
        libc::close(master);
    }
}
