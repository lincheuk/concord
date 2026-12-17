#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    reason = "test harness talks to loopback sockets directly"
)]
mod suite {
    use std::fmt;
    use std::future::poll_fn;
    use std::io::{self, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::BytesMut;
    use concord_common::sync::lock;
    use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf};
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use quinn::crypto::{self as qcrypto, Keys, Session, UnsupportedVersion};
    use quinn::udp::{RecvMeta, Transmit};
    use quinn::{
        AsyncUdpSocket, Endpoint, EndpointConfig, Runtime as _, ServerConfig, TokioRuntime,
        UdpPoller,
    };
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::{ConnectionId, Side};
    use sha2::{Digest as _, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::bud::congestion::{BrutalFactory, CongestionControl};
    use crate::bud::crypto::{
        BUD_VERSION, ClientHandshake, Deployment, HASH_LEN, ServerHandshake, ServerKeys,
        ServerPublicKey, UserKey, message1_len,
    };
    use crate::bud::h3::AUTH_EKM_LABEL;
    use crate::bud::h3_codec::{
        FRAME_DATA, FRAME_HEADERS, decode_field_section, frame_header, headers_frame, parse_status,
        settings_frame,
    };
    use crate::bud::hop::{
        ARRIVAL_BUCKETS, ARRIVAL_SHARDS, ArrivalTable, Hop, HopConfig, HopMemory, PortSet,
    };
    use crate::bud::mask::{
        ClientAdmission, ClientOutcome, Mask, SERVER_CID_LEN, Shape, get_varint, put_varint,
    };
    use crate::bud::packet::{BudCipher, BudHeaderKey, Padding, initial_keys, keys, next_secret};
    use crate::bud::session::{BudSession, ResetKey, TokenKey};
    use crate::bud::udp::{Direction, FlowKey, Mux, UdpCounters};
    use crate::bud::wire::{
        FEATURE_UDP, Hello, LossGate, QuicPolicy, Settings, classify_quic_initial,
        decode_tcp_response, encode_tcp_request,
    };
    use crate::testing::{Tracked, test_env};

    fn test_keys() -> (ServerKeys, ServerPublicKey, UserKey, [u8; 8]) {
        let server_secret = [0x42u8; 32];
        let server_keys = ServerKeys::from_secret_bytes(server_secret);
        let server_pub = server_keys.public_key();
        let user_key = UserKey::from_secret("super-secret-passphrase-for-bud").unwrap();
        let uid = user_key.uid(&server_pub);
        (server_keys, server_pub, user_key, uid)
    }

    #[test]
    fn crypto_noise_stealth_and_h3_roundtrip() {
        assert!(UserKey::from_secret("too-short").is_err());
        let (server_keys, server_pub, user_key, uid) = test_keys();
        assert_eq!(
            ServerPublicKey::from_bytes(*server_pub.as_bytes()).as_bytes(),
            server_pub.as_bytes()
        );
        let other_user = UserKey::from_bytes([0x99u8; 32]);
        let stand_in = [0x55u8; 32];

        let (hs_c, msg1) = ClientHandshake::start(
            &server_pub,
            &user_key,
            BudCipher::ChaCha20Poly1305.id(),
            1_700_000_000,
            b"client-hello",
            [0x11u8; 32],
        )
        .unwrap();
        assert_eq!(message1_len(&msg1).unwrap(), Some(msg1.len()));

        let parsed = crate::bud::crypto::Message1::parse(&msg1).unwrap();
        assert!(
            ServerHandshake::read(&server_keys, &parsed, &stand_in, |_| Some(
                other_user.clone()
            ))
            .is_err()
        );
        let hs_s = ServerHandshake::read(&server_keys, &parsed, &stand_in, |got| {
            (got == &uid).then(|| user_key.clone())
        })
        .unwrap();
        assert_eq!(hs_s.flags, BudCipher::ChaCha20Poly1305.id());
        assert_eq!(hs_s.payload, b"client-hello");
        assert_eq!(hs_s.early_secret(), hs_c.early_secret());

        let (msg2, sec_s) = hs_s.respond(b"server-settings", [0x22u8; 32]).unwrap();
        let (reply, sec_c) = hs_c.finish(&msg2).unwrap();
        assert_eq!(reply, b"server-settings");
        assert_eq!(sec_c.app_client, sec_s.app_client);
        assert_eq!(sec_c.app_server, sec_s.app_server);
        assert_eq!(sec_c.finish_client, sec_s.finish_client);
        assert_eq!(sec_c.exporter, sec_s.exporter);

        let ekm = [0xabu8; HASH_LEN];
        let (h3_c, h3_msg1) = ClientHandshake::start_h3(
            &server_pub,
            &user_key,
            &ekm,
            b"/auth",
            b"h3-hi",
            [0x33u8; 32],
        )
        .unwrap();
        let h3_parsed = crate::bud::crypto::Message1::parse(&h3_msg1).unwrap();
        assert!(
            ServerHandshake::read_h3(&server_keys, &h3_parsed, &ekm, b"/wrong", &stand_in, |_| {
                Some(user_key.clone())
            })
            .is_err()
        );
        let h3_s =
            ServerHandshake::read_h3(&server_keys, &h3_parsed, &ekm, b"/auth", &stand_in, |got| {
                (got == &uid).then(|| user_key.clone())
            })
            .unwrap();
        let (h3_msg2, h3_sec_s) = h3_s.respond(b"ok", [0x44u8; 32]).unwrap();
        let (h3_reply, h3_sec_c) = h3_c.finish(&h3_msg2).unwrap();
        assert_eq!(h3_reply, b"ok");
        assert_eq!(h3_sec_c.exporter, h3_sec_s.exporter);
    }

    #[test]
    fn mask_and_client_admission() {
        let (_, server_pub, _, _) = test_keys();
        let deployment = Deployment::new(&server_pub);
        let mask = Mask::new(deployment.mask_key());

        let mut short_pkt = vec![0x43u8; 40];
        let orig_short = short_pkt.clone();
        assert!(mask.mask(&mut short_pkt));
        assert_ne!(short_pkt, orig_short);
        assert_eq!(mask.unmask(&mut short_pkt), Some(Shape::Short));
        assert_eq!(short_pkt, orig_short);

        let mut tiny = vec![0x40u8; 24];
        assert!(!mask.mask(&mut tiny));
        assert_eq!(mask.unmask(&mut tiny), None);

        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let wrong_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 444);
        let outcome = Arc::new(ClientOutcome::default());
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let adm = ClientAdmission::new(remote, outcome.clone(), closed.clone());

        let mut long_hdr = Vec::new();
        long_hdr.push(0xc0);
        long_hdr.extend_from_slice(&BUD_VERSION.to_be_bytes());
        long_hdr.push(0);
        long_hdr.push(SERVER_CID_LEN as u8);
        long_hdr.extend_from_slice(&[0x77u8; SERVER_CID_LEN]);
        put_varint(&mut long_hdr, 0);
        put_varint(&mut long_hdr, 30);
        long_hdr.resize(long_hdr.len() + 30, 0xaa);

        assert!(adm.passes(Shape::Long, &long_hdr, remote));
        assert!(!adm.passes(Shape::Long, &long_hdr, wrong_port));
        outcome
            .peer_finished
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(!adm.passes(Shape::Long, &long_hdr, remote));
        assert!(adm.passes(Shape::Short, &orig_short, remote));
        closed.store(true, std::sync::atomic::Ordering::Release);
        assert!(!adm.passes(Shape::Short, &orig_short, remote));
    }

    #[test]
    fn packet_keys_ciphers_and_chacha_hp_wrap() {
        let (_, server_pub, _, _) = test_keys();
        let dep = Deployment::new(&server_pub);
        let cid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let c_init = initial_keys(&dep, &cid, Side::Client);
        let s_init = initial_keys(&dep, &cid, Side::Server);

        let header = [0xc0u8, 1, 2, 3];
        let mut buf = b"hello-initial-payload".to_vec();
        let hdr_len = header.len();
        let mut packet = [header.as_slice(), &buf, &[0u8; 16]].concat();
        c_init.packet.local.encrypt(42, &mut packet, hdr_len);
        let mut payload = BytesMut::from(&packet[hdr_len..]);
        s_init
            .packet
            .remote
            .decrypt(42, &header, &mut payload)
            .unwrap();
        assert_eq!(&payload[..], buf.as_slice());

        for cipher in [BudCipher::Aes128Gcm, BudCipher::ChaCha20Poly1305] {
            assert_eq!(BudCipher::from_id(cipher.id()), Some(cipher));
            let s1 = [0x12u8; HASH_LEN];
            let s2 = next_secret(&s1);
            let c_k = keys(
                cipher,
                Side::Client,
                crate::bud::packet::Level::Short,
                &s1,
                &s2,
            );
            let s_k = keys(
                cipher,
                Side::Server,
                crate::bud::packet::Level::Short,
                &s1,
                &s2,
            );
            assert!(c_k.packet.local.tag_len() == 16);
            buf.resize(20, 0x5a);
            let mut full = [header.as_slice(), &buf, &[0u8; 16]].concat();
            s_k.packet.local.encrypt(7, &mut full, hdr_len);
            let mut body = BytesMut::from(&full[hdr_len..]);
            c_k.packet.remote.decrypt(7, &header, &mut body).unwrap();
            assert_eq!(&body[..], buf.as_slice());
        }

        let hp = BudHeaderKey::new(
            BudCipher::ChaCha20Poly1305,
            &[0x31u8; HASH_LEN],
            Padding::Cid8,
        );
        let sample = [0xffu8; 16];
        let _ = hp.mask(&sample);
    }

    #[test]
    fn hop_port_set_arrivals_and_rotation() {
        let set = PortSet::parse("443,8000-8002").unwrap();
        assert_eq!(set.len(), 4);
        assert!(set.contains(443));
        assert!(set.contains(8001));
        assert!(!set.contains(8003));
        assert!(PortSet::parse("bad-port").is_err());

        let table = ArrivalTable::new(ARRIVAL_SHARDS, ARRIVAL_BUCKETS, 0u16);
        let tag = [0xabu8; 16];
        table.insert(&tag, 8001, 10);
        assert_eq!(table.take(&tag), Some(8001));
        assert_eq!(table.take(&tag), None);
        table.insert(&tag, 8002, 10);
        assert_eq!(table.expire(15, 2), 1);

        let canonical = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let mut cfg = HopConfig::new(set);
        cfg.interval = Some((Duration::from_secs(10), Duration::from_secs(10)));
        cfg.silence = Some(Duration::from_secs(2));
        let outcome = Arc::new(ClientOutcome::default());
        outcome
            .peer_finished
            .store(true, std::sync::atomic::Ordering::Release);
        let mem = Arc::new(HopMemory::default());
        let start = Instant::now();
        let mut hop = Hop::new(canonical, cfg, outcome, mem, start, &mut |_| 0);
        let first_port = hop.shared().current_port();
        assert_eq!(hop.destination(start, &mut |_| 0).port(), first_port);

        let switched = hop
            .destination(start + Duration::from_secs(11), &mut |_| 0)
            .port();
        assert_ne!(switched, first_port);
        hop.sent(start + Duration::from_secs(12), 3);
        let silence_port = hop
            .destination(start + Duration::from_secs(15), &mut |_| 0)
            .port();
        assert_ne!(silence_port, switched);
        let stats = hop.shared().stats();
        assert!(stats.scheduled >= 1);
        assert!(stats.silence >= 1);
    }

    #[test]
    fn wire_mux_loss_gate_and_h3_codec() {
        let hello = Hello {
            down_rate: 1_250_000,
            features: FEATURE_UDP,
            flow_table_size: 1024,
        };
        let encoded_hello = hello.encode().unwrap();
        assert!(!encoded_hello.is_empty());

        let settings = Settings {
            udp: true,
            recv_rate: 5_000_000,
            flow_table_size: 2048,
            quic: QuicPolicy::Block,
        };
        let decoded = Settings::decode(&settings.encode().unwrap());
        assert_eq!(decoded, settings);

        let dst = Address::new("example.com", 443);
        let req = encode_tcp_request(&dst, 16).unwrap();
        assert!(req.len() > 4);
        assert_eq!(
            decode_tcp_response(&[0x00, 0x01, 0xaa]).unwrap(),
            Some((0, 3))
        );

        let mut initial_dg = vec![0u8; 1200];
        initial_dg[0] = 0xc0;
        initial_dg[1..5].copy_from_slice(&1u32.to_be_bytes());
        initial_dg[5] = 8;
        initial_dg[14] = 0;
        initial_dg[15] = 0;
        initial_dg[16] = 20;
        assert_eq!(classify_quic_initial(&initial_dg), Some(1));

        let mut gate = LossGate::new();
        let t0 = Instant::now();
        assert!(!gate.update(49, 10, t0));
        assert!(gate.update(50, 2, t0 + Duration::from_secs(1)));
        assert!(gate.update(100, 0, t0 + Duration::from_secs(10)));
        assert!(!gate.update(100, 0, t0 + Duration::from_secs(302)));

        let counters = Arc::new(UdpCounters::default());
        let mut tx_mux = Mux::new(1024, 1024, counters.clone());
        let mut rx_mux = Mux::new(1024, 1024, counters);
        let key = FlowKey {
            session: 1,
            dest: Address::new("198.51.100.2", 53),
        };
        let mut dgs = Vec::new();
        let big = vec![0x7au8; 2500];
        tx_mux.encode(&key, &big, Direction::Up, 1200, t0, &mut dgs);
        assert!(dgs.len() >= 3);

        let mut replies = Vec::new();
        let mut delivered = None;
        for dg in dgs {
            if let Some(pkt) = rx_mux.receive(dg, t0, &mut replies) {
                delivered = Some(pkt);
            }
        }
        let pkt = delivered.unwrap();
        assert_eq!(&pkt.payload[..], big.as_slice());
        assert!(!replies.is_empty());
        for ack in replies {
            assert!(tx_mux.receive(ack, t0, &mut Vec::new()).is_none());
        }
        let mut compact = Vec::new();
        tx_mux.encode(&key, b"dns", Direction::Up, 1200, t0, &mut compact);
        assert_eq!(compact.len(), 1);
        assert_eq!(
            rx_mux
                .receive(compact.pop().unwrap(), t0, &mut Vec::new())
                .unwrap()
                .payload
                .as_ref(),
            b"dns"
        );

        let frame = headers_frame(&[
            (":status", "200"),
            ("content-type", "application/octet-stream"),
        ]);
        let (ft, f_len) = {
            let (t, u) = get_varint(&frame).unwrap();
            let (l, u2) = get_varint(&frame[u..]).unwrap();
            (t, frame[u + u2..u + u2 + l as usize].to_vec())
        };
        assert_eq!(ft, FRAME_HEADERS);
        let fields = decode_field_section(&f_len).unwrap();
        assert_eq!(parse_status(&fields), Some(200));

        let bf = BrutalFactory::new(500_000);
        let handle = bf.handle();
        assert_eq!(handle.rate(), 500_000);
        handle.set_rate(1_000_000);
        assert_eq!(handle.rate(), 1_000_000);
        let _ = CongestionControl::parse("brutal");
    }

    struct TestMaskedSocket {
        inner: Arc<dyn AsyncUdpSocket>,
        mask: Mask,
        tx_buf: Mutex<Vec<u8>>,
        rx_buf: Mutex<BytesMut>,
    }

    impl TestMaskedSocket {
        fn new(inner: Arc<dyn AsyncUdpSocket>, mask: Mask) -> Arc<Self> {
            Arc::new(Self {
                inner,
                mask,
                tx_buf: Mutex::new(Vec::with_capacity(2048)),
                rx_buf: Mutex::new(BytesMut::with_capacity(2048)),
            })
        }
    }

    impl fmt::Debug for TestMaskedSocket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TestMaskedSocket").finish()
        }
    }

    impl AsyncUdpSocket for TestMaskedSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.inner.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            let mut buf = lock(&self.tx_buf);
            buf.clear();
            buf.extend_from_slice(transmit.contents);
            self.mask.mask(&mut buf);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: None,
                contents: &buf,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        }

        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            loop {
                let n = match self.inner.poll_recv(cx, bufs, meta) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                if n == 0 {
                    return Poll::Ready(Ok(0));
                }
                let mut kept = 0usize;
                let mut scratch = lock(&self.rx_buf);
                for i in 0..n {
                    scratch.clear();
                    scratch.extend_from_slice(&bufs[i][..meta[i].len]);
                    if self.mask.unmask(&mut scratch).is_none() {
                        continue;
                    }
                    bufs[kept][..scratch.len()].copy_from_slice(&scratch);
                    meta[kept] = RecvMeta {
                        len: scratch.len(),
                        stride: scratch.len(),
                        ecn: None,
                        ..meta[i]
                    };
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            1
        }

        fn max_receive_segments(&self) -> usize {
            1
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }

    struct TestServerCrypto {
        deployment: Deployment,
        key_pair: ServerKeys,
        user_key: UserKey,
        uid: [u8; 8],
        accept_early: bool,
        settings: Vec<u8>,
    }

    impl qcrypto::ServerConfig for TestServerCrypto {
        fn initial_keys(
            &self,
            version: u32,
            dst_cid: &ConnectionId,
        ) -> Result<Keys, UnsupportedVersion> {
            if version != BUD_VERSION {
                return Err(UnsupportedVersion);
            }
            Ok(initial_keys(&self.deployment, dst_cid, Side::Server))
        }

        fn retry_tag(
            &self,
            _version: u32,
            _orig_dst_cid: &ConnectionId,
            _packet: &[u8],
        ) -> [u8; 16] {
            [0u8; 16]
        }

        fn start_session(
            self: Arc<Self>,
            _version: u32,
            params: &TransportParameters,
        ) -> Box<dyn Session> {
            let uid = self.uid;
            let user_key = self.user_key.clone();
            Box::new(BudSession::new_server(
                self.deployment.clone(),
                self.accept_early,
                *params,
                self.settings.clone(),
                self.key_pair.clone(),
                Arc::new(move |got| (got == &uid).then(|| user_key.clone())),
            ))
        }
    }

    async fn spawn_stealth_echo(
        accept_early: bool,
    ) -> (u16, ServerPublicKey, UserKey, quinn::Endpoint) {
        let (server_keys, server_pub, user_key, uid) = test_keys();
        let deployment = Deployment::new(&server_pub);
        let settings = Settings {
            udp: true,
            recv_rate: 0,
            flow_table_size: 1024,
            quic: QuicPolicy::Tunnel,
        }
        .encode()
        .unwrap();

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = std_sock.local_addr().unwrap().port();
        let socket = TestMaskedSocket::new(
            TokioRuntime.wrap_udp_socket(std_sock).unwrap(),
            Mask::new(deployment.mask_key()),
        );
        let mut ep_cfg = EndpointConfig::new(Arc::new(ResetKey::random()));
        ep_cfg
            .supported_versions(vec![BUD_VERSION])
            .grease_quic_bit(false);

        let mut transport = quinn::TransportConfig::default();
        transport
            .receive_window((16u32 << 20).into())
            .stream_receive_window((2u32 << 20).into())
            .max_concurrent_bidi_streams(64u32.into())
            .datagram_receive_buffer_size(Some(1 << 20));
        let mut srv_cfg = ServerConfig::new(
            Arc::new(TestServerCrypto {
                deployment,
                key_pair: server_keys,
                user_key: user_key.clone(),
                uid,
                accept_early,
                settings,
            }),
            Arc::new(TokenKey::random()),
        );
        srv_cfg.transport_config(Arc::new(transport));

        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            ep_cfg,
            Some(srv_cfg),
            socket,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let ep = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let conn = match incoming.accept() {
                    Ok(c) => match c.into_0rtt() {
                        Ok((conn, _)) => conn,
                        Err(c) => match c.await {
                            Ok(conn) => conn,
                            Err(_) => continue,
                        },
                    },
                    Err(_) => continue,
                };
                tokio::spawn(serve_stealth_conn(conn));
            }
        });
        (port, server_pub, user_key, endpoint)
    }

    async fn serve_stealth_conn(conn: quinn::Connection) {
        let c_udp = conn.clone();
        let udp_task = tokio::spawn(async move {
            let mut mux = Mux::new(1024, 1024, Arc::new(UdpCounters::default()));
            let mut replies = Vec::new();
            while let Ok(dg) = c_udp.read_datagram().await {
                let now = Instant::now();
                let pkt = mux.receive(dg, now, &mut replies);
                for r in replies.drain(..) {
                    let _ = c_udp.send_datagram(r);
                }
                if let Some(pkt) = pkt {
                    let mut out = Vec::new();
                    let key = FlowKey {
                        session: pkt.session,
                        dest: pkt.dest,
                    };
                    let max_dg = c_udp.max_datagram_size().unwrap_or(1100);
                    mux.encode(&key, &pkt.payload, Direction::Down, max_dg, now, &mut out);
                    for d in out {
                        c_udp.send_datagram(d).expect("server send_datagram");
                    }
                }
            }
        });

        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 256];
                loop {
                    let Ok(Some(n)) = recv.read(&mut chunk).await else {
                        return;
                    };
                    head.extend_from_slice(&chunk[..n]);
                    if head.len() > 1 + 1 + 4 + 2 {
                        break;
                    }
                }
                let (_addr, after) = crate::bud::wire::decode_socks5_address(&head[1..]).unwrap();
                let (pad_len, used) = get_varint(after).unwrap();
                let total_hdr = 1 + (head.len() - 1 - after.len()) + used + (pad_len as usize);
                while head.len() < total_hdr {
                    let Ok(Some(n)) = recv.read(&mut chunk).await else {
                        return;
                    };
                    head.extend_from_slice(&chunk[..n]);
                }
                let _ = send.write_all(&[0x00, 0x00]).await;
                if head.len() > total_hdr {
                    let _ = send.write_all(&head[total_hdr..]).await;
                }
                while let Ok(Some(n)) = recv.read(&mut chunk).await {
                    let _ = send.write_all(&chunk[..n]).await;
                }
                let _ = send.finish();
            });
        }
        udp_task.abort();
    }

    fn build_bud_outbound(extra: serde_json::Value, tracked: &Tracked) -> Arc<dyn Outbound> {
        let mut node = serde_json::json!({
            "name": "bud-test",
            "type": "bud",
            "udp": true,
        });
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("bud config failed to parse");
        };
        crate::build_outbound(&def, &tracked.ctx()).unwrap()
    }

    #[tokio::test]
    async fn stealth_loopback_0rtt_tcp_and_udp_and_replay() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tracked = Tracked::new();
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);

        let (port, server_pub, user_key, srv_ep) = spawn_stealth_echo(true).await;
        let outbound = build_bud_outbound(
            serde_json::json!({
                "server": "127.0.0.1",
                "port": port,
                "server-key": URL_SAFE_NO_PAD.encode(server_pub.as_bytes()),
                "user-key": URL_SAFE_NO_PAD.encode(user_key.as_bytes()),
                "zero-rtt": true,
            }),
            &tracked,
        );

        let mut stream = outbound
            .connect(&cx, &Address::new("93.184.216.34", 80))
            .await
            .unwrap();
        stream.write_all(b"ping-0rtt").await.unwrap();
        let mut echoed = [0u8; 9];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-0rtt");
        drop(stream);

        let session = outbound
            .associate(&cx, &Address::new("8.8.8.8", 53))
            .await
            .unwrap();
        let big = vec![0x3cu8; 2000];
        let mut pkt = PacketBuf::from_slice(&big);
        let dst = Address::new("8.8.8.8", 53);
        poll_fn(|pcx| session.poll_send(pcx, &mut pkt, &dst))
            .await
            .unwrap();
        let mut rx_pkt = PacketBuf::with_headroom(0);
        let from = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|pcx| session.poll_recv(pcx, &mut rx_pkt)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(from, dst);
        assert_eq!(rx_pkt.as_slice(), big.as_slice());
        drop(session);
        outbound.reset_sessions();
        srv_ep.close(0u32.into(), b"done");

        let (rej_port, r_pub, r_user, rej_ep) = spawn_stealth_echo(false).await;
        let rej_out = build_bud_outbound(
            serde_json::json!({
                "server": "127.0.0.1",
                "port": rej_port,
                "server-key": URL_SAFE_NO_PAD.encode(r_pub.as_bytes()),
                "user-key": URL_SAFE_NO_PAD.encode(r_user.as_bytes()),
                "zero-rtt": true,
            }),
            &tracked,
        );
        let mut rej_stream = rej_out
            .connect(&cx, &Address::new("93.184.216.34", 80))
            .await
            .unwrap();
        rej_stream.write_all(b"replayed-0rtt").await.unwrap();
        let mut rej_back = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), rej_stream.read_exact(&mut rej_back))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rej_back, b"replayed-0rtt");
        drop(rej_stream);
        rej_out.reset_sessions();
        rej_ep.close(0u32.into(), b"done");
        tracked.stop();
        assert!(tracked.ended_within(Duration::from_secs(3)).await);
    }

    #[tokio::test]
    async fn h3_loopback_fingerprint_pin_auth_and_tcp() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (server_keys, server_pub, user_key, uid) = test_keys();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let fp_hex: String = Sha256::digest(cert_der.as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(16u32.into());
        srv_cfg.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = endpoint.local_addr().unwrap().port();

        let ep = endpoint.clone();
        let srv_user = user_key.clone();
        tokio::spawn(async move {
            let Some(incoming) = ep.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            if let Ok(mut ctrl) = conn.open_uni().await {
                let mut buf = vec![0u8];
                buf.extend_from_slice(&settings_frame(&[(0x01, 0)]));
                let _ = ctrl.write_all(&buf).await;
                let _ = ctrl.flush().await;
                tokio::spawn(async move {
                    let _keep = ctrl;
                    std::future::pending::<()>().await;
                });
            }
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 512];
            while let Ok(Some(n)) = recv.read(&mut tmp).await {
                raw.extend_from_slice(&tmp[..n]);
            }
            let mut cur = raw.as_slice();
            let (t1, u1) = get_varint(cur).unwrap();
            let (l1, u2) = get_varint(&cur[u1..]).unwrap();
            assert_eq!(t1, FRAME_HEADERS);
            cur = &cur[u1 + u2 + l1 as usize..];
            let (t2, u3) = get_varint(cur).unwrap();
            let (l2, u4) = get_varint(&cur[u3..]).unwrap();
            assert_eq!(t2, FRAME_DATA);
            let msg1 = &cur[u3 + u4..u3 + u4 + l2 as usize];

            let mut ekm = [0u8; HASH_LEN];
            conn.export_keying_material(&mut ekm, AUTH_EKM_LABEL, &[])
                .unwrap();
            let parsed = crate::bud::crypto::Message1::parse(msg1).unwrap();
            let stand_in = [0x12u8; 32];
            let hs = ServerHandshake::read_h3(
                &server_keys,
                &parsed,
                &ekm,
                b"/api/bud",
                &stand_in,
                |g| (g == &uid).then(|| srv_user.clone()),
            )
            .unwrap();
            let settings = Settings {
                udp: false,
                recv_rate: 0,
                flow_table_size: 1024,
                quic: QuicPolicy::Block,
            }
            .encode()
            .unwrap();
            let (msg2, _) = hs.respond(&settings, [0x7au8; 32]).unwrap();
            let mut resp = headers_frame(&[(":status", "200")]);
            resp.extend_from_slice(&frame_header(FRAME_DATA, msg2.len() as u64));
            resp.extend_from_slice(&msg2);
            send.write_all(&resp).await.unwrap();
            send.finish().unwrap();

            let (mut s2, mut r2) = conn.accept_bi().await.unwrap();
            let mut body = Vec::new();
            let mut chunk = [0u8; 128];
            let n = r2.read(&mut chunk).await.unwrap().unwrap();
            body.extend_from_slice(&chunk[..n]);
            let (_, rest) = crate::bud::wire::decode_socks5_address(&body[1..]).unwrap();
            let (pad, used) = get_varint(rest).unwrap();
            let hdr_len = 1 + (body.len() - 1 - rest.len()) + used + (pad as usize);
            s2.write_all(&[0x00, 0x00]).await.unwrap();
            if body.len() > hdr_len {
                s2.write_all(&body[hdr_len..]).await.unwrap();
            }
            while let Ok(Some(n)) = r2.read(&mut chunk).await {
                let _ = s2.write_all(&chunk[..n]).await;
            }
            let _ = s2.finish();
        });

        let tracked = Tracked::new();
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = build_bud_outbound(
            serde_json::json!({
                "server": "127.0.0.1",
                "port": port,
                "sni": "localhost",
                "appearance": "h3",
                "auth-path": "/api/bud",
                "fingerprint": fp_hex,
                "server-key": URL_SAFE_NO_PAD.encode(server_pub.as_bytes()),
                "user-key": URL_SAFE_NO_PAD.encode(user_key.as_bytes()),
            }),
            &tracked,
        );

        let mut stream = outbound
            .connect(&cx, &Address::new("1.1.1.1", 443))
            .await
            .unwrap();
        stream.write_all(b"h3-tun").await.unwrap();
        let mut back = [0u8; 6];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"h3-tun");
        drop(stream);
        outbound.reset_sessions();
        endpoint.close(0u32.into(), b"done");
        tracked.stop();
        assert!(tracked.ended_within(Duration::from_secs(3)).await);
    }
}
