// ============================================================================
// Hunt OS - WireGuard Tunnel (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s)
// Spec: Jason A. Donenfeld, "WireGuard: Next Generation Kernel Network Tunnel" (2017 §5.4)
// Audited Cryptographic Backends:
// - DH: `x25519-dalek` (2.0.1)
// - AEAD: `chacha20poly1305` (0.10.1)
// - Hash / KDF: `blake2::Blake2s256` (0.10.6) + RFC 2104 HMAC-BLAKE2s
// - Constant-time & Wipe: `subtle` (2.6.1), `zeroize` (1.8.1)
// ============================================================================

use blake2::digest::{consts::U16, Mac};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use zeroize::Zeroize;

use crate::crypto::csprng::HuntCsprng;
use crate::serial_print;

pub const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// Official §5.4 Initial Chaining Key C = BLAKE2s(CONSTRUCTION)
pub const WG_INIT_CHAIN_KEY: [u8; 32] = [
    0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0,
    0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2, 0xd0,
    0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5,
    0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78, 0xcd, 0x36,
];

/// Official §5.4 Initial Hash H = BLAKE2s(C || IDENTIFIER)
pub const WG_INIT_HASH: [u8; 32] = [
    0x22, 0x11, 0xb3, 0x61, 0x08, 0x1a, 0xc5, 0x66,
    0x69, 0x12, 0x43, 0xdb, 0x45, 0x8a, 0xd5, 0x32,
    0x2d, 0x9c, 0x6c, 0x66, 0x22, 0x93, 0xe8, 0xb7,
    0x0e, 0xe1, 0x9c, 0x65, 0xba, 0x07, 0x9e, 0xf3,
];

#[inline]
fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// RFC 2104 HMAC-BLAKE2s (block size = 64 bytes per WireGuard §5.4 `HMAC(key, input)`)
fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s_256(&[key]);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = blake2s_256(&[&ipad, data]);
    let outer = blake2s_256(&[&opad, &inner]);

    k_pad.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner.zeroize();
    outer
}

fn wg_kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    prk.zeroize();
    t1
}

fn wg_kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);
    prk.zeroize();
    t2_in.zeroize();
    (t1, t2)
}

fn wg_kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);

    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);

    let mut t3_in = [0u8; 33];
    t3_in[..32].copy_from_slice(&t2);
    t3_in[32] = 0x03;
    let t3 = hmac_blake2s(&prk, &t3_in);

    prk.zeroize();
    t2_in.zeroize();
    t3_in.zeroize();
    (t1, t2, t3)
}

fn aead_encrypt(
    key: &[u8; 32],
    counter: u64,
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16], &'static str> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, buf)
        .map_err(|_| "WireGuard ChaCha20-Poly1305 encrypt failed")?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

fn aead_decrypt(
    key: &[u8; 32],
    counter: u64,
    aad: &[u8],
    buf: &mut [u8],
    tag_bytes: &[u8; 16],
) -> Result<(), &'static str> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key));
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            aad,
            buf,
            Tag::from_slice(tag_bytes),
        )
        .map_err(|_| "WireGuard ChaCha20-Poly1305 auth tag failed")
}

/// WireGuard Message Initiation (148 bytes on the wire per §5.4.2)
#[derive(Clone)]
pub struct WgHandshakeInitiation {
    pub sender_index: u32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],    // 32B static pubkey + 16B tag
    pub encrypted_timestamp: [u8; 28], // 12B TAI64N + 16B tag
}

impl WgHandshakeInitiation {
    /// Serialize into exact 148-byte WireGuard Type 1 wire format with §5.4.4 `mac1`.
    pub fn to_wire_bytes(&self, responder_pub: &[u8; 32]) -> Result<[u8; 148], &'static str> {
        let mut out = [0u8; 148];
        out[0..4].copy_from_slice(&1u32.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..40].copy_from_slice(&self.unencrypted_ephemeral);
        out[40..88].copy_from_slice(&self.encrypted_static);
        out[88..116].copy_from_slice(&self.encrypted_timestamp);

        let mac1_key = blake2s_256(&[b"mac1----", responder_pub]);
        let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(&mac1_key)
            .map_err(|_| "WireGuard mac1 key setup failed")?;
        mac.update(&out[0..116]);
        let mac1_tag = mac.finalize().into_bytes();
        out[116..132].copy_from_slice(&mac1_tag);
        // out[132..148] = mac2 (zeros when no cookie load)
        Ok(out)
    }
}

#[derive(Clone)]
pub struct WgHandshakeResponse {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_nothing: [u8; 16], // 0B payload + 16B tag
}

pub struct WgSessionKeys {
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub tx_counter: u64,
    pub rx_max_counter: u64,
}

impl Drop for WgSessionKeys {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl WgSessionKeys {
    pub fn seal_transport(&mut self, data: &mut [u8]) -> Result<(u64, [u8; 16]), &'static str> {
        let ctr = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);
        let tag = aead_encrypt(&self.send_key, ctr, &[], data)?;
        Ok((ctr, tag))
    }

    pub fn open_transport(
        &mut self,
        counter: u64,
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), &'static str> {
        if counter < self.rx_max_counter && self.rx_max_counter > 0 {
            return Err("WireGuard replay counter rejected");
        }
        aead_decrypt(&self.recv_key, counter, &[], data, tag)?;
        if counter >= self.rx_max_counter {
            self.rx_max_counter = counter + 1;
        }
        Ok(())
    }
}

/// Initiator state preserved across Message 1 -> Message 2
pub struct WgInitiatorState {
    chain_key: [u8; 32],
    hash: [u8; 32],
    e_priv: [u8; 32],
    s_priv: [u8; 32],
    r_pub: [u8; 32],
    psk: [u8; 32],
}

impl Drop for WgInitiatorState {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.hash.zeroize();
        self.e_priv.zeroize();
        self.s_priv.zeroize();
        self.psk.zeroize();
    }
}

pub fn wg_initiator_create_initiation(
    s_priv: [u8; 32],
    r_pub: [u8; 32],
    psk: [u8; 32],
    tai64n_timestamp: [u8; 12],
    rng: &mut HuntCsprng,
) -> Result<(WgHandshakeInitiation, WgInitiatorState), &'static str> {
    let s_pub = x25519_dalek::x25519(s_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut e_priv = [0u8; 32];
    rng.fill_bytes(&mut e_priv);
    let e_pub = x25519_dalek::x25519(e_priv, x25519_dalek::X25519_BASEPOINT_BYTES);

    let mut c = blake2s_256(&[WG_CONSTRUCTION]);
    let mut h = blake2s_256(&[&c, WG_IDENTIFIER]);
    h = blake2s_256(&[&h, &r_pub]);

    // Mix e_pub
    c = wg_kdf1(&c, &e_pub);
    h = blake2s_256(&[&h, &e_pub]);

    // DH(e_priv, r_pub)
    let mut dh_es = x25519_dalek::x25519(e_priv, r_pub);
    let (new_c, mut k) = wg_kdf2(&c, &dh_es);
    c = new_c;
    dh_es.zeroize();

    let mut enc_static_buf = s_pub;
    let tag_s = aead_encrypt(&k, 0, &h, &mut enc_static_buf)?;
    let mut encrypted_static = [0u8; 48];
    encrypted_static[0..32].copy_from_slice(&enc_static_buf);
    encrypted_static[32..48].copy_from_slice(&tag_s);
    h = blake2s_256(&[&h, &encrypted_static]);
    k.zeroize();

    // DH(s_priv, r_pub)
    let mut dh_ss = x25519_dalek::x25519(s_priv, r_pub);
    let (new_c2, mut k2) = wg_kdf2(&c, &dh_ss);
    c = new_c2;
    dh_ss.zeroize();

    let mut enc_ts_buf = tai64n_timestamp;
    let tag_ts = aead_encrypt(&k2, 0, &h, &mut enc_ts_buf)?;
    let mut encrypted_timestamp = [0u8; 28];
    encrypted_timestamp[0..12].copy_from_slice(&enc_ts_buf);
    encrypted_timestamp[12..28].copy_from_slice(&tag_ts);
    h = blake2s_256(&[&h, &encrypted_timestamp]);
    k2.zeroize();

    let init_msg = WgHandshakeInitiation {
        sender_index: 1,
        unencrypted_ephemeral: e_pub,
        encrypted_static,
        encrypted_timestamp,
    };

    let state = WgInitiatorState {
        chain_key: c,
        hash: h,
        e_priv,
        s_priv,
        r_pub,
        psk,
    };

    Ok((init_msg, state))
}

pub fn wg_responder_process_and_respond(
    msg: &WgHandshakeInitiation,
    r_priv: [u8; 32],
    expected_initiator_pub: [u8; 32],
    psk: [u8; 32],
    rng: &mut HuntCsprng,
) -> Result<(WgHandshakeResponse, WgSessionKeys), &'static str> {
    let r_pub = x25519_dalek::x25519(r_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut c = blake2s_256(&[WG_CONSTRUCTION]);
    let mut h = blake2s_256(&[&c, WG_IDENTIFIER]);
    h = blake2s_256(&[&h, &r_pub]);

    c = wg_kdf1(&c, &msg.unencrypted_ephemeral);
    h = blake2s_256(&[&h, &msg.unencrypted_ephemeral]);

    let mut dh_es = x25519_dalek::x25519(r_priv, msg.unencrypted_ephemeral);
    let (new_c, mut k) = wg_kdf2(&c, &dh_es);
    c = new_c;
    dh_es.zeroize();

    let mut static_plain = [0u8; 32];
    static_plain.copy_from_slice(&msg.encrypted_static[0..32]);
    let mut tag_s = [0u8; 16];
    tag_s.copy_from_slice(&msg.encrypted_static[32..48]);
    aead_decrypt(&k, 0, &h, &mut static_plain, &tag_s)?;
    k.zeroize();
    if static_plain != expected_initiator_pub {
        return Err("WireGuard unknown initiator static key");
    }
    h = blake2s_256(&[&h, &msg.encrypted_static]);

    let mut dh_ss = x25519_dalek::x25519(r_priv, static_plain);
    let (new_c2, mut k2) = wg_kdf2(&c, &dh_ss);
    c = new_c2;
    dh_ss.zeroize();

    let mut ts_plain = [0u8; 12];
    ts_plain.copy_from_slice(&msg.encrypted_timestamp[0..12]);
    let mut tag_ts = [0u8; 16];
    tag_ts.copy_from_slice(&msg.encrypted_timestamp[12..28]);
    aead_decrypt(&k2, 0, &h, &mut ts_plain, &tag_ts)?;
    k2.zeroize();
    h = blake2s_256(&[&h, &msg.encrypted_timestamp]);

    // Responder generates ephemeral key and replies
    let mut re_priv = [0u8; 32];
    rng.fill_bytes(&mut re_priv);
    let re_pub = x25519_dalek::x25519(re_priv, x25519_dalek::X25519_BASEPOINT_BYTES);

    c = wg_kdf1(&c, &re_pub);
    h = blake2s_256(&[&h, &re_pub]);

    let mut dh_ee = x25519_dalek::x25519(re_priv, msg.unencrypted_ephemeral);
    c = wg_kdf1(&c, &dh_ee);
    dh_ee.zeroize();

    let mut dh_se = x25519_dalek::x25519(re_priv, static_plain);
    c = wg_kdf1(&c, &dh_se);
    dh_se.zeroize();

    let (new_c3, tau, mut k3) = wg_kdf3(&c, &psk);
    c = new_c3;
    h = blake2s_256(&[&h, &tau]);

    let mut empty = [];
    let encrypted_nothing = aead_encrypt(&k3, 0, &h, &mut empty)?;
    k3.zeroize();
    re_priv.zeroize();

    // Split into transport keys (Responder: recv=t1, send=t2)
    let (t_init_send, t_init_recv) = wg_kdf2(&c, &[]);
    c.zeroize();

    Ok((
        WgHandshakeResponse {
            sender_index: 2,
            receiver_index: msg.sender_index,
            unencrypted_ephemeral: re_pub,
            encrypted_nothing,
        },
        WgSessionKeys {
            send_key: t_init_recv,
            recv_key: t_init_send,
            tx_counter: 0,
            rx_max_counter: 0,
        },
    ))
}

pub fn wg_initiator_consume_response(
    resp: &WgHandshakeResponse,
    state: &mut WgInitiatorState,
) -> Result<WgSessionKeys, &'static str> {
    let _ = state.r_pub;
    let mut c = wg_kdf1(&state.chain_key, &resp.unencrypted_ephemeral);
    let mut h = blake2s_256(&[&state.hash, &resp.unencrypted_ephemeral]);

    let mut dh_ee = x25519_dalek::x25519(state.e_priv, resp.unencrypted_ephemeral);
    c = wg_kdf1(&c, &dh_ee);
    dh_ee.zeroize();

    let mut dh_se = x25519_dalek::x25519(state.s_priv, resp.unencrypted_ephemeral);
    c = wg_kdf1(&c, &dh_se);
    dh_se.zeroize();

    let (new_c, tau, mut k) = wg_kdf3(&c, &state.psk);
    c = new_c;
    h = blake2s_256(&[&h, &tau]);

    let mut empty = [];
    aead_decrypt(&k, 0, &h, &mut empty, &resp.encrypted_nothing)?;
    k.zeroize();

    let (t_init_send, t_init_recv) = wg_kdf2(&c, &[]);
    c.zeroize();

    Ok(WgSessionKeys {
        send_key: t_init_send,
        recv_key: t_init_recv,
        tx_counter: 0,
        rx_max_counter: 0,
    })
}

/// Verify WireGuard §5.4 constants + full Noise_IKpsk2 handshake & transport encryption
pub fn verify_wireguard_spec_and_handshake(rng: &mut HuntCsprng) -> Result<(), &'static str> {
    let c0 = blake2s_256(&[WG_CONSTRUCTION]);
    let h0 = blake2s_256(&[&c0, WG_IDENTIFIER]);
    if c0 != WG_INIT_CHAIN_KEY || h0 != WG_INIT_HASH {
        return Err("WireGuard §5.4 Noise_IKpsk2 initial state vectors mismatch");
    }

    let mut i_priv = [0u8; 32];
    let mut r_priv = [0u8; 32];
    let mut psk = [0u8; 32];
    rng.fill_bytes(&mut i_priv);
    rng.fill_bytes(&mut r_priv);
    rng.fill_bytes(&mut psk);

    let i_pub = x25519_dalek::x25519(i_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
    let r_pub = x25519_dalek::x25519(r_priv, x25519_dalek::X25519_BASEPOINT_BYTES);

    let (msg1, mut init_state) =
        wg_initiator_create_initiation(i_priv, r_pub, psk, [0x40; 12], rng)?;
    let (msg2, mut resp_session) =
        wg_responder_process_and_respond(&msg1, r_priv, i_pub, psk, rng)?;
    let mut init_session = wg_initiator_consume_response(&msg2, &mut init_state)?;

    // Bidirectional ChaCha20-Poly1305 encrypted transport tunnel test
    let mut pkt = *b"HUNT_WG_NOISE_IKPSK2_TUNNEL_PAYLOAD_OK";
    let (ctr, tag) = init_session.seal_transport(&mut pkt)?;
    if &pkt == b"HUNT_WG_NOISE_IKPSK2_TUNNEL_PAYLOAD_OK" {
        return Err("WireGuard transport payload left unencrypted");
    }
    resp_session.open_transport(ctr, &mut pkt, &tag)?;
    if &pkt != b"HUNT_WG_NOISE_IKPSK2_TUNNEL_PAYLOAD_OK" {
        return Err("WireGuard responder decryption mismatch");
    }

    // Replay rejection test
    if resp_session.open_transport(ctr, &mut pkt, &tag).is_ok() {
        return Err("SECURITY BREACH: WireGuard accepted replayed nonce counter!");
    }

    i_priv.zeroize();
    r_priv.zeroize();
    psk.zeroize();
    serial_print("[WIREGUARD] Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s vectors & handshake PASSED\n")?;
    Ok(())
}
