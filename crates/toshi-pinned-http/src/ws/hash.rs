//! The two digests a WebSocket client needs, in safe Rust with no dependency (FIPS 180-4): SHA-1 for the
//! `Sec-WebSocket-Accept` check RFC 6455 defines, and SHA-256 for the fingerprint that keeps sockets opened with
//! different headers from ever sharing a pool entry.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The GUID RFC 6455 section 1.3 appends to the client's key before hashing it.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// SHA-256's round constants (FIPS 180-4 section 4.2.2).
const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// `data` padded to whole 64-byte blocks with its bit length last, as both digests take it (FIPS 180-4 section 5.1.1).
fn padded(data: &[u8]) -> Vec<u8> {
    let bits = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    message
}

/// The first sixteen big-endian words of a schedule, from one 64-byte `block`.
fn load(block: &[u8; 64], schedule: &mut [u32]) {
    for (word, bytes) in schedule.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
}

/// `state` as big-endian bytes.
fn digest<const N: usize>(state: &[u32]) -> [u8; N] {
    let mut out = [0u8; N];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    out
}

/// SHA-1 (FIPS 180-4 section 6.1) of `data`.
pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];
    for block in padded(data).as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        load(block, &mut w);
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (t, word) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (held, add) in state.iter_mut().zip([a, b, c, d, e]) {
            *held = held.wrapping_add(add);
        }
    }
    digest(&state)
}

/// SHA-256 (FIPS 180-4 section 6.2) of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] =
        [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];
    for block in padded(data).as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        load(block, &mut w);
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
        }
        let mut v = state;
        for (k, word) in K256.iter().zip(w) {
            let [a, b, c, d, e, f, g, h] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(choose).wrapping_add(*k).wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            v = [t1.wrapping_add(s0.wrapping_add(majority)), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (held, add) in state.iter_mut().zip(v) {
            *held = held.wrapping_add(add);
        }
    }
    digest(&state)
}

/// The `Sec-WebSocket-Accept` value a server must answer `sec_websocket_key` with (RFC 6455 section 4.2.2).
pub(crate) fn ws_accept_key(sec_websocket_key: &str) -> String {
    STANDARD.encode(sha1(format!("{sec_websocket_key}{WS_GUID}").as_bytes()))
}

/// A digest of every header a socket was opened with, in any order of names and any case: each name lowercased, the
/// pairs sorted by name with a repeated name's values kept in the order they go out, and each name and value fed
/// length-first so no two header sets run together into one input. Two sends whose headers differ anywhere, the
/// order of one name's repeats and credentials included, get different fingerprints, with no header named here.
pub(crate) fn auth_fingerprint(headers: &[(String, String)]) -> [u8; 32] {
    let mut canonical: Vec<(String, &str)> =
        headers.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.as_str())).collect();
    canonical.sort_by(|a, b| a.0.cmp(&b.0));
    let mut fed = Vec::new();
    for (name, value) in &canonical {
        for part in [name.as_bytes(), value.as_bytes()] {
            fed.extend_from_slice(&(part.len() as u64).to_be_bytes());
            fed.extend_from_slice(part);
        }
    }
    sha256(&fed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    const TWO_BLOCKS: &str = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

    #[test]
    fn sha1_matches_the_fips_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(TWO_BLOCKS.as_bytes())), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }

    #[test]
    fn sha256_matches_the_fips_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(&sha256(TWO_BLOCKS.as_bytes())),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn the_accept_key_matches_the_rfc_6455_example() {
        assert_eq!(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn the_fingerprint_ignores_order_and_case_but_no_name_or_value() {
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let one = auth_fingerprint(&[pair("Authorization", "Bearer a"), pair("x-b", "1")]);
        assert_eq!(one, auth_fingerprint(&[pair("x-b", "1"), pair("authorization", "Bearer a")]));
        assert_ne!(one, auth_fingerprint(&[pair("authorization", "Bearer b"), pair("x-b", "1")]));
        assert_ne!(one, auth_fingerprint(&[pair("authorization", "Bearer a")]));
        // Length prefixes keep a value from running into the next name.
        assert_ne!(auth_fingerprint(&[pair("a", "bc")]), auth_fingerprint(&[pair("ab", "c")]));
    }

    #[test]
    fn the_fingerprint_keeps_the_wire_order_of_a_repeated_name_and_its_twin_ignores_the_order_of_names() {
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let one = auth_fingerprint(&[pair("Cookie", "a=1"), pair("cookie", "b=2"), pair("x-b", "1")]);
        assert_ne!(one, auth_fingerprint(&[pair("cookie", "b=2"), pair("Cookie", "a=1"), pair("x-b", "1")]));
        assert_eq!(one, auth_fingerprint(&[pair("x-b", "1"), pair("cookie", "a=1"), pair("COOKIE", "b=2")]));
    }
}
