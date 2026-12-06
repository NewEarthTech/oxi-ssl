//! Unit tests for Triple DES.

use alloc::vec;
use alloc::vec::Vec;

use super::{BLOCK, DesEde, DesEde3, LANES, Slice, sbox, transpose};
use crate::testing::TestRng;
use crate::{CbcDecryptor, Cfb1, Cfb8, Cfb64, Ofb, Padding, cbc_decrypt, cbc_encrypt};

/// S1 to S8 of FIPS 46-3, Appendix 1: row, then column.
const S: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digits = core::str::from_utf8(pair).unwrap();
        *byte = u8::from_str_radix(digits, 16).unwrap();
    }
    out
}

#[test]
fn transpose_swaps_rows_and_columns() {
    let mut rng = TestRng(64);
    let mut rows: Slice = core::array::from_fn(|_| rng.next_u64());
    let original = rows;
    transpose(&mut rows);
    for (r, row) in original.iter().enumerate() {
        for (c, column) in rows.iter().enumerate() {
            assert_eq!((column >> r) & 1, (row >> c) & 1, "row {r}, column {c}");
        }
    }
    transpose(&mut rows);
    assert_eq!(rows, original);
}

/// Every S-box circuit against its table, all 64 inputs in the 64 lanes at
/// once: lane `x` carries input `x`, bit 1 most significant.
#[test]
fn sbox_circuits_match_fips_46_3_for_every_input() {
    let inputs: [u64; 6] =
        core::array::from_fn(|k| (0..64u64).fold(0, |word, x| word | (((x >> (5 - k)) & 1) << x)));
    let circuits: [fn([u64; 6]) -> [u64; 4]; 8] = [
        sbox::s1,
        sbox::s2,
        sbox::s3,
        sbox::s4,
        sbox::s5,
        sbox::s6,
        sbox::s7,
        sbox::s8,
    ];
    for (s, circuit) in circuits.iter().enumerate() {
        let outputs = circuit(inputs);
        for x in 0..64usize {
            let row = ((x >> 4) & 2) | (x & 1);
            let column = (x >> 1) & 15;
            let expected = S[s][row][column];
            let got = (0..4).fold(0u8, |v, bit| {
                v | ((((outputs[bit] >> x) & 1) as u8) << (3 - bit))
            });
            assert_eq!(got, expected, "S{}, input {x:#08b}", s + 1);
        }
    }
}

/// NIST CAVP TDES known answers (KAT_TDES.zip and tdesmmt.zip): the first
/// records of TECBvartext and TECBsubtab, which use one key three times, and
/// of TECBMMT3, which uses three.
#[test]
fn des_ede3_matches_cavp_examples() {
    let cases = [
        (
            "0101010101010101",
            "0101010101010101",
            "0101010101010101",
            "8000000000000000",
            "95f8a5e5dd31d900",
        ),
        (
            "7ca110454a1a6e57",
            "7ca110454a1a6e57",
            "7ca110454a1a6e57",
            "01a1d6d039776742",
            "690f5b0d9a26939b",
        ),
        (
            "e97c8313ba265d43",
            "254cbf9e8f7c2aa8",
            "a754d65e8ae997e3",
            "4656ed81a8bc58a9",
            "426a0ac26586bf6c",
        ),
    ];
    for (k1, k2, k3, plaintext, ciphertext) in cases {
        let mut key = [0u8; 24];
        key[..8].copy_from_slice(&hex::<8>(k1));
        key[8..16].copy_from_slice(&hex::<8>(k2));
        key[16..].copy_from_slice(&hex::<8>(k3));
        let cipher = DesEde3::new(&key);
        let mut block = hex::<BLOCK>(plaintext);
        cipher.encrypt_block(&mut block);
        assert_eq!(block, hex::<BLOCK>(ciphertext), "{k1} {k2} {k3}");
        cipher.decrypt_block(&mut block);
        assert_eq!(block, hex::<BLOCK>(plaintext));
    }
}

#[test]
fn two_key_triple_des_is_three_key_with_k3_equal_to_k1() {
    let mut rng = TestRng(2);
    for _ in 0..8 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let mut long = [0u8; 24];
        long[..16].copy_from_slice(&key);
        long[16..].copy_from_slice(&key[..8]);
        let mut blocks = vec![[0u8; BLOCK]; 9];
        rng.fill(blocks.as_flattened_mut());
        let mut expected = blocks.clone();
        DesEde::new(&key).encrypt_blocks(&mut blocks);
        DesEde3::new(&long).encrypt_blocks(&mut expected);
        assert_eq!(blocks, expected);
    }
}

#[test]
fn parity_bits_are_ignored() {
    let mut rng = TestRng(11);
    let key: [u8; 24] = rng.bytes(24).try_into().unwrap();
    let flipped = key.map(|byte| byte ^ 1);
    let mut a = [0x42; BLOCK];
    let mut b = a;
    DesEde3::new(&key).encrypt_block(&mut a);
    DesEde3::new(&flipped).encrypt_block(&mut b);
    assert_eq!(a, b);
}

#[test]
fn multi_block_path_equals_one_block_path() {
    let mut rng = TestRng(5);
    let key: [u8; 24] = rng.bytes(24).try_into().unwrap();
    let cipher = DesEde3::new(&key);
    for count in [0, 1, 2, 63, 64, 65, 130] {
        let mut blocks = vec![[0u8; BLOCK]; count];
        rng.fill(blocks.as_flattened_mut());
        let mut one_by_one = blocks.clone();
        for block in &mut one_by_one {
            cipher.encrypt_block(block);
        }
        let mut together = blocks.clone();
        cipher.encrypt_blocks(&mut together);
        assert_eq!(together, one_by_one, "encrypt, {count} blocks");
        cipher.decrypt_blocks(&mut together);
        assert_eq!(together, blocks, "round trip, {count} blocks");
    }
    assert_eq!(LANES, 64);
}

/// CFB-s over an 8-byte block cipher as SP 800-38A §6.3 defines it, one
/// segment at a time; `s` is 8 or 64.
fn cfb_reference(
    cipher: &DesEde3,
    iv: &[u8; BLOCK],
    data: &[u8],
    s: usize,
    decrypt: bool,
) -> Vec<u8> {
    let mut register = *iv;
    let mut out = Vec::new();
    for segment in data.chunks(s / 8) {
        let mut keystream = register;
        cipher.encrypt_block(&mut keystream);
        let output: Vec<u8> = segment.iter().zip(keystream).map(|(d, k)| d ^ k).collect();
        let ciphertext = if decrypt { segment } else { &output[..] };
        let mut next = register.to_vec();
        next.extend_from_slice(ciphertext);
        register.copy_from_slice(&next[next.len() - BLOCK..]);
        out.extend_from_slice(&output);
    }
    out
}

#[test]
fn eight_byte_modes_match_their_definitions_however_calls_split() {
    let mut rng = TestRng(38);
    let key: [u8; 24] = rng.bytes(24).try_into().unwrap();
    let cipher = DesEde3::new(&key);
    let iv: [u8; BLOCK] = rng.bytes(BLOCK).try_into().unwrap();
    let data = rng.bytes(16 * BLOCK * 2 + 13);
    for first in [0, 1, 7, 8, 9, 130] {
        let (a, b) = data.split_at(first);
        let expected64 = cfb_reference(&cipher, &iv, &data, 64, false);
        let mut cfb = Cfb64::new(&cipher, &iv);
        let mut out = [a, b].concat();
        let (x, y) = out.split_at_mut(first);
        cfb.encrypt(x);
        cfb.encrypt(y);
        assert_eq!(out, expected64, "CFB64, split at {first}");
        let mut back = Cfb64::new(&cipher, &iv);
        back.decrypt(&mut out);
        assert_eq!(out, data);

        let expected8 = cfb_reference(&cipher, &iv, &data, 8, false);
        let mut out = data.clone();
        let (x, y) = out.split_at_mut(first);
        let mut cfb = Cfb8::new(&cipher, &iv);
        cfb.encrypt(x);
        cfb.encrypt(y);
        assert_eq!(out, expected8, "CFB8, split at {first}");
        Cfb8::new(&cipher, &iv).decrypt(&mut out);
        assert_eq!(out, data);
    }
    // OFB: the keystream is E(IV), E(E(IV)), ...
    let mut keystream = Vec::new();
    let mut block = iv;
    while keystream.len() < data.len() {
        cipher.encrypt_block(&mut block);
        keystream.extend_from_slice(&block);
    }
    let mut out = data.clone();
    Ofb::new(&cipher, &iv).apply_keystream(&mut out);
    let expected: Vec<u8> = data.iter().zip(&keystream).map(|(d, k)| d ^ k).collect();
    assert_eq!(out, expected);
    // CFB1 decrypts what it encrypts, bit by bit across calls.
    let mut out = data[..40].to_vec();
    let mut cfb = Cfb1::new(&cipher, &iv);
    cfb.encrypt(&mut out[..3]);
    cfb.encrypt(&mut out[3..]);
    assert_eq!(
        out[..1],
        cfb_one_bit_reference(&cipher, &iv, &data[..1])[..]
    );
    Cfb1::new(&cipher, &iv).decrypt(&mut out);
    assert_eq!(out, data[..40]);
}

/// The first byte of CFB1 by SP 800-38A's definition.
fn cfb_one_bit_reference(cipher: &DesEde3, iv: &[u8; BLOCK], data: &[u8]) -> Vec<u8> {
    let mut register = u64::from_be_bytes(*iv);
    let mut out = vec![0u8; data.len()];
    for i in 0..8 * data.len() {
        let mut keystream = register.to_be_bytes();
        cipher.encrypt_block(&mut keystream);
        let bit = ((data[i / 8] >> (7 - i % 8)) & 1) ^ (keystream[0] >> 7);
        out[i / 8] |= bit << (7 - i % 8);
        register = (register << 1) | u64::from(bit);
    }
    out
}

#[test]
fn cbc_pads_to_eight_bytes_and_round_trips() {
    let mut rng = TestRng(9);
    let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
    let cipher = DesEde::new(&key);
    let iv = [7u8; BLOCK];
    for len in 0..40 {
        let plaintext = rng.bytes(len);
        let ciphertext = cbc_encrypt(&cipher, &iv, &plaintext, Padding::Pkcs7).unwrap();
        assert_eq!(ciphertext.len(), (len / BLOCK + 1) * BLOCK);
        assert_eq!(
            cbc_decrypt(&cipher, &iv, &ciphertext, Padding::Pkcs7).unwrap(),
            plaintext
        );
        // CBC by its definition, block by block.
        let mut padded = plaintext.clone();
        padded.resize(ciphertext.len(), (ciphertext.len() - len) as u8);
        let mut chain = iv;
        for (block, expected) in padded
            .as_chunks::<BLOCK>()
            .0
            .iter()
            .zip(ciphertext.as_chunks::<BLOCK>().0)
        {
            for (c, p) in chain.iter_mut().zip(block) {
                *c ^= p;
            }
            cipher.encrypt_block(&mut chain);
            assert_eq!(&chain, expected);
        }
    }
    // A last block whose final byte is over 8 is not padding.
    let mut block = [9u8; BLOCK];
    cipher.decrypt_block(&mut block);
    let mut decryptor = CbcDecryptor::new(&cipher, &[0; BLOCK], Padding::Pkcs7);
    let mut out = Vec::new();
    decryptor.update(&block, &mut out);
    assert!(decryptor.finish(&mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn moving_a_cipher_copies_a_pointer_not_the_round_keys() {
    assert_eq!(size_of::<DesEde3>(), size_of::<usize>());
    assert_eq!(size_of::<DesEde>(), size_of::<usize>());
}
