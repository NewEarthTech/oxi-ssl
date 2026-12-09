//! `cms -encrypt -stream` with AES-GCM and ChaCha20-Poly1305 content, which
//! oxi-ssl-symm seals in pieces, so the command writes the ciphertext as the
//! content comes in, as it does with CBC.
//!
//! - The library: `EnvelopedDataStream` gives each piece's ciphertext as
//!   soon as the piece is in, under every AES-GCM key size and
//!   ChaCha20-Poly1305, and none before the end under AES-CCM, whose first
//!   block holds the content's length. However the content is cut, the
//!   message and ciphertext are the ones it gives whole, and they decrypt.
//! - The command: what `-stream` writes under each AES-GCM key size, in DER,
//!   PEM and S/MIME, both oracles and oxi-ssl decrypt. Neither oracle reads
//!   ChaCha20-Poly1305 content in CMS, so each checks it part by part: it
//!   unwraps the content key (AES key wrap), decrypts the ciphertext
//!   (ChaCha20 from block 1), and computes the tag (Poly1305 under block 0's
//!   key, RFC 8439 section 2.8).
//! - The command writes ciphertext before its input ends: with 1 MiB written
//!   to its stdin and the pipe still open, at least half of it comes out
//!   encrypted under each AES-GCM key size, ChaCha20-Poly1305 and CBC.
//!
//! The binary is built as in cli_cms.rs: `CARGO_BIN_EXE_oxi-ssl` exists only
//! for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::cms::{
    Content, ContentCipher, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder,
    Recipient, RecipientInfo,
};
use oxi_ssl::rand::{Error, Rng, SystemRng};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, hex, oracles, to_hex};

/// The ciphers whose content is encrypted as it comes.
const STREAMED: [ContentCipher; 4] = [
    ContentCipher::Aes128Gcm,
    ContentCipher::Aes192Gcm,
    ContentCipher::Aes256Gcm,
    ContentCipher::ChaCha20Poly1305,
];

/// The key-encryption key of the KEK recipient, and its id.
const KEK: [u8; 32] = [0x42; 32];
const KEK_ID: &[u8] = b"kek";

/// How long one command may run.
const DEADLINE: Duration = Duration::from_secs(120);

/// Counts up from where it starts, so two runs draw the same key and nonce.
struct Counter(u8);

impl Rng for Counter {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

/// `len` bytes that do not repeat with any short period.
fn content(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        })
        .collect()
}

/// `len` cut into pieces of 0 to about 9,000 bytes, by `seed`.
fn cuts(seed: u64, len: usize) -> Vec<usize> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut cuts = Vec::new();
    let mut left = len;
    while left > 0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let most = [0, 1, 15, 17, 4096, 9000][(state % 6) as usize];
        let cut = ((state >> 8) as usize % (most + 1)).min(left);
        cuts.push(cut);
        left -= cut;
    }
    cuts
}

/// Under each cipher, content cut four ways: each piece's ciphertext comes
/// out as the piece goes in (all of it at the end for CCM), the pieces give
/// the ciphertext and message the whole content gives, and the message
/// decrypts to the content.
#[test]
fn each_piece_is_encrypted_as_it_comes() {
    let content = content(70_001);
    for cipher in STREAMED.into_iter().chain([ContentCipher::Aes128Ccm]) {
        let builder = || {
            EnvelopedDataBuilder::new(&content)
                .cipher(cipher)
                .recipient(Recipient::kek(&KEK, KEK_ID))
        };
        for seed in 0..4u8 {
            let (whole, ciphertext) = builder()
                .detached()
                .build_detached(&mut Counter(seed))
                .unwrap_or_else(|err| panic!("{cipher:?}: {err}"));
            let mut stream = builder()
                .stream(&mut Counter(seed))
                .unwrap_or_else(|err| panic!("{cipher:?}: {err}"));
            let mut out = Vec::new();
            let mut fed = 0;
            for cut in cuts(u64::from(seed) + 1, content.len()) {
                stream
                    .update(&content[fed..fed + cut], &mut out)
                    .unwrap_or_else(|err| panic!("{cipher:?}: {err}"));
                fed += cut;
                if cipher == ContentCipher::Aes128Ccm {
                    assert!(out.is_empty(), "CCM keeps the content to the end");
                } else {
                    assert_eq!(out.len(), fed, "{cipher:?} encrypts every byte");
                }
            }
            let message = stream
                .finish(&mut out)
                .unwrap_or_else(|err| panic!("{cipher:?}: {err}"));
            assert_eq!(out, ciphertext, "{cipher:?}, seed {seed}: ciphertext");
            assert_eq!(message.to_ber(), whole.to_ber(), "{cipher:?}: message");
            let mut options = DecryptOptions::default();
            options.content = Some(&out);
            let key = DecryptionKey::Secret {
                key: &KEK,
                id: Some(KEK_ID),
            };
            let opened = message
                .decrypt(&key, &options, &mut SystemRng)
                .unwrap_or_else(|err| panic!("{cipher:?}: {err}"));
            assert_eq!(*opened, content, "{cipher:?}: decrypted");
        }
    }
}

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        let profile = match dir.file_name().and_then(OsStr::to_str) {
            Some("debug") | None => "test",
            Some(other) => other,
        };
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--profile", profile])
            .args(["-p", "oxi-ssl-cli", "--bin", "oxi-ssl"])
            .status_within(BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// A folder of its own under the target's scratch space, holding the RSA
/// recipient's certificate and key (`cert.pem`, `key.pem`) and an empty
/// configuration.
fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cms_stream_aead")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let source = vectors_dir().join("oracle").join("4.1.1").join("cms");
    for (from, to) in [("certs", "cert.pem"), ("keys", "key.pem")] {
        fs::copy(source.join(from).join("RSA.pem"), dir.join(to))
            .unwrap_or_else(|err| panic!("{from}/RSA.pem: {err}"));
    }
    fs::write(dir.join("no.cnf"), b"").expect("no.cnf");
    dir
}

/// A command started in `dir` with its standard streams piped, and the
/// environment the oracles need to read no configuration.
fn start(program: &Path, args: &[&OsStr], dir: &Path) -> Child {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", dir.join("no.cnf"))
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()))
}

/// Reads all of `from` on a thread of its own and sends it, so a child
/// never blocks on a full pipe.
fn drain(mut from: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all);
        let _ = send.send(all);
    });
    receive
}

/// Waits for `child` until `deadline`, and kills it then.
fn wait(child: &mut Child, deadline: Instant, what: &str) -> Option<i32> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{what}: still running after {DEADLINE:?}");
            }
            Err(err) => panic!("{what}: {err}"),
        }
    }
}

/// What a run did: its exit status, stdout, and stderr.
struct Ran {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

/// Runs `program` with `args` in `dir`, with `stdin`, under [`DEADLINE`].
fn run(program: &Path, args: &[&OsStr], dir: &Path, stdin: &[u8]) -> Ran {
    let what = format!("{} {args:?}", program.display());
    let deadline = Instant::now() + DEADLINE;
    let mut child = start(program, args, dir);
    let stdout = drain(child.stdout.take().expect("stdout"));
    let stderr = drain(child.stderr.take().expect("stderr"));
    let mut input = child.stdin.take().expect("stdin");
    let stdin = stdin.to_vec();
    thread::spawn(move || {
        let _ = input.write_all(&stdin);
    });
    let status = wait(&mut child, deadline, &what);
    let collect = |from: mpsc::Receiver<Vec<u8>>| {
        from.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|err| panic!("{what}: {err}"))
    };
    Ran {
        status,
        stdout: collect(stdout),
        stderr: String::from_utf8_lossy(&collect(stderr)).into_owned(),
    }
}

fn words(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

fn refs(words: &[OsString]) -> Vec<&OsStr> {
    words.iter().map(OsString::as_os_str).collect()
}

/// The sizes of content the command streams: nothing, one byte, a segment
/// less one, a segment, and past the command's 64 KiB reads.
const SIZES: [usize; 5] = [0, 1, 4095, 4096, 70_001];

/// What `oxi-ssl cms -encrypt -stream` writes under each AES-GCM key size,
/// in each output format, both oracles and oxi-ssl decrypt to the content.
#[test]
fn oracles_decrypt_what_stream_writes_under_gcm() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cms_stream_aead gcm: no oracle");
    }
    let dir = folder("gcm");
    let mut readers: Vec<PathBuf> = oracles.iter().map(|oracle| oracle.path.clone()).collect();
    readers.push(oxi_ssl().to_path_buf());
    let mut checked = 0;
    for size in SIZES {
        let plain = content(size);
        fs::write(dir.join("content.bin"), &plain).expect("content");
        for cipher in ["-aes-128-gcm", "-aes-192-gcm", "-aes-256-gcm"] {
            for form in ["DER", "PEM", "SMIME"] {
                let at = format!("{size} bytes {cipher} {form}");
                let made = run(
                    oxi_ssl(),
                    &refs(&words(&[
                        "cms",
                        "-encrypt",
                        "-stream",
                        "-binary",
                        "-in",
                        "content.bin",
                        "-outform",
                        form,
                        cipher,
                        "-recip",
                        "cert.pem",
                        "-out",
                        "message",
                    ])),
                    &dir,
                    b"",
                );
                assert_eq!(made.status, Some(0), "{at}: {}", made.stderr);
                for reader in &readers {
                    let read = run(
                        reader,
                        &refs(&words(&[
                            "cms", "-decrypt", "-binary", "-inform", form, "-in", "message",
                            "-inkey", "key.pem", "-recip", "cert.pem",
                        ])),
                        &dir,
                        b"",
                    );
                    assert_eq!(
                        (read.status, read.stdout == plain),
                        (Some(0), true),
                        "{at}, read by {}: {}",
                        reader.display(),
                        read.stderr
                    );
                    checked += 1;
                }
            }
        }
    }
    eprintln!(
        "cms_stream_aead gcm: {checked} decryptions by {} readers",
        readers.len()
    );
}

/// The parts of a ChaCha20-Poly1305 message for a KEK recipient: the
/// wrapped content key, the nonce, the ciphertext, and the tag.
struct Parts {
    wrapped: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    mac: Vec<u8>,
}

fn parts(der: &[u8]) -> Parts {
    let message = ContentInfo::from_ber(der).unwrap_or_else(|err| panic!("{err}"));
    let Content::AuthEnvelopedData(enveloped) = message.content() else {
        panic!("not AuthEnvelopedData");
    };
    let [RecipientInfo::Kek(kek)] = enveloped.recipient_infos() else {
        panic!("not one KEK recipient");
    };
    let encrypted = enveloped.auth_encrypted_content_info();
    let parameters = encrypted
        .content_encryption_algorithm()
        .parameters()
        .expect("parameters");
    // RFC 8103 section 3: the parameters are the 12-byte nonce, an OCTET
    // STRING.
    assert_eq!(parameters.get(..2), Some(&[0x04, 12][..]), "the nonce");
    Parts {
        wrapped: kek.encrypted_key().to_vec(),
        nonce: parameters[2..].to_vec(),
        ciphertext: encrypted.encrypted_content().unwrap_or_default().to_vec(),
        mac: enveloped.mac().to_vec(),
    }
}

/// `input` through the `oracle` command `args`, which must succeed. The
/// input goes in a file, named before the command's other options (`mac`
/// takes none after its MAC's name): `enc` cannot read a key wrap from a
/// pipe.
fn through(oracle: &Path, args: &[&str], input: &[u8], dir: &Path) -> Vec<u8> {
    fs::write(dir.join("input.bin"), input).expect("input.bin");
    let args = [&args[..1], &["-in", "input.bin"], &args[1..]].concat();
    let ran = run(oracle, &refs(&words(&args)), dir, b"");
    assert_eq!(
        ran.status,
        Some(0),
        "{} {args:?}: {}",
        oracle.display(),
        ran.stderr
    );
    ran.stdout
}

/// What `oxi-ssl cms -encrypt -stream` writes under ChaCha20-Poly1305 for a
/// KEK recipient, each oracle checks part by part: the content key it
/// unwraps decrypts the ciphertext to the content, and Poly1305 under the
/// one-time key gives the message's tag. oxi-ssl decrypts it too.
#[test]
fn oracles_check_what_stream_writes_under_chacha20_poly1305() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cms_stream_aead chacha20-poly1305: no oracle");
    }
    let dir = folder("chacha");
    let kek = to_hex(&KEK);
    let mut checked = 0;
    for size in SIZES {
        let plain = content(size);
        fs::write(dir.join("content.bin"), &plain).expect("content");
        let made = run(
            oxi_ssl(),
            &refs(&words(&[
                "cms",
                "-encrypt",
                "-stream",
                "-binary",
                "-in",
                "content.bin",
                "-outform",
                "DER",
                "-chacha20-poly1305",
                "-secretkey",
                &kek,
                "-secretkeyid",
                &to_hex(KEK_ID),
                "-out",
                "message.der",
            ])),
            &dir,
            b"",
        );
        assert_eq!(made.status, Some(0), "{size} bytes: {}", made.stderr);
        let read = run(
            oxi_ssl(),
            &refs(&words(&[
                "cms",
                "-decrypt",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "message.der",
                "-secretkey",
                &kek,
                "-secretkeyid",
                &to_hex(KEK_ID),
            ])),
            &dir,
            b"",
        );
        assert_eq!(
            (read.status, read.stdout == plain),
            (Some(0), true),
            "{size} bytes, read by oxi-ssl: {}",
            read.stderr
        );
        let parts = parts(&fs::read(dir.join("message.der")).expect("message"));
        assert_eq!(parts.ciphertext.len(), size, "{size} bytes: ciphertext");
        for oracle in &oracles {
            let at = format!("{size} bytes, {}", oracle.version);
            let path = oracle.path.as_path();
            // RFC 3394's default IV, A6A6A6A6A6A6A6A6.
            let cek = to_hex(&through(
                path,
                &[
                    "enc",
                    "-d",
                    "-id-aes256-wrap",
                    "-K",
                    &kek,
                    "-iv",
                    "A6A6A6A6A6A6A6A6",
                ],
                &parts.wrapped,
                &dir,
            ));
            assert_eq!(cek.len(), 64, "{at}: the content key");
            // ChaCha20's IV in `enc` is the block counter, little-endian,
            // then the nonce.
            let iv = |counter: &str| format!("{counter}{}", to_hex(&parts.nonce));
            let opened = through(
                path,
                &["enc", "-d", "-chacha20", "-K", &cek, "-iv", &iv("01000000")],
                &parts.ciphertext,
                &dir,
            );
            assert!(opened == plain, "{at}: ChaCha20 decrypts to the content");
            let block0 = through(
                path,
                &["enc", "-chacha20", "-K", &cek, "-iv", &iv("00000000")],
                &[0; 32],
                &dir,
            );
            // RFC 8439 section 2.8: no associated data, the ciphertext
            // padded to 16 bytes, then both lengths, little-endian.
            let mut mac_data = parts.ciphertext.clone();
            mac_data.resize(size.next_multiple_of(16), 0);
            mac_data.extend_from_slice(&0u64.to_le_bytes());
            mac_data.extend_from_slice(&(size as u64).to_le_bytes());
            let tag = through(
                path,
                &[
                    "mac",
                    "-macopt",
                    &format!("hexkey:{}", to_hex(&block0)),
                    "Poly1305",
                ],
                &mac_data,
                &dir,
            );
            let tag = hex(String::from_utf8_lossy(&tag).trim()).expect("the tag in hex");
            assert_eq!(tag, parts.mac, "{at}: Poly1305 gives the tag");
            checked += 1;
        }
    }
    eprintln!("cms_stream_aead chacha20-poly1305: {checked} messages checked by the oracles");
}

/// With 1 MiB written to `oxi-ssl cms -encrypt -stream` and its stdin still
/// open, at least half of it comes out encrypted under each streamed
/// cipher, and under CBC, which streamed before; then the message ends
/// when stdin closes.
#[test]
fn ciphertext_comes_out_before_the_input_ends() {
    const FED: usize = 1 << 20;
    let dir = folder("early");
    for cipher in [
        "-aes-128-gcm",
        "-aes-192-gcm",
        "-aes-256-gcm",
        "-chacha20-poly1305",
        "-aes-256-cbc",
    ] {
        let args = words(&[
            "cms", "-encrypt", "-stream", "-binary", "-outform", "DER", cipher, "-recip",
            "cert.pem",
        ]);
        let deadline = Instant::now() + DEADLINE;
        let mut child = start(oxi_ssl(), &refs(&args), &dir);
        let stderr = drain(child.stderr.take().expect("stderr"));
        let mut stdout = child.stdout.take().expect("stdout");
        let (counts, count) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = vec![0; 1 << 16];
            while let Ok(read @ 1..) = stdout.read(&mut buffer) {
                if counts.send(read).is_err() {
                    break;
                }
            }
        });
        let mut input = child.stdin.take().expect("stdin");
        let (wrote, written) = mpsc::channel();
        thread::spawn(move || {
            let fed = input.write_all(&content(FED));
            let _ = wrote.send(fed.map(|()| input));
        });
        let mut out = 0;
        while out < FED / 2 {
            match count.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(read) => out += read,
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{cipher}: {out} bytes out of {FED} in, then {err}");
                }
            }
        }
        // Only now is stdin closed.
        let input = written
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|err| panic!("{cipher}: writing: {err}"))
            .unwrap_or_else(|err| panic!("{cipher}: writing: {err}"));
        drop(input);
        let status = wait(&mut child, deadline, cipher);
        while let Ok(read) = count.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            out += read;
        }
        let stderr = stderr
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_default();
        assert_eq!(
            status,
            Some(0),
            "{cipher}: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(out > FED, "{cipher}: {out} bytes for {FED} of content");
    }
}
