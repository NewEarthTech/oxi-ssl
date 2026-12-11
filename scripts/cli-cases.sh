#!/usr/bin/env bash
# Records rust/app-cases/ from the oracle: every case in
# rust/app-cases/cases.jsonl, run twice by `rust-anything app record`.
# rust-anything is pinned at 5.1.1: 5.2.0 refuses a normalizer that can match
# the empty string, and `stack` below matches at the end of every stream by
# design, so each stream ends in one `[..]` whether or not it printed a stack.
#
#   scripts/cli-cases.sh [ORACLE]    ORACLE defaults to `openssl` on PATH
#   scripts/cli-cases.sh --fixtures DIR [ORACLE]
#                                    only make the fixture folders in DIR
#
# The recording runs in an empty folder, so the documented examples under
# docs/ are not recorded, and is copied over the recorded files here. The
# hand-written files (cases.jsonl, pending.jsonl, platforms.jsonl, README.md,
# .gitignore, .gitattributes) stay.
#
# Two normalizers apply to both sides at replay:
# - stack: OpenSSL's error-stack lines (`<thread>:error:<code>:...`) at the end
#   of a stream carry thread ids and OpenSSL's source paths. They are removed:
#   the end of every stream becomes one placeholder, whether stack lines were
#   there or not, so the readable lines before them still compare exactly.
# - stack-inner: pkeyutl and ec print the stack between the line that says
#   why a key did not load and their own closing line, `pkeyutl: Error
#   loading key` and `unable to load Key`. The stack and that closing line
#   become one placeholder at the end of the line before, on both sides, so
#   the line before still compares exactly and oxi-ssl must print the
#   closing line too. ec's closing line goes with its newline and pkeyutl's
#   without, so each leaves its own trace and neither can stand in for the
#   other. A replay compares the normalized text exactly; a placeholder is
#   not a wildcard.
# - stack-connect: s_client prints the stack of a failed connect before its
#   `connect:errno=N`. The stack, that line's head, and its number become
#   one placeholder on both sides, so oxi-ssl must still print the line.
#   The number is the operating system's (a refused connect is 111 on
#   Linux, 61 on macOS, and 10061 on Windows), so it is not compared.
# - boundary: the random boundary of a multipart/signed message cms and
#   smime write, `----` and 32 hex digits, becomes a placeholder.
# - rand: a stream made only of lines that are hex or base64 of a length the
#   rand cases ask for becomes one placeholder. A rand case must ask for a
#   length listed here; a body of any other length stays literal and fails
#   the replay. A PEM block stays literal, since its BEGIN line is no such
#   line.
#
# The key cases read keys/, a folder of keys, ciphertexts, and signatures the
# oracle makes here from fixed seeds (key_fixtures below), so every recording
# makes the same files. It is snapshotted into rust/app-cases/files/keys/ and
# copied into each case's folder before the case runs. The enc cases read
# enc/, the verify cases verify/, and the x509 cases x509/, made the same
# way (enc_fixtures, verify_fixtures and x509_fixtures below), and the
# sess_id cases sessions/, which holds files kept as the oracles wrote them
# (session_fixtures below).
set -euo pipefail
cd "$(dirname "$0")/.."
fixtures=
if [ "${1:-}" = --fixtures ]; then fixtures=$2; shift 2; fi
oracle="${1:-openssl}"
cases=rust/app-cases

version=$("$oracle" version)
case "$version" in
  "OpenSSL 4.1."*) ;;
  *) echo "cli-cases: $oracle is $version; the parity target is 4.1 (ADR 0005)" >&2; exit 1 ;;
esac

hex_lengths=(2 8 32 66 2048)
base64_lines=('[A-Za-z0-9+/]{64}' '[A-Za-z0-9+/]{22}==' '[A-Za-z0-9+/]{6}==' '[A-Za-z0-9+/]{3}=' '[A-Za-z0-9+/]{2}==')
bodies=()
for n in "${hex_lengths[@]}"; do bodies+=("[0-9a-f]{$n}"); done
bodies+=("${base64_lines[@]}")
# A whole stream of such lines, so that the 64-symbol lines of a PEM block,
# which come after its BEGIN line, stay literal. The stack placeholder may
# already end it.
line="(?:$(IFS='|'; echo "${bodies[*]}"))"
rand_regex="\\A(?:$line\\n)*$line\\n?(?:\\[\\.\\.\\])?\\z"
stack_regex='(?m)(?:^[0-9A-F]+:error:[^\n]*\n)*(?:\[\.\.\])?\z'
stack_inner_regex='\n(?:[0-9A-F]+:error:[^\n]*\n)*(?:[a-z]+: Error loading key|unable to load Key\n)'
stack_connect_regex='(?m)^(?:[0-9A-F]+:error:[^\n]*\n)*connect:errno=[0-9]+'
boundary_regex='----[0-9A-F]{32}'

# The digests dgst signs with an RSA key (PKCS#1 v1.5 has a DigestInfo for
# each) and with an EC key (every digest but an XOF).
rsa_digests=(md5 md5-sha1 sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256 sha3-224 sha3-256
  sha3-384 sha3-512 ripemd160)
ec_digests=("${rsa_digests[@]}" sha256-192 blake2b512 blake2s256 keccak-224 keccak-256 keccak-384
  keccak-512)

# hexseq N [FIRST]: N bytes counting up from FIRST (default 0), as hex.
hexseq() {
  local i out=
  for ((i = 0; i < $1; i++)); do out+=$(printf '%02x' $(((i + ${2:-0}) & 255))); done
  echo "$out"
}

# unhex HEX FILE: writes the bytes HEX spells to FILE.
unhex() {
  printf '%b' "$(sed 's/../\\x&/g' <<<"$1")" >"$2"
}

# rsa_recovery_fixtures: in the current folder of key fixtures, the RSA
# key's raw private operation on PKCS#1 v1.5 blocks with one property each,
# RSA.vr-<name>.sig, for -verifyrecover.
rsa_recovery_fixtures() {
  local sha256 sha1 info256 info1 name block
  sha256=$(od -An -tx1 -v msg.sha256 | tr -d ' \n')
  sha1=$(od -An -tx1 -v msg.sha1 | tr -d ' \n')
  info256=3031300d060960864801650304020105000420$sha256
  info1=3021300906052b0e03021a05000414$sha1
  # pkcs1_block TYPE FILL DATA: 00 TYPE, FILL to 256 bytes, 00, DATA.
  pkcs1_block() {
    local fill=$(( 256 - 3 - ${#3} / 2 )) out="00$1" i
    for ((i = 0; i < fill; i++)); do out+=$2; done
    echo "${out}00$3"
  }
  local -A blocks=(
    [bt2]=$(pkcs1_block 02 ff "$info256")
    [sha1]=$(pkcs1_block 01 ff "$info1")
    [nonull]=$(pkcs1_block 01 ff "302f300b0609608648016503040201042000${sha256:2}")
    [trail]=$(pkcs1_block 01 ff "${info256}00")
    [empty]=$(pkcs1_block 01 ff "")
    [pad7]="0001ffffffffffffff00$(printf '41%.0s' {1..246})"
    [pad8]="0001ffffffffffffffff00$(printf '41%.0s' {1..245})"
    [nosep]="0001$(printf 'ff%.0s' {1..254})"
    [lead1]="01$(pkcs1_block 01 ff "$info256" | cut -c3-)"
  )
  for name in "${!blocks[@]}"; do
    block=${blocks[$name]}
    if [ "${#block}" != 512 ]; then
      echo "cli-cases: the $name block is not 256 bytes" >&2
      exit 1
    fi
    unhex "$block" vr.blk
    "$oracle" pkeyutl -decrypt -inkey RSA.pem -in vr.blk -pkeyopt rsa_padding_mode:none \
      -out "RSA.vr-$name.sig"
  done
  rm vr.blk
}

# key_fixtures DIR: the files the key cases read, made by the oracle.
# - <set>.pem and .der: a key of every ML-KEM, ML-DSA, and SLH-DSA set, from
#   the seed 00 01 02 ...; <set>.pub and .pub.der: its public key.
# - ML-KEM-<n>.ct and .ss: a ciphertext and its secret, encapsulated with the
#   randomness 40 41 42 ...
# - <set>.sig and .ctx.sig: the deterministic signature of msg.txt, without
#   and with the context string `oxi-ssl`.
# - X25519, X448, ED25519, ED448: keys made from fixed private bytes, the X
#   keys with a peer; P-256 (with a peer), P-384, P-521: fixed EC keys.
# - ED25519.sig, ED448.sig: their signatures of msg.txt; P-256.sig: an
#   ECDSA signature of the digest P-256.digest; P-256.msg.sig,
#   P-384.msg.sig, and P-521.msg.sig: deterministic ECDSA signatures (RFC
#   6979) of msg.txt under SHA-256, SHA-384, and SHA-256; P-256.<digest>.sig:
#   P-256's deterministic signature of msg.txt under each digest dgst signs
#   with an EC key.
# - P-256.sec1.pem, P-256.sec1.der, P-521.sec1.pem: those EC keys as SEC 1
#   ECPrivateKeys, the form `ec` writes and OpenSSL 3.5's pkey -outform DER.
# - ber-c14.der to ber-c25.der, and ber-c19.pem: an Ed25519 key with the
#   seed 07 07 ... in BER that is not DER, which RFC 5958 asks readers to
#   take (docs/research/key-formats.md, "BER key files", names each);
#   ber.sig: its signature of msg.txt.
# - RSA, RSA-PSS, RSA-PSS-SHA256 (restricted to SHA-256 and a 32-byte
#   salt): 2048-bit keys kept as the oracle made them once, in the same four
#   files; RSA.trad.pem and .der, its PKCS#1 RSAPrivateKey; RSA.pkcs1pub.pem
#   and .der, its PKCS#1 RSAPublicKey; msg.sha256 and msg.sha1, the SHA-256
#   and SHA-1 digests of msg.txt; RSA.sig, its PKCS#1 v1.5 signature,
#   RSA.<digest>.sig, its PKCS#1 v1.5 signature of msg.txt under each
#   digest dgst signs with an RSA key, and RSA.raw.sig, the raw
#   PKCS#1 v1.5 signature of msg.txt itself; RSA.pss.sig,
#   RSA.pss-max-sha1.sig, RSA-PSS.sig, RSA-PSS-SHA256.sig: PSS signatures of
#   the digest, kept as made once.
# - RSA-PSS-MD-SHA256 (restricted to SHA-256 alone, so MGF1 is SHA-1 and the
#   salt at least 20 bytes) and RSA-PSS-MGF1-SHA384 (SHA-256, MGF1 with
#   SHA-384, and salts of any length): 1024-bit keys kept as made once, in
#   the same four files; RSA-PSS-MD-SHA256.sig, its PSS signature of the
#   digest, kept as made once; RSA-PSS-MGF1-SHA384.sig and RSA.pss0.sig, the
#   PSS signatures of the digest with no salt, and RSA.x931.sig, the RSA
#   key's ANSI X9.31 signature of it, which the oracle makes here since they
#   carry no randomness; x931.txt and RSA.x931short.sig, the RSA key's X9.31
#   signature of it under SHA-256, which starts with a zero byte, with that
#   byte dropped.
# - RSA.pkcs1.ct, RSA.oaep.ct, RSA.oaep256.ct (OAEP over SHA-256, MGF1 over
#   SHA-512, and the label `oxi-ssl`): msg.txt encrypted to RSA, and
#   RSA.sve.ct, an RSASVE encapsulation, kept as made once; RSA.sve.ss, its
#   secret, which the oracle decapsulates here. RSA-3P.pkcs1.ct,
#   RSA-3P.oaep.ct, RSA-4P.pkcs1.ct, and RSA-3P.sve.ct: the same for the
#   three- and four-prime keys, with RSA-3P.sve.ss decapsulated here.
#   RSA.vr-<name>.sig: the RSA key's raw private operation on a block with
#   one property each, for -verifyrecover (bt2, block type 2; pad7 and
#   pad8, 7 and 8 bytes of padding; sha1, a SHA-1 DigestInfo; nonull, a
#   DigestInfo without its NULL; trail, one with a byte after it; nosep, no
#   separator; empty, no data; lead1, a first byte of 01).
# - ED25519.enc.pem, RSA.enc.pem, P-256.enc.der: those keys encrypted under
#   the passphrase `secret`, kept as made once; ED25519.iter600k.pem and
#   ED25519.iter-over.pem: ED25519 encrypted with 600,000 and 2^31 PBKDF2
#   iterations; pass.txt: `secret`, then `next`.
# - DH, DH-peer, DH-short (its secret with DH-peer starts with 00),
#   DH-privlen (priv_len:300), DHX, DHX-peer: ffdhe2048 keys;
#   DHX-5114 and DHX-5114-peer: dh_1024_160 DHX keys; DHX-explicit.params.pem
#   (explicit X9.42 parameters with a seed and counter), DHX-explicit and
#   DHX-explicit-peer on them; DHX-seed.params.pem (with j and a seed too)
#   and DHX-seed, a key that carries both; DH-explicit.params.pem (explicit
#   PKCS #3 parameters with a privateValueLength) and DH-explicit: all kept
#   as made once, with a .pub each; DH.der, DHX.der, and their .pub.der;
#   DH.params.pem and DHX.params.pem, ffdhe2048's parameters of each kind.
# - mu.bin: a 64-byte mu; truncated.pem and garbage.pem: files that hold no
#   key.
key_fixtures() {
  local dir=$1 set n seed
  mkdir -p "$dir"
  cd "$dir"
  printf 'The quick brown fox jumps over the lazy dog' >msg.txt
  unhex "$(hexseq 64)" mu.bin
  for set in ML-KEM-512 ML-KEM-768 ML-KEM-1024 ML-DSA-44 ML-DSA-65 ML-DSA-87 \
    SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f \
    SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f \
    SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f; do
    case $set in
      ML-KEM-*) n=64 ;;
      ML-DSA-*) n=32 ;;
      *128?) n=48 ;;
      *192?) n=72 ;;
      *) n=96 ;;
    esac
    seed=$(hexseq "$n")
    "$oracle" genpkey -algorithm "$set" -pkeyopt "hexseed:$seed" -out "$set.pem"
    "$oracle" pkey -in "$set.pem" -outform DER -out "$set.der"
    "$oracle" pkey -in "$set.pem" -pubout -out "$set.pub"
    "$oracle" pkey -in "$set.pem" -pubout -outform DER -out "$set.pub.der"
    case $set in
      ML-KEM-*)
        "$oracle" pkeyutl -encap -pubin -inkey "$set.pub" \
          -pkeyopt "hexikme:$(hexseq 32 64)" -out "$set.ct" -secret "$set.ss"
        ;;
      *)
        "$oracle" pkeyutl -sign -inkey "$set.pem" -in msg.txt \
          -pkeyopt deterministic:1 -out "$set.sig"
        "$oracle" pkeyutl -sign -inkey "$set.pem" -in msg.txt \
          -pkeyopt deterministic:1 -pkeyopt context-string:oxi-ssl -out "$set.ctx.sig"
        ;;
    esac
  done
  unhex "302e020100300506032b656e04220420$(hexseq 32 96)" X25519.der
  unhex "302e020100300506032b656e04220420$(hexseq 32 128)" X25519-peer.der
  unhex "3046020100300506032b656f043a0438$(hexseq 56 96)" X448.der
  unhex "3046020100300506032b656f043a0438$(hexseq 56 160)" X448-peer.der
  unhex "302e020100300506032b657004220420$(hexseq 32 192)" ED25519.der
  unhex "3047020100300506032b6571043b0439$(hexseq 57 192)" ED448.der
  cat >P-256.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggKjS9zpJ5q2GONm/
O2OzvLYnyyLD3vmjcxXVW0I5QKOhRANCAASlJxvR9D7vmJso4CxRD3JZwjOEeQ85
FxN/osRqz1LNcqkg+gY36ud0i+zAD+90Mhlzm1ToLyckThOcEHxleUye
-----END PRIVATE KEY-----
PEM
  cat >P-256-peer.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgS1Mzjep0ydGmwESj
fSx/jLa4jf9dRNUWlM9e0tjeI32hRANCAATseS5bQoPfyykzAFknkUb1HZmMVTuF
rG63/CD3+vC6ClrkT9QYKYY2HEsJSkZCzA4vEC8F+drBM2V4UdoVM2YV
-----END PRIVATE KEY-----
PEM
  cat >P-384.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBbafN36joJW1JY45uH
F4LqaghZBQqjSZWOrxd/g9DULMnLCoqPsAnKdHJcYbefydShZANiAAQyHWEcGpTD
7DLH05Nh81uGL2j19qBg6bvBz7hkOcs6cRxSsGNTDbdPj97ohx8E0qWq+fEodQ5P
LbjOrYTG6P0MFxrgqHRKcwSW8/9qtGNXs1prm+UOxPttkpculGtldho=
-----END PRIVATE KEY-----
PEM
  cat >P-521.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIBB35cTMTk0QwtHw4s
diPSF/D8rE1EN6hztxC2OIf2pHedsY0q2PEfIx3QAbxaTOODQc340eRNrD/9cUyj
Fv/umi6hgYkDgYYABAGEs4BoKggBdKa4P7STEXm78HA3PHT0DEnJ5S1iTlJpE4nN
u+X5iHdlzuInDC/FNiqRbaVWJ95sabfBa/11Gq+O5AD3tmRMTTF4fLwlpc9ABbgj
7UrS2QtVWCM3fatW6j6CF8JuTfF67MLQW+KGmPcy48HBHGZKJirxD4rt+nOqwNFL
xg==
-----END PRIVATE KEY-----
PEM
  # RSA, RSA-PSS, and RSA-PSS restricted to SHA-256 with a 32-byte salt,
  # 2048 bits each, made once by the oracle and kept as written.
  cat >RSA.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCiLYswgO27ALVc
9MN55shhjS5tqmjhrNCC8qWuD1fogWH0mk7hT6Gzi8Y0UpJspodPz+6A9wBjvbc9
zbAG5rWRz/Do6O1NET2Jv01p0/omSva1usVkQuMe/dnUgdOi2rx8M2ZWA9s3mW4+
pNMXfN11AtYhZnXP37AbtrvfgFFFavLbdsyeoWVnpDCCHWhd0XPtguKeLlOU8o2z
T984/Ze1aMEkBefaMKeZB+K1WXQzHX96MItrYTMoB3uVS8So76VPvIehwbAhZNWY
D0Z1YP5oK5nvfQvhQy89dOBenb3WCPiFdeOs8p0fpCvYdOaAYVSsBHE6Sn3GXWOX
W829Sa7PAgMBAAECggEAEMqZYjy/IIEKxiSbhqgT8DG/cGBX+qG7dwtrhxGUnwCi
ZUKCz0ZA7keXDnzMJ064rNVREu5ADpOqgM4mnxhNDVtTzLGtPDEAR55UhBQMDuHt
GFTNsjtQq7lJz/xfLrnqEQv7WQWOMXwD052aM5DclwxjolKq+QpmgAAUBKiTAZZO
e8z0Ew4gUkIaRiV64j06DVoZOWpJdvyNgAULoza1oJOUt2Sr7aQD/33+OvzFtCMv
k/Fp/T+IdWY17cUGYs8ett3oyBeazvl5LQtjf8Am4DJzb6GjsbEHnpLF9W5s8fiw
fRnz64CgiHUetqQq2++3IG+SAjM/ifbM9zsO+ST+IQKBgQDNnN6KUoF0I9No4RRO
BPgA80/2zgYhOxTPGDAvgdhhaVcitl2kxmFOWm8S9xXMobyuFZxKul108Lb4iHEO
fbNdfzredXn/Sb0vfDx580wXOuHBWZs5r3ksIPCWRbjBkxcLLnlb2RDsGs6l4VB4
tQCKyCGXFV7ElISCAivBHJCEbwKBgQDJ68kGyCpNpSLy9/M9Gs1nLzz0K1M6vC70
Gc+faEgiiTeeR0YVOgewfTS/76ZEXec2zLA/wtI3xtLURz1JpufwlsdbV1ADcZw2
NU5RK/Gt/NpWXapPxuE4wYp5vUcQDbAExsZ3XH27KhWPLg8miskozpAK1xkelFJx
HaqBT7RroQKBgD0pp81Pw7Bvo8i0A509vyRRPH03Rf2GnKcKE/Nd1acMdd4ej3af
iHyNTDNBCtwHVKAYT5ivHXPW0ybVN4RPAhcS7MkV+wdkwQEqHLdOF1llq5gfdpxP
RWVKGycocFAs2BL8bR9UT8NcKhKQFqcBeLrP06Yktj8VyuD9klRskdTDAoGAQSnk
wFmMvW4Tr1GxoACsVSZ7h1kMDSJ6DLDfvlQLI4og9uWNioAlxyFBCsguYlXjrl20
a39WFEYH+BXdg41nwM8IG0Q8QEBD54KgebWy0zGMzN6BfilyubxMEimxa07fhUsY
9aBVuzdDqed1YDzd2lt/ROBR7Pp0+KhYRE8SrMECgYBtk1+4m7vdaggliv6JTJiS
Odykb75c0DrzRVtmL+0JJHPQ+4awGHkNHQUhEJ4pdoMZxKkZGFKw09Vle70x0GMW
DNEum1u3bCaxX3TFqrE+ts0RV82XSD8SX92giaDITnAZL8t+L2LacGD2u21QQDi2
+z05lXAbqSSC1JHD1akqyw==
-----END PRIVATE KEY-----
PEM
  cat >RSA-PSS.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIEugIBADALBgkqhkiG9w0BAQoEggSmMIIEogIBAAKCAQEAp0uRzFobX8uy3fcX
sxGVWTm7AU12EZCTO46e5OmA57aEb2vCaJRQbshWl5Si5gMoohWAc+gl994e2ERk
1Vn9PavU08m2jTx37SKFZrFxgHt/gRzrUmLKlo7uWHVRAgceJnhq8VTkGLrqss8S
Uymweh5BLF40D13fieW/4g+DZp+QVSnY3W+m0mtJ61lM1o/E++EEx7un/kQkX8iS
FCkYHx35yyTqPst93EW50BzH0QvaBwENATTq/RxW6le1js+X1utJlG0pAx3BeZEz
Qlve0kjUTGQgfkUKGDkZm4gnQ3p9+yGD5yawKpN9xRBa6GNk49Qpt01j6tDtCKTS
JdFazQIDAQABAoIBAApEpqXC0BRQpeFe1asNhLutwe8iCIGqfIb2yYTmWh2ew8Es
/Yk6tTcff8Uc/+SbRAayyCgVEyOEFCOVCxVXSSZcYhs/sb84e2noKQT1FjDbI6fS
lRUA8EtOaY2vYbH8qtqUoIfAfKGR827XK9pD4EuWiMyG2a4pxlsp6V2gMyH8xsiv
xufUrtJjAEKPc+wWTc+Xwh99NUX0GaP07PxrW9H0c/cxikGwMZ6MqsNhgfN8vg2O
4gbuSwX5z7a8jkRJJUrxAwkGVWPkzEqSKjCrKSkAMMRip043COr57FDPoYt0ENt5
cJMfX4bcu7mSy2U1F9LkHMk4U8dGuLMDGiJqMycCgYEA2b58sh6wZWIzOKEPXLRv
9kgSUQypspLkyLoxBARq9xFQTpG/OHw5hzm27ZNcIReOXt0W5PjXuCqYnPGoCJh5
i96Y+lyZabw5lCF52Jk6QCzHsDJSYcnAOnG+Kv4oaeTb/sV1vSrVJ5D3svKnlTKl
/DCMKkYgfALyb5WnpKJdXrsCgYEAxLAIqaZd14B1gSs/8oRvz9rAfwT4IphP0sf0
WT+cgsnAsOEHqp4bQGFvDWdX+IlldCTb9XL50w5I8OQ1SrWFtap3y8uES6gf1Gmo
wnCH/7C3B1zVt+dhAQkq0e3aSqZF4zBOYOeI5IQUvQYd/rODXZBgrf2wlNCDMnbJ
zzHoCBcCgYBFtjzJ8hVbgCMSAE6gyYwG93AVzs4NxAXHVgUXWiq8yyhA31yvQuZQ
KuQsD7+xQI9uQ65uxFScO9b8eEnp5pcTdsLXdQoQ1hhBGq6d8AC8RxnviUzizerj
S0MtFI3vyTu9x444cBwqPLlw60tH8x09LnXRmv4PdgoUO3+er/TgvQKBgCLRzxbJ
fv9xnFu7nlx+mZTAcyeJZ6woLqlwAI/0NO7qbJRjognQZ56kIRbMXsR+/ljrVY1E
R3nXo44RuGV7cSpR/Vc0tjz2jHv8IIYbidf4Hs7M3oDqE0AtsUjsxKJGgUTQ/m8l
ThS2VT2JYbH/cZgUwSjMKoCN0UwTv3JQsXUNAoGAaleuC1Fb/mTc5jVXXTYywZSo
7MYAy17dYW1mjOFlk94FO9NZmeROG7gB6pU4eTqBaqEMDBU2mjKrsX1NqGvx753a
/5hberkyoM4q1JCTKD7JzH0G+ag0uFvKilfutB1zH/3CkQZVmrj9Hl2ILr3YDOg0
LsFJ0ajNwkf1IMhpkWw=
-----END PRIVATE KEY-----
PEM
  cat >RSA-PSS-SHA256.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIE8QIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZI
hvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAEggSnMIIEowIBAAKCAQEAtADFtOm9
Em12A9d5eVHY8SOSO4epEmSWI+XQwkesRs5Wom0W12WsVFqgZOT0vDuVn7QZHkfE
oZTch72raXdSzeqBPp2u+bLjL3KaEKfdmqnAMOSZlXbMBHCkDraTgtgAk+HCM9p0
EpRO22f0+b7wCcOY51Tjm8OSLFZWZJjot39I4dNN38VICsbAf8L3W3gB7IasK0Oo
BKCUo41xdlEMPe9KrDp0QR9wjPhrQ2Eem4Tkz+ybSWORe4myEzsxw7GdlMOmFiHm
7epsl7lfGILTsD1zWynqRy60r68bw85F+Qr2/m5xcSjQRMj3DTBOU0xN9JFhLnzs
PkFxQvKAAMS9RwIDAQABAoIBAEqVCVYpBQTGIwB7fuMERTnA7d3Jm4W59LXCCsn8
7YZXB3F8dtrfz1QSSuQTM85sd9X4xvGTdgcnSWra7VOhM8eLM2sQ5cejVdu6hdiB
3WGwlSgNCA/0bZsnWuqXvq4XtsGPaKqYiMCL/9KME+aJNScuisPLGhXXplDFoz1C
WCZzHmPWzgVzYwZflknB0IVRXVEVTduLe+z7OxxW/0dkGwAgs2/GVDwScwwQjcav
IG79kOSfG2DcjUxT+2Y1DQ3/GWtdSQBdiQ2qgCbuYxkMXkl/VXfA3vWm3DS0DRiI
PJ2iRphw+OIFzPvkymEd3EOMXk48Ldp4F+nmyNp7apiJV/kCgYEA34x0zE14clrO
WcoETTXPiIKGI//MPy9yRPfC3VbUer/anYTck0r3uqYAT7iKrcp8jukBaRtlQ970
SCS22xWP6kwBF7aTwHrEgwNjafYYIRyVG2Kmr5j/tyRZU9n45n770xMz6nBG9OKi
7JZp2JAkRslpdH7uLpnES7h8c2Eyk+8CgYEAziIRQOahW4Xe3+g20OIzUSizfGaj
zdW/8miTokGEMQcbq8cP2zw5Oc1/7nxkEJHZZtPQV3h3gvCMHu3d7kKoArAfHfBm
SpVpdmFcWC0PkCmvrbfTvQVEdBq3TlIsn5cH7kiX9LT+WzlBCyEluyjGRngCZb0X
YAqSs0bQ5tfJtCkCgYBkB0hYBq5HlSRSfxevqM1lSupU/2fYOhXKkIasXecTyfc7
lrDQY7I33YG0KmI7Y6iald5gtrZ4STJLecosfBh6gWnXv4WbkhOOgByi1FB1uIFr
0Je/aRm7TFOANr+t+9IY37XSSE0n1KWMcb2I/u6MkiFS1F0lkv6H11QwmKR2FwKB
gQCaI2NfcpYKCCrGp7AFtn/FGnhMd7vZORLVQ1nSJMeimbwZUTsMJxZroL0fKijx
Mv6sI4tRPSWw5gsBPcGMXo+fou9BxffXoa5A9UDGNrvCg0l4z1Mnrv6nCyszB8OS
eq9VgTcPpx/kOwXmOp0qPK03GJpCVYlbKczU/glL9ORBMQKBgFVZNhIqNkheVts5
kGEWvaf66BtQTnmatpPGuy+x6FNX/78vObc/jhKrUfBpmovyB5cIuX8pzfvuPojl
eTOLSxznU5D4e78zbrNhV52JxHTrUgp+22PYBY+kw7cD+JRcWvfYHo+7jikg19Ny
rZGDdj2uomZuaPtuPZw0UI0i4j7g
-----END PRIVATE KEY-----
PEM
  # RSA-PSS restricted to SHA-256 alone, and to SHA-256 with MGF1 over
  # SHA-384 and salts of any length, 1024 bits each, made once by the oracle
  # and kept as written.
  cat >RSA-PSS-MD-SHA256.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIICiAIBADAeBgkqhkiG9w0BAQowEaAPMA0GCWCGSAFlAwQCAQUABIICYTCCAl0C
AQACgYEA0n/3E6YJMBOm0wODjEXZ9fIS+J+32OFhVHjgS6/jHH+0Xoolfbrydt5e
zsSTTdkocY/DCdn+pXGcc/bW0faGQIXeRdUM3nBHMya+gA0LIfDnJaJRSfjrmBAH
zS93zxIXL7Q7Un8448jNanve5+2u2ksyMIL2Cg+4YzgSqxftMEUCAwEAAQKBgB43
wIBRlYARUiF4n6nDXUaxOYf3Zaz8rbwyngA/f5rXukzYCAnEjIoD4hhMn9jNE8E5
ogYIBUY6yPrctHnvqdXWuA+9oe2bT68hU0QgpLHA0nAkzp/6iKuqlj7y3XWJvF9J
hhAtUDhbzton5ZCsiOAIFAtiJufvSJdqtKIMFzgBAkEA7PmcE1sC3fFmxsPAtEJS
LAi0t+ESKvbMTG9m202jo9k+NpKG/ic42nuX+cv+1XGEaPXFxr5K3cAJy5Snt3gs
bQJBAONmOpTOSVxsJ1c08HAN+ItJFNrMYxe8B1JYk1wZZZMyYMlE1I4ekxfrWNrl
1XIaKeKPeqzq2La+spX11FYw/DkCQQChSJFNKxgcbfwBM6GoDatXhOVacLiovSf2
ratXftPs5CJPihKOT6uGJ7AbtxdNteDkfsGIrmLN4bHI+PfdCtFRAkBx6b4i2QvK
7qrudqiTmYwOSjfWO1jQhPKt/40iL97AVBZD/OT1pL9O1iiWz1eTZyPgSLvNb3/M
W88ebB1IaBWRAkEAild0YR25un5SESw2B0K61PLVH3JJGUMk2KQMDfzAKJGs3TE+
OipvxlCMdnGC9PEv7sRFe+NBIaZw5ezRen0n8A==
-----END PRIVATE KEY-----
PEM
  cat >RSA-PSS-MGF1-SHA384.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIICqgIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZI
hvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCAQAEggJgMIICXAIBAAKBgQDI709BhJun
9df5UqO9RcCiA8usoq2ctfLk4pO6KUyPMazArjxfx0EO1c6BdbqQjB5kxPudK7IS
ti3SxhIwW0sOc1YncAhSpogIr0S94tOasKkGJMapZcJaFYvoEitHWL5x99EfyKrP
CK82y/D3cW0ZXAOwa7lRoMfHXuVJCRceRQIDAQABAoGAXaD1Y2gxR+CMlMbnOWjp
TBVMsNLU5zL5TaIuiA56eDcDcn098LteG1WRdk2vc293Mil/vUsBHSr6yz40d4fy
vqOgQgIdlCwcCJunPPFuFe6sZUAhb0GTbFfiC9JXuB9xgia0xmpQj2M2lpNu95QV
xyqPiwb8jOxA8LMWLK+8ybkCQQDn6HrfGbJfr6oVWMNffUHnrnayZx0m2tpzCIJr
9z/tJBT5cx0wRzyl5pLaGsi4F2dIB3z1mwzIRmf/IqFiLi83AkEA3c8atzISwfB9
YuFcVkdHj1430sFVD3NpV4QFFzFxcFE7vq6lKn8WWlnExbZecqvlWHwt6ExXt62+
gQzhPnIEYwJAWKQ54vDVh1GDt2kYNHWSLVY4NHTJZcKdYP7Nqyr0mlYCVl6zt3Jj
Mh5x30ABnKwFZDjIgLBlMGAI/DJmcTqp/QJAHd8YX/eUYx36JOjowI3U60/rAK0c
wXnvg+O5s8fq2Q93llR61eBLqFtSjrXivlq8BlCi9hfh8FCryUFszDYatQJBAJNI
bT/PqnfIo0y8GpTII7bN1tgW7WpEHMP4wO/TUsTNpGRQuUjZcZRs1QBO/dYbZI8c
NOvbwRgZkK05obxII9M=
-----END PRIVATE KEY-----
PEM
  # Keys of more than two primes (RFC 8017, section 3.2), made once by the
  # oracle's genpkey and kept as written: RSA-3P, 2048 bits of three primes,
  # and RSA-4P, 4096 bits of four; RSA-3P.enc.pem, RSA-3P under AES-128-CBC
  # and the passphrase `secret`; RSA-3P.cms.der, msg.txt enveloped by `cms
  # -encrypt -aes128` for the certificate RSA-3P.crt that the oracle makes
  # below, whose issuer and serial number it names.
  cat >RSA-3P.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIE8gIBADANBgkqhkiG9w0BAQEFAASCBNwwggTYAgEBAoIBAQC69LPBYEmC47hz
gk+GcYi79AtuSW/nIKD3+KKl+o2lkhAkZnwtb3lUG1JEpu4edtVzsAWS2k9cxcaR
6kOx6CU18C2RZyu9QkdX7pC7ggh1imZPhbV+qeEUjK2G/rz6L/NZkd2QhX7fm9ap
Q8u4yUzcbVBygpQxmAPP9T5dH+SRIcWQvekkSrEo6LtUByB7jpODvrabuXwe0YSn
O0UcaTzYUtH5iDyKzKphfm4CeqADGYc9pIyK0SWqYGrFBNm7PoSetqr0uguA1U+B
UxbQtYobE2BmW86xkMZ43fSPrnVT4GHAtn5ar3hIsrpwKSr10VGP1KGuh4XJwb3g
HXe83663AgMBAAECggEAYGlzDcVfA432ADNyWW3RSsQ25OAgQjwUZuykzB2i0IC7
rFnhrfivxAz25wqC/9jeiPN8XFgS10/y8Cq0UFncXq2GglaHOumkKxePMfOD80G1
M0tL5lp/rWpXv/By+mol6iuj1f0IVojpK45uD1enkI04Hh5q7wq6fzv728Q7g9wm
BiA/mBAukguUmJgpXnM1jkcQdIIo6GELMTcEFudxCR4YI2rwF0MNRTgIV+3VoFz/
nZHIjVnk5Pk997azs9TYR8uc5aKziqdoOy0XWD/gjmJ7Q55OEd2bZG0GAnaWZ2Lf
ki9RK2KzFdhkYCRm87ILuk+gxmWE9jt1VU3lKm/MmQJWB76VPh9EEUOEa92h8E6S
JQ3dikXPlzrlpU+Ix2nVl2z7Hoeq5AKnomHFTIzzaOVHbBr4O77VeWkzuAbeo+vB
9EcBayG4ThbHnggVg+krN8yyvInwadcCVgYjAyQrHXKhsTs9jnlwmfavAy08+Mj1
zm/nZDJsUlwugl5zHx9sb2KCVGLsBmfsKn/uvtQpInwTi8k0wkoYhEIN5nsFrg5u
pR+f+fkEL9snN8YXK55bAlVFsvl8H+h7dyxTnl3UZU7oLeGukp2+dFRbd3OLRPcN
3cY0/s0FSt9qkIUgb25AoUIrsI5pJxgdmrPdifY5U5hC5sndZZ1ZL6tenWMFz38m
syHtt4YBAlYFgEtnl9LNGM9kuJjImj0amuaxHfAzTc5iGD6EyP/HrNWnT3G93Jm4
5/Y3uzc+38F1b5LXY4yLR4ZOtyHYBERDZmyPKZdPTrZtNB6EsNEplu1zgP/T8wJW
BsO9UiZ8LE86FKxAkn9uNOXPYKkt5+xHmLKVN2iygl7ND2vjBfbEKv33QtrB+Rja
nG1BrGMpYFzeXn8P4KOrAMuJmvRzlmwt1rPmJC6xFcPWJWGDsGUwggEMMIIBCAJW
A+8LBsGoLTYztpsUx3X4cE+l6FBxaC/amZ3YvF8s79yBXTk8VmbouwsHo/14Nday
Eje1hsVXwZlAlkRx3sYuSLlvsP5bW6uWAmLZX566P08xLe9ejjMCVgPSfjVHcCDW
HLNexnb0oryGN5+eokLo1JAU9qY6GFDMQgqR9ZXCknpDwl3OiMJPZWEcLk7Qa2+a
eE5KHRaoHArf263vyFcvRyf0YmBtu2yOhyup/YdPAlYDDkIA0xi3Tzhwjdme9wBl
4sYGShc/8iuA+Arkr+3beuesncs2FLWowzD9lz6sQmoCuJN7SY6PudjHsfsva7SA
ha4o48i1VMS1G2VzrPHnrkqtLpLt0w==
-----END PRIVATE KEY-----
PEM
  cat >RSA-4P.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIJ3wIBADANBgkqhkiG9w0BAQEFAASCCckwggnFAgEBAoICAQCfASu+XVNPWC/y
ZwDhyg7o3hhGho75wp6PYqW88zWqkL5uZfgR7ZP5jo3X4Rt+FyOKz0aTsrQkpVN0
gZ1HHaBTt0MkY7dE7tW+PbleZSG9dmYhYiYYzv/nJy+S5wDEM/ckZrwh9o1uuUeN
/+mVF2pQAknTBn1zkTmAhm/ZYGtPX8O9tLMB1+PVSFN0XCBSEDIiTTtHT5Zt47XT
M+WwTdXyrnZevhXWUuRo0DPt2TQHp9lVMbl+Y9wgIDJyRPJfnzyLga7RU0TYNeqj
VvQ6PbzPFimJNza0Xo4LDP55CuRjAPgYnqGhTyNgI/lgpnkcRTrDesBDJzDy6wGS
qn2iM9ceCeWchMId24z/+Y+uJzBq6v5QfOUxoLRGprM3C1abYFlmNO1riatuHOIO
zyuLZgknKhU7ery+WwR5ENrB5h+/ESLkbA4/NBmyW1VorMN2J2tmcqmpzF3PB2Ul
BSvAlTXAVY/VwOx9fOOUl2jJohi/ZIOxGxucXfiEoE3+mKKoCd4nQ8Pxv8xryAO7
1LzM/WPfVywn0vFOOfsMrZtUJU03Ftmpl/kmtO4zq+y1ShL2AP4IGojOl/URdRZk
4K/6CbJKTnrp+iRV2X+8UFYZzA1WrMrNUqNZ7LQIVLJ6RXSsVmM5FLGxxrRbGAHI
XpEQgOi6B448ZJBEVEj0nHU9oT3cxwIDAQABAoICAG456ZE2MSK4B8ULEtlzsZJN
JJb/gO4ztKfBwxORpopvfRQbLDWBdStzX3FgZCas876uokaRg8BDu+7wS4+ZQiPG
z4zSc6Idz57qOy7s/M7S3UoXOEHKfixIRfqYmTdqrtFVRuZkfPddCfWuiscITHLa
o0LfJOiQrEQk7jTLWpjR4GCK7OgMMBq/rVfViwCc2NsM6EAWpcZFHCT7U+z6x8YU
vErR8pa0pAzFvewMVdOTGF6k7XtUMTyv103LL5ayj8/OfiUi058yCWGQPkLqWgOy
dMDLDU9/8GuXeF6XlMffwgSkt861FUQhnWnipV2ysI4Niu4splyf4mvJzB0N8BmU
nWgupiLv3BOT7DjCD17mOLwFhvRIYQJml5Z5X9/xIlquAOjHwmEntidmd9OuPC+0
PZYkoHvxSHR+djnPLnqq3oYa2VxLeU/JbxSuDkomeIn7TuUqLOpTlnTPaHggpzC9
oCUESxRLmp+2Bk8EYEpIWQACCIa1YW4nNNK/bjQei+LFzIMdVVFuWkDN2zGXQnv4
1EQeoWwv3ezV0eX/17OY0xhyyDFRhy0VEnsdhdpU1MZY6FeHsK61oPsxFgP1/y1N
mQyQQadZ/NLjUKQnSANof2obRhKm+JDGSmuoaUS4yC9cb95xUxi32++YWiL+qJgO
bjo2o8meWQKwx4BiNg0BAoGBANag273xzJ/ABzOwO4UBShcqFiqI9xiOhfLu+Br+
PSVp/BkCHEMG6rH3275jJf8OFkgIKOTB03ScyRLqfca7JC5tDXyvbd3p925rNPUy
gtOlHFnXRJdvIRUKdIUIH/SztorJhtvFpuDMKvELS7ZsORv9jwktj7ItKxNnt/2X
G82jAoGBANBJEAvPRcGOkgzva1yex1hyqVt256Q6+KjnVsTAHsQfoDuAzp6z4BQt
y/jurHgKgfBdUIjASGnuC90tr98yGTrkB1IUyrsRi8wSArojc58yion/q+lpllCL
+yHTSFxd48LubghtOaUWc6LVqI8HbtLygL6aNnAA3MMKNSN1MSFvAoGBAKoeck5K
HDD7WjoEFAlGjl1yBIPOcFzMiyuVcp6iqgC/0wxXeeM+1kQd+9UabYGOvuZ1YUSA
xYSGyXHu36bnqrQJyEjuHB1rV63z19QKJ1xuYNxtHncRpJ0y3kybtgiVcbjsJ7KH
JdDEw7yvgWGkwleHURqrPFy0JJKLAXFFlsoVAoGAMzwVt2H4HcGtSYNHXJQuIyKp
aDdaibp72kh1vpYnu0SwTJLFwKIsl6ogR46mXCzxg6fgnJL3/R6ySmjnnzaaoDLh
Xh6BM/z/72Xqx9DaqylqjMGYjyUK9atJTivD2/y4fwXZiTcc+/AG5+I4wV4ps7g1
VS1oAKslotCK+7rjJ/8CgYBy4l8l151NNpa6+O8eiJrvA8VNEwBfIdBXim98Bvaj
+G2o4md9LAETp4ogMZMg2ZAm7vr85AF/K43ZzY4Zm20uTk+37jCrpe8QVjd9y+Zh
zPZzcme7Ya4hwrRirKdUVQnUkPBo8Txqz5d1vNCcGbMjRvZo2/dD500G4oHP33vC
vzCCAx4wggGLAoGBAPkYmQpgL/bwhjLyuSH/kcIBnr6TpUv/lB8FtoNs0Y3dJMpQ
d62BIDG+j3DFj2EbnuuaVNQpLalTz5BNm1rp/B+S34XivpNPWqvtxrvgpLIM6APu
rz4MTFd9XWH43Du+0+QGAleoxKc39Om1BjwWCDqwhNV9RcDts9fqBlhb89zNAoGB
AIvnxeUu+yGeHDG3ZEX1Lh+iG0/8y0VxKfd2lPkiAFzGjWhYY69+q99koVn8jDhF
dC/uAaEb87p8CUOKYyxf6SyuqH6hSNqiIlIYfZt+Y+JhH1s+Dw0xiRtGnVFunfus
hYQ3387uSm2FHzi4ZOUQltSn2iOydaATogQuPBwaoVAtAoGAc6GxGa5AlPCPvdSt
YfAq3YVlBuyhQ+WZ5wnsfTe44Km8rUZmzvjNUk4W18BNxojZt29UbCH97/Vp6Qij
5PHklbtdMb9/N224lASjm2km7XmD/qx11OQxe1tAwjjVH2L2Jbpm5UImGxhgIU9H
/0eu0BPDN/6cKwmkPl/GP+GN6aMwggGLAoGBAO+PskfsZ/Jdu2jct4Z9UslNs1hF
jMeUZiwCSG7AH0+y3xA8FAmLgjk4iqdOshKnpaXX19bnEZ4HCZTKw6UR3n+eFh9N
cy3jKNtSCBrxgDyDbThqw9tZJYZYob5Xh123O8nGcHnhDrFMvBKgMGBBxd4+vFvf
9KMYaozgp3W43UDPAoGBANlZAmOG9XhL2nD1b/0xTx8cxA7eay/YUCq1l4oD/WSN
4RwVpghS7r+DsSjCmYWbXQrungF4e99oeyToIkFtyPT4NRIJbuq/Ip55+qiXW8WL
aFi7ZR9p7kXJvFW5jDNWv4P96qZprq7l8+ziMYHjquZM/RBOTOJ8kI9odAa2xua5
AoGADIZ+XFNGrpygcFH0KVtV5j7d1INvXex3Fbx2kWxeeyFnzOZ0HERyAy6l1mt0
TARVuFEn9izUHHGPmztp3Z5AQQ9OCGbrlHOs/or3fppNC2QeqnX0aa5pWDubFBcx
+MBhK5UyM6BQLzuZw8Uhw2vOo92R2Nz9Z0eKUF2OCAPvJyk=
-----END PRIVATE KEY-----
PEM
  cat >RSA-3P.enc.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFZTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQHr0nV2srPp9Q1yEM
YdtnGQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEA4ju2yGldNkqObk
eSgjaqQEggUAodSDgDsHaLmFrwSOb4gwmOIDTAcjPYpziWLyAzDdt4ED8kfhzrRC
W5/E63zjg9VRZ6nKuyH1gWaEbL+J7uQanCUJutBHesfLYEtNeZv5HR8/Fz0MHb+m
YE6++fizyMJ0v1HR/0J7ljB8aJYpTUH0hExxUb5TSBtuyAYfXPnZtok79wQLTDGW
Tviv5Xf0QWdq+th2XvnW56BJxDZuDql1d0ua9j2rnuUsQa0YGHgAcPlsh9ejuH31
Wda3zauzMPkAN035CO8IFHZllKyDOgmzugzQZHF3C+PimxlyhYjyfAL1jxM6fo3F
EeSu3sg5aoJJsgKgUE573EBuwuDZHCT9iq0KSxMt3PXQvIAfEXhr/cD04iRNEMll
I1rV+x7MBH9T4pbxCNx5+fOuGQnOcmyLFeEnK0Pp1WaK1iWrou5eiG0l3iWOE7tU
RaJH+lqMK4eh8hm2o8D0lnT96poWqHohbajqPWvP4g3UI6h3AxJ/zwy0Zc31eqKM
vQ4gqOrAjp73AvRQEi9gzdGYr11LhMU6HNOxPQyM5P+D0o+RFOMh8QFCm3zI1y4K
3JsoO8NQjq815un9erhaFyp04HqjdArob+Un7AfXkga120/uqese+A8ouF0F0Qp2
56K6u/Z/2tENAqu8zLzO9eJZ2ENyZvnb9CRBeX6vexiwwJTG9RaZ1G/57hpcfEZB
NtWpAafzqOoBMUE+by41ohLRycJJtr9FXt/3EWVn2/ViEEfBXh6sP0HZetpeo4E8
3Gg5Zct6ihAt9aZ9y144cQWR/0HNtsz/PRb1qGHv7hLLh2mDK0ok4Qz0qD5Xwt6p
qJvJiCi86CVpFcab3NA97POpUu5TA/gmXNuZjO+FOdd/c5Gm4TL3rJ4KxMmxU+UA
+1Zwpu/+6zwXR3n8UV5Gk4YzPDan5WOmfAgzWRWWZAXYLvqoaRRYxT6d4eLhHwHR
tC6t8iyNVEvo+8M4QhgC9yfUF1BJlrw2CUnepWoSoiTMZHn7jnm/uu4pWZHv+6KL
CPycDnz30LW3Hbq2mp+yOneOhytHsUORSbYGENVaCKJNP3v+4grooJbBNjdPw1Me
zRqX/J/pNy9iqBlIh/FkmHV9BzIiE9n8uvkZrpiSnZibFiqJSETnlYGGXejyyhiQ
f47KkEm/xtniEfMQEB7e/AG0tpoP29POCzSc347hziUQATrtBy0GMtrhP7bg1hsG
LgqU81W19ue4fIu15tQioeRJs4lzME/H5uLigo17QO+iLJLlJpxxG9FNd9c3FGNV
ZBzvswXHPTGD+uk0dii6K1kBUUfGMhkwTojnWM0cnQW5ZFjo3l+0STHNBYUCTt6Q
YW+tQIhRKMkCcgI3jAK4QbG+f19P8dIu2fotfgbB9NttcNgWaw7ugobZ1iVkerKP
JYT2Kv/hlZlF+UQZAFF6CLoaBAUJnTM8olSO4RMkXcXQtcCk5UPiKBSY2RzNBY0t
3DkRSs8ckbofOXwA8Z7WRCs2Q/Tip7lwFmVejBerVaXRe+PL79ezd36oEDWgJTj5
glUZjhCgGA4IcIKWVCYPE5XX6RLzkqi4EPMFBy6wSDTu6whQXjWRsnK9ZIVAjFoS
gnInog8P+d+t72m2zKrbJ/l14RX42V/LfXrJI6FiWWzfKayKKasIp6Au9xnrg72h
+TNs0CRtoieqdEVH6RZwkr3cmAuI51m+dSP4TqZEE2fYS6HuGnTUN8c=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  "$oracle" base64 -d -out RSA-3P.cms.der <<'B64'
MIIBqQYJKoZIhvcNAQcDoIIBmjCCAZYCAQAxggExMIIBLQIBADAVMBAxDjAMBgNV
BAMMBXRocmVlAgEDMA0GCSqGSIb3DQEBAQUABIIBAJxLfyNiCdideqkZM8gmQUKn
0+8XkdtDL6P+k1KBp4lVAwUZYp/aVYrC4N1/exmLGtl8OpffrgwW42kT7n+dVEMW
cKfQSrrONyMRCSpQM4e8oC9+3Ytr8aAZr5nr4ZWDfIc1w7g9THLfUlOV8G7tnVMx
zgJhI/z0csiwglTXyps92eo4K1tZPIEHXQqLQ4yCtJyoc3F+8oEGDOBMqgkv442W
ey7VSGwruG3X27VvsoYpVkcrMWETUMrw4pb55c8FIAegVhO0BZH3xIKY3LxYZHGX
NSiXBGaJqBymvSIOssLbPxQDQ/ko5ddjPeQ0XLGCJ9zKj9lEQfeuVgnzrtRBqgUw
XAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBAgQQaaCAF72BrjN8gcGUNemOZoAwU539
Wle2YtcMqhfh/keiFutb2tE5opi30PvTWavCo3bs78dJE2UrkaQ6/ecgR10m
B64
  # Encrypted keys under the passphrase `secret`, made once by the oracle:
  # ED25519 under AES-256-CBC, RSA under AES-128-CBC, and P-256 as DER
  # under AES-192-CBC.
  cat >ED25519.enc.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDjdL8DWAwm/FtakjmG
LIXMAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQIiDs3yFJNLOzaxVa
Eer11wRAW/UGXinPEuTXCumF8ncTkATiGRLLef2IIDT1luSIECPI3SrrFGUMFTFl
aBNXX3HAZKMASq/i3YdUXEa2PsAz+w==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >RSA.enc.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ2g5Cm+j+/7G04SLe
hGmPUwICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEKS0d61di96izBZL
PSYaiNwEggTQ3gcNQuukEChyZoZVSzcymXw5Qtg0HDt61wK+0srmiaJdgyONNphz
fimJYq5dWRGDYBX4mJduG8edzIrPbBsm8PUvxAvjz3b2S78zBaSQFIiVBdXAGPIa
0MTCYjI/CzuPFxITcQwbCLZXHScnyHyuYCH5g3qqRIcP4YhYAB/4YrZj8VLRmj3q
sUJLG/fnCcNb39cHrWu3Cfrj9sUvSUv9/nUrbed7/2P27lVEGvv87TizJ8dXj44v
xbNTFJv6s5iilu3HxjmEE2dMlCMSb2IezRDsmGQDTSeXW/sI/dUgNvMphrXxdeBY
sNoo5rEiLUTVT7KfUT9g6Ocg/RjeACFeBpjR7ExbJQhzn/5uBkB2eYSrcV6Jmapu
x7ODKxic8g+Z404LwoJcyPhETExrR59wViX8PlythkzGV3tRDLV1XDUw2RVf9Cxx
9LBiXjlg45QcL4TkBe3OAQD+hd0u6rzybkd5IlDj2zfm3zucxAs1bR18G459Z2dD
Vvt0UFE0bgxIJtrZtxRLr+POjDVSabdFuNOvEbBA1ie8dzVPJG8Tufph91g4Nwgh
Qn0r1Sfm3d4d72h/iL9iJG2vzIC8jrreBtnYK3J5+aZbg2m7MKq9mjyO3uwuX7ct
qGRwEoiAMKukdXKjG1100fkt83v2UAqePfu0thsEi0HG/O9RsItnpiBZ4wSGLTK/
RCXf1o0YnayJI3caALgnnugyoDbfgG0pqpw8XGHkXVt4jDiXIo2oYUSZ7WKW03qm
CpxNrnC/uguMDUZMVQCv9P1ICh8a9ciSndMDqoI19zTHYAQva2uISbEj+skOig6z
suPXdBn7XQi+pAYD/NnMp3hcrqdn2Rny7Xp+grRauixWPEo6UWXM3Dv18G8BO7/a
CbjuLSJquB3flSC96wjOowsgn4wjrf0+y0PZRl8gKDYS4Q3g1drRfOBFPdIFI4Sz
aK5r/EcxQqZW4pUUf0m3ImSVqCeCxA8tbzYnn4f/Z6U4gbQbFRocDunCn/A5HyGt
xWysQYk7m9RlHX+MVjtAkhsc9VTguj9qs8G4BTbgpsB7TOdOQJAIPCXiGuyHsvFU
XqtURh7oCYZ2cam3RiRQdbHmFtMSDr3DY3vl/BQMy+LtRHZqJobwZYzlgMB57uBF
w+2qqyMTD+fOnt08BtteUuigVnf2bzV5t4i1ML2VR44EffJXRWeCIyPzJH+9Zo2O
Q8YbgDAuZzxHnaGiQLpz9/PwDyCdzmpJeUdgrHMmI8TzvBxRHkHoJDVgQ5QYIijt
vsffhZr+xViX3eK9OUBrKmDflIVVHv1wFr3kqNOgNZZI8TIng3bIpQkD+uEir3br
mUHQuvXnC9gXa1Lk20yNbOh/twx514/WjZP21cHz8xMuOZSIYOKnfGfowuZOIXv/
p2ykNeu3RC9gvugY3VKCid9pH8FQOxUgQ5IUgmt1ifJwiGhYrBrMV6JIawgp2SGb
HtxZTap3rbYTnE/VCehVqySdlG2N7cEycUddTbHzAZ8gI3oBY4XoKgK4w+WpkVjd
io7FuzW3D+ZoavUWgMAGh+aBxS38JRzfGjSR+QjBzJz9Oh52fSFF35z4+3IHBRNE
i7HlHYJahc/cd1yCuy2xpakGka7cXrX4Lx1S+tfojbg27CovONNM38c=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  unhex 3081f4305f06092a864886f70d01050d3052303106092a864886f70d01050c302404103eb9303f97a9033613dbb929d8ce271102020800300c06082a864886f70d02090500301d06096086480165030401160410fdf35cb94f33cf3a2a7866802d2494b00481906f0a1f7f2c9432c46cb7c251a97fbce10cbb218e7392b72c2d49179e92256cdd243797aba734fae409ae284883276b81b5a28486e9ea770fdfd4177e9607cd408309e4cb8a6fb8c028f47c62068aab5073f337b745bf33cc43c1828df97e98dec984e49f50128042f69bfaf8732ca271665ee239ad8e056d2bcae127f17e2c0364f279d3157f163d99a68109dad0e991 P-256.enc.der
  # ED25519 encrypted with 600,000 PBKDF2 iterations, above oxi-ssl-pkcs's
  # default limit and within OpenSSL's, made once by the oracle's pkcs8; and
  # with 2^31 iterations, one more than OpenSSL reads, edited by hand.
  cat >ED25519.iter600k.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGkMGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCcF3jcCGiGGNhQKZyT
DOIpAgMJJ8AwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEELVSniiyqwG2Dtux
+cbgYmIEQNRw9Lh4tC6qe46TYd3p//UeySW1RS7HEjxARKc2bVRYxAmw5QzoBlHX
FZjV6lY21alzqzrgfkHK1xlgWS/LJR4=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.iter-over.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGmMGIGCSqGSIb3DQEFDTBVMDQGCSqGSIb3DQEFDDAnBBDjdL8DWAwm/FtakjmG
LIXMAgUAgAAAADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQIiDs3yFJNLOz
axVaEer11wRAW/UGXinPEuTXCumF8ncTkATiGRLLef2IIDT1luSIECPI3SrrFGUM
FTFlaBNXX3HAZKMASq/i3YdUXEa2PsAz+w==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  # PSS signatures of the SHA-256 digest of msg.txt, made once: RSA with
  # a 32-byte salt, and with the longest salt and MGF1 over SHA-1; RSA-PSS
  # with its defaults; the restricted key with its own.
  unhex 496c426cdbe4322b41986ac03a6a3dea9b3763a90fb0885699bc32d132100de79993b80ba7c4e51036f4dba8d81b758dd8ae6f218436d8ec3f958d17b4075e2134b7f907f54aa3bc1a7686039ecf98efd2227a2a6ebc97efca90edd7b74047aac120e277802515c7649c9ad1a5dbbab0ca6534f5d0614053f961b2e1f23392542123278df4efa961396b9631dd86ea03980d431dd58393e1ea2dedf4999e92749db492f61f5ec4741214094cf3265cd45a3ac8c300d11df11afa635bd8aa0a2e65975d008e81c1b5b536e984a1af122be4f5f5da19587156940567b3137e41699de2b62d7a80188b085ba735cfe1a9e64d3d7fd128cca3b10e7c1a95a18ebc2d \
    RSA.pss.sig
  unhex 730ddb5823e94168f577294dd774071c75ddb1649176e1564d4e1e1605e16fead01e63a37ed2981914c2f111f8ea7358cc1fd3bb71bfe2ef275eb70280b2d590f37dd3e23484e7b80677a34854376ea8f127ddc84f3328f2ca9ec211574430f29925827440e402cdc4fe563224f1e6fed9d6c79e6e6ff0b68c46bfd7b102b24d21ae5595675d08b9d702b8db151c11f4a62bb3c516a5321ce9ecf8f25d10b9b79b2dfa46eadb38e70093af8c0ada91df2d4b0552a058828bd655d1ed41a88f06cf95e1d1a64763b681e2459d0b5bdc246f20a2fe11ea6e406c6e7b08792d5b1ae6b4fa18d689db254c8be871b7aadef11c59dccbd37041adf21071d8df2e6d8a \
    RSA.pss-max-sha1.sig
  unhex 3b76a12dff022ee80800a27b84c7773db6918d3238cb2e6b59577e7c2c3c31be1b562725acd3c739fdfeb6cab76702c30554fe98c16631623ff6612f307c16a53cd420c9b1325613074cd217b71888e68fcc149f650a1615f2ed5f4941933b55ee3d3cfba2919965dda50a8ddbe2312bbf2e62dfab5ec3934b4074fb6609eee48f72129898cc797574c51bfc60a04992e82e1eed2353d956e45eb509481a82d0fa19c6c5ea6591c5dd48490946e25d17c3b84d0b5ffa7d6ee605fc7ecfbc4cbd0757f80774eb146e7d948b773411983e1de2eb6da434c5775e9d2fa02967ddd697fb78e84d335a04d1fe46d515f7eff43622110db2e49bebbaa506068274b788 \
    RSA-PSS.sig
  unhex 09d46ac1a10d0cf0a98618e70af14e48af88b985559f679c1331c3c170969a566325de4abb4e3b4b66f996ad3836d931a45f5e63fbfe6325aacd4e7030ff3ed11bec34abbfc42b6028d5a03f9e0653cdb73f85485727c6847609071ffe5d3a1d8fc10a292219f28d8160dc58c3fe292344542d8d5c4fc016905bb2b4b9e7f2c35e14c19154f0aa76a00712a84f9c2fac9dfccfe1b422e65edb8598439c1af5fcc0003b9e73c086f19c6edacd8a92b915cb1d79f965d4197eb5c9d55138c99727b544cb1fb7a61d7d77053fbdefaa5a39c89910a074b0ec4c5cf8b16873a4306bc51cd156506542ef2d462d21da839136532dca3987885eb9c67466ef45b23cf1 \
    RSA-PSS-SHA256.sig
  # A PSS signature of the same digest by the key restricted to SHA-256
  # alone, with its 20-byte salt, made once.
  unhex 39885362a53331788be75d8d76a11af76a86f0647b5feef85a61ee0c81abe52623aa8db8b53309af0accdc275740f5faa1890ca10ac92f64f4268d49faa48fecbecc24721ea38d732505ba66832db076e6c6ab1d59f1db3cba5d44a1866967c459a69551b24125d2da1e688625b0a3d9ab6f0700c7337b7a5e2b4bba8eeb0e8d \
    RSA-PSS-MD-SHA256.sig
  for set in X25519 X25519-peer X448 X448-peer ED25519 ED448; do
    "$oracle" pkey -inform DER -in "$set.der" -out "$set.pem"
  done
  for set in RSA RSA-PSS RSA-PSS-SHA256 RSA-PSS-MD-SHA256 RSA-PSS-MGF1-SHA384; do
    "$oracle" pkey -in "$set.pem" -outform DER -out "$set.der"
    "$oracle" pkey -in "$set.pem" -pubout -out "$set.pub"
    "$oracle" pkey -in "$set.pem" -pubout -outform DER -out "$set.pub.der"
  done
  "$oracle" pkey -in RSA.pem -traditional -out RSA.trad.pem
  "$oracle" pkey -in RSA.pem -traditional -outform DER -out RSA.trad.der
  "$oracle" rsa -in RSA.pem -RSAPublicKey_out -out RSA.pkcs1pub.pem 2>/dev/null
  "$oracle" rsa -in RSA.pem -RSAPublicKey_out -outform DER -out RSA.pkcs1pub.der 2>/dev/null
  # RSA-3P and RSA-4P in their other forms. `pkey -traditional` writes the
  # triplets of a key's third and later primes in reverse order, so
  # RSA-4P.ptrad.pem is a key the oracle's own check calls not ok
  # (docs/research/rsa-multi-prime.md), while `rsa -traditional` keeps
  # them in order; RSA-3P.crt, a self-signed certificate, and RSA-3P.p12,
  # it and its key in a PKCS #12 file with no MAC or encryption; RSA-3P.sig,
  # the key's PKCS#1 v1.5 signature of msg.txt; RSA-3P.msblob and
  # RSA-3P.pvk, the key in Microsoft's forms, which hold its first two
  # primes only.
  for set in RSA-3P RSA-4P; do
    "$oracle" pkey -in "$set.pem" -outform DER -out "$set.der"
    "$oracle" pkey -in "$set.pem" -pubout -out "$set.pub"
    "$oracle" rsa -in "$set.pem" -traditional -out "$set.trad.pem" 2>/dev/null
  done
  "$oracle" pkey -in RSA-4P.pem -traditional -out RSA-4P.ptrad.pem
  "$oracle" x509 -new -key RSA-3P.pem -subj /CN=three -set_serial 3 \
    -not_before 20260101000000Z -not_after 20360101000000Z -out RSA-3P.crt
  "$oracle" pkcs12 -export -in RSA-3P.crt -inkey RSA-3P.pem -nomac -keypbe NONE -certpbe NONE \
    -passout pass: -out RSA-3P.p12
  "$oracle" dgst -sha256 -sign RSA-3P.pem -out RSA-3P.sig msg.txt
  "$oracle" rsa -in RSA-3P.pem -outform MSBLOB -out RSA-3P.msblob 2>/dev/null
  "$oracle" rsa -in RSA-3P.pem -outform PVK -pvk-none -out RSA-3P.pvk 2>/dev/null
  "$oracle" dgst -sha256 -binary -out msg.sha256 msg.txt
  "$oracle" dgst -sha1 -binary -out msg.sha1 msg.txt
  "$oracle" dgst -sha256 -sign RSA.pem -out RSA.sig msg.txt
  for digest in "${rsa_digests[@]}"; do
    "$oracle" dgst "-$digest" -sign RSA.pem -out "RSA.$digest.sig" msg.txt
  done
  "$oracle" pkeyutl -sign -inkey RSA.pem -in msg.txt -out RSA.raw.sig
  "$oracle" pkeyutl -sign -inkey RSA.pem -in msg.sha256 -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:0 -out RSA.pss0.sig
  "$oracle" pkeyutl -sign -inkey RSA-PSS-MGF1-SHA384.pem -in msg.sha256 -out RSA-PSS-MGF1-SHA384.sig
  "$oracle" pkeyutl -sign -inkey RSA.pem -in msg.sha256 -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:x931 -out RSA.x931.sig
  printf 'X9.31 1\n' >x931.txt
  "$oracle" dgst -sha256 -sign RSA.pem -sigopt rsa_padding_mode:x931 -out x931.sig x931.txt
  if [ "$(head -c 1 x931.sig | od -An -tx1 | tr -d ' ')" != 00 ]; then
    echo "cli-cases: the X9.31 signature of x931.txt does not start with 00" >&2
    exit 1
  fi
  tail -c +2 x931.sig >RSA.x931short.sig
  rm x931.sig
  unhex 23e333d9b9d4d861f9dd4b6d5e1e30546ffeab5a0081df7523391ed07e72246d50aad11e432caa6868293e4907cd7b65f967e56d2579e75ab62471772f6317df013bf6308e4daab655fa3ee59665b7746c1c4f1f65c841576838ab3bb2f0c8e3d996b2ace86a753de72f9d1dc4de5255463383e4e022e8f2befa16bea292c96ca0bbe5e4a08b6a393d3f89f1b9fd4bb711b10f0497bd865ce40fba4a05e8a00ebd9df1ae79af3eb8dcca79cd31506a93b46098fc3a3301d66bbcf6ebf085ab4c1dbb4545015b60f5a8818c96e91b213ad23c8c1aa84433970991174941a1f6bef45a7a5679b7135433a8bb7f953c84189ed1ebddcf56ba72e6aad8b2cb4ed28a \
    RSA.pkcs1.ct
  unhex 86fa09c12bd9710e49287a6e77a58608cdfae9de8f17f5383820dabae99ee09c6b4ea8c80bf7b97ca920d3d5a30872f20237ee30815889dc191305c3c811861fe5ef140b4f1f2f29618cb293b1be49d510914a5806a525abdbe8d338a06feda301f4357d9cc7fb88c54cb6883288efac7b2f112ccd8ec22ccee5e44641916e6f3a43f4e662a805f59bc36b00b9992f66fcd46ff6045905d4009a961a39871efd5002a402444943bd39b60276ebd5de2bb13ac83e3342677e836710d2278de97583fe1eefd74132d85e1f7225d516c99f86ad425c98700596e554aa4bd1be3cd756c7800f716cbb2c9c5c0f40a4df0119814fcbe36d1aa365e411423b034a8a1e \
    RSA.oaep.ct
  unhex 53ae7740f91c7bbd9ca848146a5fa171cf60b25b690314ecd8fc94865869dc8df566f30434c147314d929c954019525ae40552a12fbc37a4139643e582b48976a17890eb01aaf9b03b8eecf92bd3a7e71dad6140aa1bcc00e2e1b2b0e207cef3310e0234b094d7d0ad500c83f5426552aa8262e1506cd8c80a5e18d65c005aac5be10cf34ec371a362389be40e1b385d74723f5cb7c79dd23dfa29bf9d30cab8c4cde71a14cdbf4165aaaef66c33316f001849a3c1e8e92b3d535b166746e2727d00e4aa8d10d9344533b3401c18cc8e2a1f486693ce2d89914b115760d07aa3ccead76ba8bff438ef2bef3199fac2d9a15fa4f0edb2ecd2536bd21347d477d3 \
    RSA.oaep256.ct
  unhex 0eb9229bbd47ebacb111f334f29223b2a8fb79ae4d339dba6ec3c5db3d240b56276496f0950c3a2940d1cf7f78163bbe1e6f896fbebe0b5b96e4bbf1a73aa57bcecaf1b7f6e7cbd8e8c4405f4da3023e4f525d3c0cf7b8081fb65fc63409172e2cb159212c00f6eab44198380ea6d1a12477381d9aaa125eefde441a644bdb59f6abf15fe61e7f19d3ce1071daf2020b3d3550b5e142cfe60a0d8456b84b40cd2d7fecaf9b301d03e01bf86f0aa8e1ddc9f075dbdeb7fff545dfe4f5ccf6fac230c09b9c3ab630c8ebfeec5966e2ebfc0e6d66feb5b57ece4429055a8a33ac4af13e4d796013465c4f86feb6faf943cd0474bc24c780d8f69194bb6595e417a7 \
    RSA.sve.ct
  "$oracle" pkeyutl -decap -inkey RSA.pem -in RSA.sve.ct -secret RSA.sve.ss
  unhex 9e4756c245f81fb3ce6b6a718b1f354b59acca9274735a21d0115ae7d327140b59c1fb3ee6df4a45258258372072572728e569fdb0ca2ff642952f34f25089eeb56aa955f4ec690f3e79d1fce09987c814a9102bbd845a2fde1f198911f92dd64884c48d3687687b8f6e3e302907bbe7511ae2144f2087856a22fb15edbac517683ae020032a84d6ddc6ee91f9503878280062848c42f814e2e6e9717d3ab8cabaaa110129c541e07e6d7b9bba9a8b5324fa3323f9af4a0b55c61c23807e3f9872df22d9c334e9e4675123f366550df7d71f4049e7f7ff0d4d0ecc3d264a3e414a7804a9c16c46517ab75b7191a4be3b4f21647a43cd11198c107fd8b09ccb72 \
    RSA-3P.pkcs1.ct
  unhex 3be98facf3c25bc96348ffcd69958f25702aecc12e25ea903db9b0f51930082f05334ddffe2a53fbe43955d3b138d0c9b942e2d8b258fad58773bc01e0d23ec7a6f144e34b967541536a99c7d1083e4c760651f5bd3af7d90f1989931fce7680cd04f0b75e0f54f0820921a06b05edfeec763eed5e7b17cce6452c8088668bb0c23f84b6fe1da8721a21855b596807c013b870f64434edaed3b16e65005b42e328b5af28566eae31cea38bc11ea5e430199b65a519793806faed199196fbe1a739d2e5e05287d78efdfee9a52fef6590df48978d79051876f4aff8f14e8d34179f53463a807205b5a8d501ea04c1daf4733cbfb090afcfa66554726a478d68aa \
    RSA-3P.oaep.ct
  unhex 0ded0666de5b48fd56d6e89f2b298229b55b48d020158a9e47e27049d32018fbc612966748ce01e2239d5d0f9f63e3d9854d5dd5b9907e03411fcfafc8a8d076e795e7ad552bc82cfb05ff7d2c88e03bad3e6340e445a294f323c94f96e1d020296c8da5642eba0c49714fb8cb28c6d7d9930ca8218e1207f06b39e985cbe3b7475e817e08ca5a977dfdc50f882b3d861a46736c8acd6d47d44d22ebc66ccbb68678af00c91d2a3ce21b77e5f696ec02aa8f0e6452fcab076df24b83f3952d09afbf23f01729a70316eba08de5e8548ae5a8ab4dcbed3369bba2974a15f16e43fe5d2d0474a8decdb0de9d0fa90a3838827091307e5e44efed8a1025943c102bbceee2384fe7ee5f126e43b13e4f78ef2ca880a9b1d710178a9483d91cfe15c97aba9a808d8f1ff893b43e511ceaf66e7812c0490a0e835773db95ca1ba2a0c9dd64a0f01eeb0077bbbe47928ed23d2ca23d8d9d924f6347ede2116192106935a55ed60b432547253d2e714c6e4dcf5e59ad5e55683e938a47d6f4a3e18cedcfc159d0ff3db7c5fc64e8c8b45f58d38c5b6cf95a00d88ad7aee0ae3699f718816918ed7541a66ba9c466c8f546a726142e2ff72a1229c12e8dd4c8347aa60863b361181447ee3253edde7cb592a672e9e5788c1d66ecbbdf47f5b32a840314a8a67bf803207824136358c33f0f895784f0ac45f467b41d3285db6bf91a0757d4 \
    RSA-4P.pkcs1.ct
  unhex 907f097d4e459473a71ae6bf0160ee22e368bc349ce1444de0da80afa235a7698ef79b307219529de83d1031fad3f19ab0aa0770adfdf3b814ab4409cda2d80f3db6aa0fba7be7c82ace762213010be1312a46621f4e87511454cdf363ba8104421fd9086e35d73e354a55de03d13dc08f024de441f424dc365ff7f8670ca1b52abdee1510c20ddcdf151066abe2f1d6ac33fb1d9c661a44c95b649defcf7b642bf42c1beebd9777ba6563a6728e4b86982c91036f96c9499a4e67e740f0eb8ee13ce278bf0e9bde3324e767afa34543b6095246274c443a2eae716925d02d629cd5acc1ee0ed72d2528eba2e0d3405132d7da4c20cb18bad72569d799c72d0b \
    RSA-3P.sve.ct
  "$oracle" pkeyutl -decap -inkey RSA-3P.pem -in RSA-3P.sve.ct -secret RSA-3P.sve.ss
  rsa_recovery_fixtures
  printf 'secret\nnext\n' >pass.txt
  for set in P-256 P-256-peer P-384 P-521; do
    "$oracle" pkey -in "$set.pem" -outform DER -out "$set.der"
  done
  for set in X25519 X25519-peer X448 X448-peer ED25519 ED448 P-256 P-256-peer P-384 P-521; do
    "$oracle" pkey -in "$set.pem" -pubout -out "$set.pub"
    "$oracle" pkey -in "$set.pem" -pubout -outform DER -out "$set.pub.der"
  done
  for set in ED25519 ED448; do
    "$oracle" pkeyutl -sign -inkey "$set.pem" -in msg.txt -out "$set.sig"
  done
  unhex "$(hexseq 32 160)" P-256.digest
  "$oracle" pkeyutl -sign -inkey P-256.pem -rawin -in msg.txt \
    -pkeyopt nonce-type:1 -out P-256.msg.sig
  "$oracle" pkeyutl -sign -inkey P-384.pem -digest sha384 -in msg.txt \
    -pkeyopt nonce-type:1 -out P-384.msg.sig
  "$oracle" pkeyutl -sign -inkey P-521.pem -rawin -in msg.txt \
    -pkeyopt nonce-type:1 -out P-521.msg.sig
  for digest in "${ec_digests[@]}"; do
    "$oracle" dgst "-$digest" -sign P-256.pem -sigopt nonce-type:1 -out "P-256.$digest.sig" msg.txt
  done
  "$oracle" ec -in P-256.pem -out P-256.sec1.pem 2>/dev/null
  "$oracle" ec -in P-256.pem -outform DER -out P-256.sec1.der 2>/dev/null
  "$oracle" ec -in P-521.pem -out P-521.sec1.pem 2>/dev/null
  ber_fixtures
  # DH and DHX keys and parameters, made once by the oracle and kept as
  # written: ffdhe2048 keys of each kind with a peer, a DH one whose secret
  # with DH-peer starts with a zero byte, and a DH one made with
  # priv_len:300; DHX keys of dh_1024_160 with a peer; explicit 1024-bit
  # X9.42 parameters with a 160-bit q, a seed, and a counter, a key on them
  # with a peer, and the same parameters with j and a seed of their own,
  # with a key that carries both; and explicit 512-bit PKCS #3 parameters
  # with a privateValueLength, with a key made with priv_len:200.
  cat >DH.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBPwIBADCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv
3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT
3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId
8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu
Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD
/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C
AQIEHwIdANwujcoBP5Ly0zcR1+NkpP7+NchPTyxVegHsBJU=
-----END PRIVATE KEY-----
PEM
  cat >DH-peer.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBPwIBADCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv
3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT
3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId
8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu
Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD
/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C
AQIEHwIdAIDWIlaL10l4cGASQ1pVbtR8GaEKFfDlXFuRNh8=
-----END PRIVATE KEY-----
PEM
  cat >DH-short.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBPgIBADCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv
3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT
3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId
8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu
Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD
/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C
AQIEHgIcQIpaxUwgDyRGrAcknT+C8WGuWpLn36GmMLswaQ==
-----END PRIVATE KEY-----
PEM
  cat >DH-privlen.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBTAIBADCCARsGCSqGSIb3DQEDATCCAQwCggEBAP//////////rfhUWKK7Spqv
3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT
3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId
8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu
Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD
/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C
AQICAgEsBCgCJgjAYU/A7aR5vTROz8i3hvxNSTp6Maz/Ol6pong1p1PSCd3htC55
-----END PRIVATE KEY-----
PEM
  cat >DHX.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIICQAIBADCCAhkGByqGSM4+AgEwggIMAoIBAQD//////////634VFiiu0qar9xW
ICc9PPHYucWDzi02lanhNkEUZDP7zJOdziSbPvl9L+NjYwx12PaBsgKuxGF6098e
1dX9ZWEkM/UfXwZu0IVjZVU97RrztVcTXn9XyTWYTwxw4OaLd+Kmidrz7+hyHfFY
oTat5zUwrMpPSDp5erwKsYKzJPth0QipS7LI4/u5atq3YNf0aB1PQqPeOU30rlbt
52NyuxkLB6fI7gptcJ4C/OHN9+LswDQEzSg0L2GRcv6c6YWD/45PEjLu8oGDw/47
G0xvrXM7tfy8LsIgBcWO8YN9FoOyxvNKJsGy7/qIa0I4YShcl///////////AgEC
AoIBAH//////////1vwqLFFdpU1X7isQE56eeOxc4sHnFptK1PCbIIoyGf3mSc7n
Ek2ffL6X8bGxhjrse0DZAVdiML1p749q6v6ysJIZ+o+vgzdoQrGyqp72jXnaq4mv
P6vkmswnhjhwc0W78VNE7Xn39DkO+KxQm1bzmphWZSekHTy9XgVYwVmSfbDohFSl
2WRx/dy1bVuwa/o0DqehUe8cpvpXK3bzsbldjIWD0+R3BTa4TwF+cOb78XZgGgJm
lBoXsMi5f050wsH/xyeJGXd5QMHh/x2NpjfWuZ3a/l4XYRAC4sd4wb6LQdljeaUT
YNl3/UQ1oRwwlC5L//////////8EHgIcZymAP5jtFoTihDrRFGZScswLT6ynF/2u
OxLaTQ==
-----END PRIVATE KEY-----
PEM
  cat >DHX-peer.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIICQQIBADCCAhkGByqGSM4+AgEwggIMAoIBAQD//////////634VFiiu0qar9xW
ICc9PPHYucWDzi02lanhNkEUZDP7zJOdziSbPvl9L+NjYwx12PaBsgKuxGF6098e
1dX9ZWEkM/UfXwZu0IVjZVU97RrztVcTXn9XyTWYTwxw4OaLd+Kmidrz7+hyHfFY
oTat5zUwrMpPSDp5erwKsYKzJPth0QipS7LI4/u5atq3YNf0aB1PQqPeOU30rlbt
52NyuxkLB6fI7gptcJ4C/OHN9+LswDQEzSg0L2GRcv6c6YWD/45PEjLu8oGDw/47
G0xvrXM7tfy8LsIgBcWO8YN9FoOyxvNKJsGy7/qIa0I4YShcl///////////AgEC
AoIBAH//////////1vwqLFFdpU1X7isQE56eeOxc4sHnFptK1PCbIIoyGf3mSc7n
Ek2ffL6X8bGxhjrse0DZAVdiML1p749q6v6ysJIZ+o+vgzdoQrGyqp72jXnaq4mv
P6vkmswnhjhwc0W78VNE7Xn39DkO+KxQm1bzmphWZSekHTy9XgVYwVmSfbDohFSl
2WRx/dy1bVuwa/o0DqehUe8cpvpXK3bzsbldjIWD0+R3BTa4TwF+cOb78XZgGgJm
lBoXsMi5f050wsH/xyeJGXd5QMHh/x2NpjfWuZ3a/l4XYRAC4sd4wb6LQdljeaUT
YNl3/UQ1oRwwlC5L//////////8EHwIdAcI0QyWWAvocDddeXgs9zZP1olRnSb+b
AxGkWQE=
-----END PRIVATE KEY-----
PEM
  cat >DHX-5114.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBTAIBADCCASwGByqGSM4+AgEwggEfAoGBALELj5aggOAd3pLeXq5dVOxSyZ+8
+wajxppqncpS0jthYHPihnWiPRiYOO8eLuZSwBPstK6pBhEjJJdcPNSbg7+sy919
kMS9cJhIjpwhmnNyTv/W+uVkRzj6oxpP9VvMwKFRr18NyLS9Rb833zZcGmXmjP2n
bU2nCN8fsrwuSkNxAoGBAKTRy9XD/TQSZ2WkQu+5mQX4EE3SWKxQf9ZAbP8UJm0x
Jm/qHlxBVkt3fmkPVQTyExYCF7SwG4hqXpFUf54nSfTX+9fTuaku4ZCdDSJj+Ap2
pqJMCHoJH1MdvwoBabaiitZipNGOc6+jLXedWRjQi8iFj03O+XwqJIVebusis7Ll
AhUA9Riqh4Go3yeKuk59ZLfLnUlGI1MEFwIVAPCtVIJKoEHujxcTzNRI8xufGPGT
-----END PRIVATE KEY-----
PEM
  cat >DHX-5114-peer.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBTAIBADCCASwGByqGSM4+AgEwggEfAoGBALELj5aggOAd3pLeXq5dVOxSyZ+8
+wajxppqncpS0jthYHPihnWiPRiYOO8eLuZSwBPstK6pBhEjJJdcPNSbg7+sy919
kMS9cJhIjpwhmnNyTv/W+uVkRzj6oxpP9VvMwKFRr18NyLS9Rb833zZcGmXmjP2n
bU2nCN8fsrwuSkNxAoGBAKTRy9XD/TQSZ2WkQu+5mQX4EE3SWKxQf9ZAbP8UJm0x
Jm/qHlxBVkt3fmkPVQTyExYCF7SwG4hqXpFUf54nSfTX+9fTuaku4ZCdDSJj+Ap2
pqJMCHoJH1MdvwoBabaiitZipNGOc6+jLXedWRjQi8iFj03O+XwqJIVebusis7Ll
AhUA9Riqh4Go3yeKuk59ZLfLnUlGI1MEFwIVAOWNmOupg2QkipqC9PmaE94b2MUz
-----END PRIVATE KEY-----
PEM
  cat >DHX-explicit.params.pem <<'PEM'
-----BEGIN X9.42 DH PARAMETERS-----
MIIBPAKBgQDafSum8rchnLmVsYP8yv9yxjfUmg7blaxBh0S5GLWh3roZULCybNY+
uL/1DwC6MV5MSwU4qS63uc7pHTM4bY9g8aUjaqccMdXoioInBQdk9Vu2bK8uQnQ3
T+pSPjacdJ440U/rtdFGTmD0eA5mmJbCWcsbHC6nf9D2E7vzDUCa/QKBgQCVtPmp
oTZcfLwkkq2TiNQc/6RdMutuFWQlAP6wYjUJWJdvwgRj6P5IsPs5yvX0GBNLD8MA
Bt4lq7Gg6YA9bDLV+L3cLvKnhndhj1DuNfOeQnTe0mSlDyGiuLpyOC1FxwyGTSf3
gwbDGY3oiDKYw40cuFru3EhaUJcMPOO1HQ6x4wIVAI+EKwjfeCqH8NzKdBIasNER
oELTMBsDFQAq2qfW3RbtBjtfOOS942Ep38JNWgICAVQ=
-----END X9.42 DH PARAMETERS-----
PEM
  cat >DHX-explicit.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBTAIBADCCASwGByqGSM4+AgEwggEfAoGBANp9K6bytyGcuZWxg/zK/3LGN9Sa
DtuVrEGHRLkYtaHeuhlQsLJs1j64v/UPALoxXkxLBTipLre5zukdMzhtj2DxpSNq
pxwx1eiKgicFB2T1W7Zsry5CdDdP6lI+Npx0njjRT+u10UZOYPR4DmaYlsJZyxsc
Lqd/0PYTu/MNQJr9AoGBAJW0+amhNlx8vCSSrZOI1Bz/pF0y624VZCUA/rBiNQlY
l2/CBGPo/kiw+znK9fQYE0sPwwAG3iWrsaDpgD1sMtX4vdwu8qeGd2GPUO41855C
dN7SZKUPIaK4unI4LUXHDIZNJ/eDBsMZjeiIMpjDjRy4Wu7cSFpQlww847UdDrHj
AhUAj4QrCN94Kofw3Mp0Ehqw0RGgQtMEFwIVAIi7UzUrMzuhm4cfDlo4DhdxRNxX
-----END PRIVATE KEY-----
PEM
  cat >DHX-explicit-peer.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIBSwIBADCCASwGByqGSM4+AgEwggEfAoGBANp9K6bytyGcuZWxg/zK/3LGN9Sa
DtuVrEGHRLkYtaHeuhlQsLJs1j64v/UPALoxXkxLBTipLre5zukdMzhtj2DxpSNq
pxwx1eiKgicFB2T1W7Zsry5CdDdP6lI+Npx0njjRT+u10UZOYPR4DmaYlsJZyxsc
Lqd/0PYTu/MNQJr9AoGBAJW0+amhNlx8vCSSrZOI1Bz/pF0y624VZCUA/rBiNQlY
l2/CBGPo/kiw+znK9fQYE0sPwwAG3iWrsaDpgD1sMtX4vdwu8qeGd2GPUO41855C
dN7SZKUPIaK4unI4LUXHDIZNJ/eDBsMZjeiIMpjDjRy4Wu7cSFpQlww847UdDrHj
AhUAj4QrCN94Kofw3Mp0Ehqw0RGgQtMEFgIUURcP3ZS9PBp+6wa8wagqOIxk2B8=
-----END PRIVATE KEY-----
PEM
  cat >DHX-seed.params.pem <<'PEM'
-----BEGIN X9.42 DH PARAMETERS-----
MIIBqwKBgQDafSum8rchnLmVsYP8yv9yxjfUmg7blaxBh0S5GLWh3roZULCybNY+
uL/1DwC6MV5MSwU4qS63uc7pHTM4bY9g8aUjaqccMdXoioInBQdk9Vu2bK8uQnQ3
T+pSPjacdJ440U/rtdFGTmD0eA5mmJbCWcsbHC6nf9D2E7vzDUCa/QKBgQCVtPmp
oTZcfLwkkq2TiNQc/6RdMutuFWQlAP6wYjUJWJdvwgRj6P5IsPs5yvX0GBNLD8MA
Bt4lq7Gg6YA9bDLV+L3cLvKnhndhj1DuNfOeQnTe0mSlDyGiuLpyOC1FxwyGTSf3
gwbDGY3oiDKYw40cuFru3EhaUJcMPOO1HQ6x4wIVAI+EKwjfeCqH8NzKdBIasNER
oELTAm0BhbvlmQzN7YHd50OelSFVJAWYXX+Pw9/NpGRb5rIerAKDbnfyek8WRZfq
HS5zE8RRTR348QV2jjwJuA4P5Cq5qahzEA1tz30/b5NWFB1a6s++EAaxcGjDmHUX
7zLGvxgmGW6WPpdXb3Wq+IOUMBsDFQAAAQIDBAUGBwgJCgsMDQ4PEBESEwICAVQ=
-----END X9.42 DH PARAMETERS-----
PEM
  cat >DHX-seed.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MIIB1wIBADCCAbgGByqGSM4+AgEwggGrAoGBANp9K6bytyGcuZWxg/zK/3LGN9Sa
DtuVrEGHRLkYtaHeuhlQsLJs1j64v/UPALoxXkxLBTipLre5zukdMzhtj2DxpSNq
pxwx1eiKgicFB2T1W7Zsry5CdDdP6lI+Npx0njjRT+u10UZOYPR4DmaYlsJZyxsc
Lqd/0PYTu/MNQJr9AoGBAJW0+amhNlx8vCSSrZOI1Bz/pF0y624VZCUA/rBiNQlY
l2/CBGPo/kiw+znK9fQYE0sPwwAG3iWrsaDpgD1sMtX4vdwu8qeGd2GPUO41855C
dN7SZKUPIaK4unI4LUXHDIZNJ/eDBsMZjeiIMpjDjRy4Wu7cSFpQlww847UdDrHj
AhUAj4QrCN94Kofw3Mp0Ehqw0RGgQtMCbQGFu+WZDM3tgd3nQ56VIVUkBZhdf4/D
382kZFvmsh6sAoNud/J6TxZFl+odLnMTxFFNHfjxBXaOPAm4Dg/kKrmpqHMQDW3P
fT9vk1YUHVrqz74QBrFwaMOYdRfvMsa/GCYZbpY+l1dvdar4g5QwGwMVAAABAgME
BQYHCAkKCwwNDg8QERITAgIBVAQWAhR5/eLjBrhh1DQJAUYiHzuul4FYOA==
-----END PRIVATE KEY-----
PEM
  cat >DH-explicit.params.pem <<'PEM'
-----BEGIN DH PARAMETERS-----
MEkCQQDU6uThmzF+mjD5Sk3hM3ZEnbmwdRuLhQSetNYxWptdm4wnMkjsEVyI661F
ysX7UTAJ055sjiX5YmoJQdKRHyRfAgECAgF9
-----END DH PARAMETERS-----
PEM
  cat >DH-explicit.pem <<'PEM'
-----BEGIN PRIVATE KEY-----
MHoCAQAwVwYJKoZIhvcNAQMBMEoCQQDU6uThmzF+mjD5Sk3hM3ZEnbmwdRuLhQSe
tNYxWptdm4wnMkjsEVyI661FysX7UTAJ055sjiX5YmoJQdKRHyRfAgECAgIAyAQc
AhoAn49odsMSA+byTItp8ar3mFqJycwZqhB32g==
-----END PRIVATE KEY-----
PEM
  for set in DH DH-peer DH-short DH-privlen DHX DHX-peer DHX-5114 DHX-5114-peer DHX-explicit \
    DHX-explicit-peer DHX-seed DH-explicit; do
    "$oracle" pkey -in "$set.pem" -pubout -out "$set.pub"
  done
  for set in DH DHX; do
    "$oracle" pkey -in "$set.pem" -outform DER -out "$set.der"
    "$oracle" pkey -in "$set.pem" -pubout -outform DER -out "$set.pub.der"
    "$oracle" genpkey -genparam -algorithm "$set" -pkeyopt group:ffdhe2048 -out "$set.params.pem"
  done
  unhex 3046022100fa235e8a5670ec410c0c6535102bce92c5d90e3cb3dc32bef5654cf93c70d239022100d8bacf9640c6948db2457124af6e4a1fe7dc3d611376579c13e469109a951b44 P-256.sig
  head -n 3 ML-DSA-44.pem >truncated.pem
  printf 'not a key\n' >garbage.pem
  key_command_fixtures
  cd - >/dev/null
}

# key_command_fixtures: the files the pkcs8, rsa, ec, ecparam, and pkeyparam
# cases read, made in the current folder (keys/) from its keys.
# - <key>.trad.<cipher>.pem: P-256's SEC 1 key and RSA's PKCS#1 key under
#   the traditional PEM encryption (Proc-Type and DEK-Info) with the
#   passphrase `secret` and the IV 10 11 12 ..., built with the oracle's enc:
#   the key is EVP_BytesToKey over MD5 with the IV's first 8 bytes as salt.
# - P-256.trad.badpad.pem, .pad1.pem, .short.pem, .badiv.pem, .bogus.pem,
#   .noproc.pem, .lower.pem, .plain.pem: AES-128-CBC files with one defect
#   each: padding that does not check, a valid 1-byte padding after bytes
#   the key does not hold, a ciphertext that is not whole blocks, an IV of
#   the wrong length, a cipher the oracle does not know, a DEK-Info with no
#   Proc-Type, the IV in lowercase hex, and a Proc-Type that is not ENCRYPTED.
# - <curve>.ecparams.pem and P-256.ecparams.der: named-curve EC parameters, and
#   P-256.explicit.pem, P-256.explicit-noseed.pem and secp256k1.ecparams.pem:
#   parameters oxi-ssl does not take (ADR 0012).
# - RSA.msblob, RSA.pub.msblob, RSA.pvk: the RSA key in Microsoft's
#   PRIVATEKEYBLOB and PUBLICKEYBLOB, and as an unencrypted PVK file;
#   RSA.trail.msblob and RSA.trail.pvk, the first and the last with three
#   bytes after them, which both read; RSA.salt16.pvk, the PVK file with a
#   salt length of 16 and no salt, which neither reads.
# - RSA.sha256.trail.sig, ED25519.trail.sig, ML-DSA-44.trail.sig and
#   P-256.msg.trail.sig: those signatures with bytes after them, of which
#   dgst reads only as many as the key's longest signature.
# - P-256.p8-3des.pem, RSA.p8-2des.pem, P-256.p8-scrypt.pem,
#   ED25519.p8-sha512.pem, P-256.p8-md5des.pem: encrypted PKCS#8 under
#   PBE-SHA1-3DES, PBE-SHA1-2DES (1,000 iterations), scrypt (N 1024),
#   PBES2 with ARIA-192-CBC, HMAC-SHA-512 and an 8-byte salt, and the legacy
#   provider's PBE-MD5-DES, each under `secret`, kept as made once;
#   ED25519, P-256 and RSA under scrypt in PBES2 with AES-256-CBC at the
#   32 MiB the oracle allows, N 4, r 32768, p 2 (<key>.scrypt-at.pem), and
#   128 bytes over it, N 2, r 52429, p 1 (<key>.scrypt-over.pem), each under
#   `secret`, written once by oxi-ssl, kept as written;
#   ED25519.p8-ecb-noparams.pem, PBES2 over AES-128-ECB under `secret`
#   with the encryptionScheme's empty OCTET STRING taken out by hand,
#   which both oracles read as no IV; and ED25519 under PBES2 with
#   AES-256-CFB8, which the oracle writes as AES-256-CFB
#   (ED25519.p8-cfb8.pem), CAMELLIA-192-CTR (ED25519.p8-ctr.pem),
#   ARIA-128-OFB (ED25519.p8-ofb.pem), and AES-128-WRAP (ED25519.p8-kw.pem),
#   and P-256 under AES-256-WRAP-PAD (P-256.p8-kwp.pem), each under
#   `secret`, kept as made once.
key_command_fixtures() {
  local cipher iv key set
  for cipher in aes-128-cbc aes-192-cbc aes-256-cbc aes-128-ctr aes-192-ofb aes-256-cfb \
    aes-128-cfb8 aes-256-cfb1 aria-128-cbc aria-192-ctr aria-256-ofb aria-128-cfb \
    aria-192-cfb8 aria-256-cfb1 camellia-128-cbc camellia-192-ctr camellia-256-ofb \
    camellia-128-cfb camellia-192-cfb8 camellia-256-cfb1 des-ede3-cbc des-ede3-cfb \
    des-ede3-ofb des-ede3-cfb8 des-ede3-cfb1 des-ede-cbc des-ede-cfb des-ede-ofb chacha20; do
    trad_encrypt P-256.sec1.der EC "$cipher" "P-256.trad.$cipher.pem"
  done
  for cipher in aes-256-cbc des-ede3-cbc; do
    trad_encrypt RSA.trad.der RSA "$cipher" "RSA.trad.$cipher.pem"
  done
  # The defects: each file is AES-128-CBC under `secret` with the IV 10 11 ...
  iv=$(hexseq 16 16 | tr a-f A-F)
  key=$("$oracle" enc -aes-128-cbc -P -md md5 -S "${iv:0:16}" -pass pass:secret 2>/dev/null |
    sed -n 's/^key=//p')
  { cat P-256.sec1.der; printf '\021\021\021\021\021\021\021'; } |
    "$oracle" enc -aes-128-cbc -nopad -K "$key" -iv "$iv" -out trad.bin
  trad_pem EC "AES-128-CBC,$iv" trad.bin P-256.trad.badpad.pem
  { cat P-256.sec1.der; printf '\000\000\000\000\000\000\001'; } |
    "$oracle" enc -aes-128-cbc -nopad -K "$key" -iv "$iv" -out trad.bin
  trad_pem EC "AES-128-CBC,$iv" trad.bin P-256.trad.pad1.pem
  "$oracle" enc -aes-128-cbc -K "$key" -iv "$iv" -in P-256.sec1.der -out trad.bin
  head -c 120 trad.bin >trad.short
  trad_pem EC "AES-128-CBC,$iv" trad.short P-256.trad.short.pem
  trad_pem EC "AES-128-CBC,${iv:0:30}" trad.bin P-256.trad.badiv.pem
  trad_pem EC "BOGUS-128-CBC,$iv" trad.bin P-256.trad.bogus.pem
  trad_pem EC "AES-128-CBC,$(printf %s "$iv" | tr A-F a-f)" trad.bin P-256.trad.lower.pem
  { printf -- '-----BEGIN EC PRIVATE KEY-----\nDEK-Info: AES-128-CBC,%s\n\n' "$iv"
    "$oracle" base64 -in trad.bin
    printf -- '-----END EC PRIVATE KEY-----\n'; } >P-256.trad.noproc.pem
  { printf -- '-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,MIC-ONLY\nDEK-Info: AES-128-CBC,%s\n\n' "$iv"
    "$oracle" base64 -in trad.bin
    printf -- '-----END EC PRIVATE KEY-----\n'; } >P-256.trad.plain.pem
  rm -f trad.bin trad.short
  for set in P-256 P-384 P-521; do
    "$oracle" ecparam -name "$set" -out "$set.ecparams.pem"
  done
  "$oracle" ecparam -name P-256 -outform DER -out P-256.ecparams.der
  "$oracle" ecparam -name P-256 -param_enc explicit -out P-256.explicit.pem
  "$oracle" ecparam -name P-256 -param_enc explicit -no_seed -out P-256.explicit-noseed.pem
  "$oracle" ecparam -name secp256k1 -out secp256k1.ecparams.pem
  "$oracle" rsa -in RSA.pem -outform MSBLOB -out RSA.msblob 2>/dev/null
  "$oracle" rsa -in RSA.pem -pubout -outform MSBLOB -out RSA.pub.msblob 2>/dev/null
  "$oracle" rsa -in RSA.pem -outform PVK -pvk-none -out RSA.pvk 2>/dev/null
  { cat RSA.msblob; printf '\000\001\002'; } >RSA.trail.msblob
  { cat RSA.pvk; printf '\000\001\002'; } >RSA.trail.pvk
  { cat RSA.sha256.sig; printf 'xyz'; } >RSA.sha256.trail.sig
  { cat ED25519.sig; printf '\000'; } >ED25519.trail.sig
  { cat ML-DSA-44.sig; printf 'xyz'; } >ML-DSA-44.trail.sig
  { cat P-256.msg.sig; printf '\000'; } >P-256.msg.trail.sig
  { head -c 16 RSA.pvk; printf '\020\000\000\000'; tail -c +21 RSA.pvk; } >RSA.salt16.pvk
  cat >P-256.p8-3des.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGxMBwGCiqGSIb3DQEMAQMwDgQIlgGlKNSnzCUCAggABIGQvkH15B0UeFg0Db5w
QaXZYDgUok1dsg7Dn2pmp0mQFYae+oca/I/UmcJiDXTYxfAkgBmn5LbVibumGB5C
uuS0adrc97EOy87i3autGdJqmIcI3azXs8fhQMpYHj7VAVLz8TaMPmu6K4uUicWZ
9oBMpO7aJGWpGN6+wVlB9t4xUfb9huCiWWcO6tHpncRZHIT4
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >RSA.p8-2des.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIE6jAcBgoqhkiG9w0BDAEEMA4ECD6R6jbQVg9OAgID6ASCBMi8dPEcJOtaBoOt
vOZqv3bhAFx/0FhKOicH65H8AhBZW3ALRVN3cq0aeyZtC+pIrRrpine4+crhB2u/
vb43HV9bMTGj+Kcr+RI6IWqs0P/IyQyD6Jzro1X47kkXq2w0FxIFN6fq9I2dZzo/
uPwezIxZMOZZ0dHlkevxXHQ6tsWGKmDKvIPgyM/jpxn9FJbmH1OkjEG/McLD7pcb
xw+UiGI1aEWimQLg6SqFeeAyKsGZlG3jOlXtbCLo3dcvgiEZgJ/QSjet20nKmAIc
U4QUt6R563bbUHYTk7lBpWPoGpKLPT8tL/mTG/0A7U9Hx0dLL2c5rua5dABmxFfG
FYahwJH1ihfCmT6jF7NFZGp5GU1r9wAIY4etrcRxTGaJuFbOvEiENdKv55y8E53r
FsYbgH4b1YDxnYpRfpgOgAezo00prrZ5jNPwaPrBi5xruu/KJMfcVerpct9m9bX6
Nd8vN27c6ckVWOeqQPle8vVd5Sd5x89gIdsDxunzWp1+o0rcXrJ9VlLNQsO+FZO7
RSCdwkI/ewHSabnC+8Ndjh+Ddtv/z4NJw5w2O2pSUINVlqMHO9g3pE6VHZCu4Qpj
sQ7vh65/Ysa4YfcsoPsBiZZetHTolqYxelJ+qZvExGqeAe+4dww1Xuo7BYRBdaL3
UGImgC+YMPsS1MDhY4I73XnZ8z/54iByV6WgpH1yRo9eErp2r/r3LliHyhD5/cwj
eD2LfFNo4naWMHkvpV9DsfXueDlhr4DcZgahx4NgxBh+x+Ru7ByWtwQkon2pFJgm
qsL5QPMPbVrvBr9dWQ2xWG9g5Z3kD3UECvWRKPNWptHPQZ3CrvyeRp0Qo9HIj4EF
f6V+Go70zTUnmeXcHUMXqaN2gGNt0fuGrwh3nQtje1iw6X6RoBp2XtR+dgOyqnTa
FkTZwP3DfsPaYv9mlKax2BUD7vplSEHp9HY/1iOYph2lXvnnL75DVmsSv5sqW/wx
yQ2PM2gSYa4tQ7yRIMs9QBz3O7ltNW1Vnkd90kUAznJ9Mdj5HH30VC+DXEGPifzD
wEmun085NYCVvu8QtXQK4HcqCff+N6w5FqYyUYDLNjAKqFOSFQeeXyY7Lv9UvXh0
BF6Dn0NG4sjcq2bQ3ddfT6fYoRR6NMxdI9VQ0jFJCH+r8Lsy66JnzVovTQpZ0Q7b
XdBSHPDlTufbQ2PIQLMo4+L0VAyv1lDrDHV6uhz4uIsomZGOXmK0OoGpm6aKUgmy
yRkMtBHAO8DBY/FjktQlKgcBVWkUQbJNuu8kRYmCrq5Cs38uMA4F4wna6MsiABGg
vShHf0GgJa7z9HKYCspK0ZAf5OKdAfDg7glh1uIBW9P7RVfbtjQvDlcS/ghw+D+w
XWHvW0+uR2Bq1s+jzjUKOmd8VGThniUroyunhW58FWKgS4o+HhPv4r5bnZkIih+5
cBt4Kn+cuRUJTywoKACtdxOTanBPmPe+bj2vF75p9GgF6e7sHlscN9erHGo0WrZu
TZOIqJAVxcsCIkohZupA+cdhAdpbE5dKFTwMXrMaMRfx4A+UiQ5BbYdEiSlN18dv
FxpUYD9uVwctOUgW3YxIkqywP+y1GkvsCgvO4pTsuNo5oo+rW2aYrJa8YKDzjqls
8+qlLZ8iDfH3k8zC5es=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >P-256.p8-scrypt.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBDo3KwpAkosTJARxpRp
tUwRAgIEAAIBCAIBATAdBglghkgBZQMEASoEEEGPVtjy79QN4sR3SJgYP4UEgZA+
/nRWlOrOqyE0SPxLvBY3K4UBJyOl1qq1srnhZle7flbA76gfeqNm5Ce9N6QaTCVH
9MvYf4/M+qQAfD5F5QjZO9REdtZ7XdHfBIXTdgHfA5EkBpAdP9NzjGWrUCmRF3F6
UidHGJmOBr9qQ8NLy8FQJVQ+FSuo0XK75L7WWvkJ7YE5VkPL30aAu4RibhDv/dY=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.scrypt-at.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBDBN5ujCdth28z/enWU
My0gAgEEAgMAgAACAQIwHQYJYIZIAWUDBAEqBBDM3Sgvcj8DHDAIV91mzIo8BEDX
jbSQ6N+dYK8suNt6evWkOXIKbuhbn57kzyl62SCs/2Q9ukceix+8M2+rhvnkEwJf
uSBe2iDtz/jPmRjPn843
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.scrypt-over.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBAhCnzFXdYTwjxj7sw5
t9VgAgECAgMAzM0CAQEwHQYJYIZIAWUDBAEqBBAQcPb9GliAcn0uIO09yUvLBEDZ
csiRZt6ZT4OrKc2I2Sl4V7JDOmCrb9vvq00/c0UGi+T9Om+24b6+kv99ZWN/F9fD
yE6Zd/QWk8qIwymWu4+v
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >P-256.scrypt-at.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHtMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBAZ+6ej2axGSoKOR+iv
QES1AgEEAgMAgAACAQIwHQYJYIZIAWUDBAEqBBC4D9su6NuMvSb68biZvQ9OBIGQ
w8fot8dRR2Xorlbv39fV7D67ugadnFpH2KswVdWhEnaF/jZw4/Ln65vy9ho4d/6z
39CioaHQ3fdqUrD+zxGQG+NeLvdqhdVvSB+Ohm8CKXSL6Ou/A4H5tYNKdX9DlKjv
nxiLef0qSdlToPMtsoyrfn1IfnhoL+XZi4/MxWONmj4302jZ5D9fRV6OJWoytFqZ
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >P-256.scrypt-over.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHtMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBD9IqSxxK6JzcAaKDit
lI7+AgECAgMAzM0CAQEwHQYJYIZIAWUDBAEqBBD025ugAPjQCqWmr2I4ZexhBIGQ
eZGkhDYPeJof+tkNYVRP+0sq70Z57nmyTXSKTbwcsJGyZQ6adTvDaKfAPwGEs+HA
hjIZb8XRkM+VGPKQeG8MSWBB+WcN+mxxpZFoPUhd95r3xnjXbDhZS9vnBxki6Yjv
tCIcN0772yK68L4Ur6c6XKDyOVi1Agzo2NHwxZKqjGuLcJFGehmFUlhTSFG+rfoq
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >RSA.scrypt-at.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFLjBYBgkqhkiG9w0BBQ0wSzAqBgkrBgEEAdpHBAswHQQQ0hqblrk4Z8pq0Z+V
pGzK3QIBBAIDAIAAAgECMB0GCWCGSAFlAwQBKgQQrdIgpWbzKTqwnIwXhHl2fASC
BNAxXQKKvLzlBlJWJe2HkgPzJEyb4o6TMkriiWKJyQPvlSxt4n2YSInAXPXS3oKy
CdHG5aXCLSSDc0SNGlkByaKKMDhg+Vu9wGNbJfWNHxv52KSokPPpPOvSuLFgghXy
RNsI4CZ3aAEBssd/yfOphDGzqnM0azJ/JIaDImBw4j2G1MCg8bzM6mnDG93DtGbS
L+PQHUC/Hb/aem0gT/37C7349WG5nqV63LUWDSutbN5/n/I3/aTv2NsgxSThV0j2
vmvIay1EzGIq7Okb5uKL26n2lDiW6IoGQFWTt3Dfns03icioKPQ6TMTJGYmc6caV
nAewK61ICiHgTIMUfUUaOeFckGFiNxjGWCxoOLNQ0vnE+7S9k1y2ly0+jxfUIwkI
ouEboMWH6h0mz88AYd+CpIXj+HgYe2y2pn9kDueKuU3N1Vqzm2XerHK+nBtoCuqf
834BcBFVJH6Y9plbIsDTlFZwHz2sonM4cHokdub+MU8zadfXRo3cFSxoyzFmLDgI
SsVifpF7Hy/BI7WIvqx6zKBOKIoVgaZ4Llui7bbE2HpctXLhvzHSKZD1XLK/fiTj
jhyfO6IdbosvSZ6UYBN3ZzaE49HxvYkx6uXLO14TWnRWZ16QOgfPJ0pntUoHgRRh
9i3pulu9zsKoInzaEudy0YJncc86Pa5cT3MTnE6YgnKPYJdE/YLOfeMWvZXDmtj1
YhoZC4jS6xxSyPhtN9FQYMg7e/RtBTA8xk9tWMfz5ld/sRC9S3Pnz5JTaIhGFBu1
LEql+m7J3Al7vazPsy0CVxDKxr+t9VzjPWAbmw7CS/MgJatjlqeCjxIo3uj5TDql
HdzE24aH1e1hSio7cXlYpaTJQ0EO41OHy+1DVFKFe/mvuW9KeyfUAgbus87IsEOF
jnT9aW/OhT2wHPbpSHtEPdBlq3wX8rwtiJq6yYDi7OAjHGGjh3wwQ5fiItKmNnu1
Bsq0ztYXjZ4plupQCAUFUMV5UixpFx6ekwSFtF+8oQ+wm3fYPgAtVJKkkCw1pL9M
jU8F9BY+ZJ0IYmcYemFW+Bp7Z/9NZTnedmdeUfYG9+yVeDABpmkhcewAjY1oyN0c
+bltvLSC/64s7OnYdAtR5qQyyS6UfWtAWjAlLWzAKRKJOnhnxvT6EcS7CZ4w+O/m
z2Bt4lZPUNleT+D3x4kVq+dUmSYBR0rUZiDOTWUTRkYQM37/fDY3h8aUhAQM2lrW
cGfz53IDWCZ8vXNx1HWFes0FAMHBhrYtPI028JCv38R9xgO3d0gOJml5DdEbUGLx
rZNlKtUAh/SlNc6jczVhg2o1f5VFaHRUJdrAesHqlAkDYrhrqcUB2YrDWRVi45N5
jhBH9lFbWjjcmjkcIlWv0pfX59OJyA/nmDd6BJwkW8N/ge3J+C9/PBMcyJxl5Tug
DKZzNdcQnb012UY6XDSc4171G9rzKi2elhAowWmL7EGOopG8u3r5Xgq5l9TPfWd/
N2gXWtwW+tJmis0Eye1YaFEcgMbHwONX/hpCN4W3WgWfwFJd5uz1lW+0oZ9CSdeB
ODOUl7YctJpSfAaeIK6w9x75Hgpz28kVhJSVvLVRq0aa2mUiLqoHWX96n/jdNrm4
DHVEp03ecNIk0lG4natfS0Etuz7AVuWgbP5l27MTgcUv/w==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >RSA.scrypt-over.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFLjBYBgkqhkiG9w0BBQ0wSzAqBgkrBgEEAdpHBAswHQQQ6yyFLxwk5EcdMIWc
HOpk2AIBAgIDAMzNAgEBMB0GCWCGSAFlAwQBKgQQQXMtsmCOAQZcW/k+LdhxdgSC
BNCoJ+ADMNmOkzX0c/2ofTpdqguYYPHk03gCgAhA/ZUaVRVfmoaDRpU9OEP4CqMY
P0RHBp15lfkglBySZjwN3lUVoWQYrVzi0AEgRcSI0Tbt0BG7sebApCkZfUaoij0K
brqBYM2UHIfbAwIYu7fGZmte3P4lEM5fzqHtxzaivIhzTd9uaJUwlHAPuc3Nqpxv
qMw/Bw/kPClVZYOG48B6ZGmSO5mukWGy4LXBI/+YdT33aPz9pi/GMdb7/DVRmduJ
0w+uqXOZSVigMeex2D2MBUr6rhciQ4+mC5F417WmXa5QZG6zAH20NKCiPbNKIdyp
eYTkHv/5heB5Lp4krOs5AuzDBtL1LRapGFYKZxBYqpg7fGz/1dk4ctsAAFwQBQ6R
AH2rqQhU250j/LSbRTQpYYSd1MtLTg3d9QGS3EVvsYSHskh5I/lhgGRhN87I3CW+
eRBvlHL27CG7xEwnUlOsSQfAyCxEHFTKCdERRbpRfmhc8S6k3HE1xzW2vCAckQ0q
5UznugRb3S5pZrLq9QjAWoyZfhRNk/bZjjxJ2L+F9D7kx1QdYmiod+X0hzFxzLh4
cTE6iOiVyOXnIAMVfBQzy2uMW9NLspxNnZ+aqY7XMrLwOcJZsG7x/T9OnDgwYuwK
IzpLu5UYDRwsZZxYW3q05XZ9wdxFe29KmbcDJlYCbdV7FfLp69hyPRdY2O+ri7pg
L93NhcmTTe2CgVh50QwiGZoANb0Lhgextt6BhJterIngl5xFDxQANDJZt7btZ6Pi
Jrx0sEsjfY43atRlpsvJ+A+tDiiXqZN6lBrzZ/C3c18OVIx0kVgEXW80Z+W91F/w
rVoDGvoM3oGxb5RwpfoZKyAGNdmx7bzOlNtjU86kjRAcmrEl+NU7dkcVCXZJrdgJ
Ymbi9WDb+7tlvF5T1Orz5/6FDCuCRT4DHUkAQLxYUwn0MwxUKCVkS5467yZNc7nD
YX2WHdAG9ljS2JpLUQ5JC+u6lHy4YsxfR9TijY88t6d6q8SSxJ+PTWGn+dNO/jEs
WTzjwlJrE2kuDXL1AqebXdDkOVpMqlGX9QFgCP38yCuyMCgQqx7ENILMeZeeNtly
iV4t9xUOYbch0stMhpTLLD4oFWIK+aXHE0Gy0IKIJb0mqdfTddGFS2ZVLaIgl6ic
L8W923mgAbh9QYV7BOkMzqRZQ8kwlM3++x0kaZi0dSSZrggJndlA1FhHq3MspXsQ
q3pWOsLOXEg6d1UFSJVoPk9JUWWCWOJjaJTdbIVjzoMfx2Ol8lUc272Mkj/N7cgL
CQoCuthQVtjUySu/p2ciDCJSpCQ+PajEuOw0y1i2J8fWcP1oY8un1VWhVHz/fHdJ
oOHV0OPkFC7oktJTtNGFVUX9GwecvpOu7i/MtT+KWJcj4eIn9tC48BNqALw53oTi
W/HjDboRM3x6aa+pB+t+XcTKLCBWU28RL2Wf0Di9ss0p5u00s3W46oDQfzddZtQT
cFgD2luPJJtj+xzata44nDHbFxUFAYArBwwMjsdr848zL3acQvdU6SosC96tt11J
HIrskQEgZIXeMHK4WvpTzllr+Y7SXxc1Mq37By5xKza0zQOGb/TeHfnwIO6s03sM
4Xxvla9Zh2zxZ7XwSAQYFZDoErHwAnTJNmfH1tQM+aUv2g==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-sha512.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAiHoP2G3+5/GQICA+gw
DAYIKoZIhvcNAgsFADAdBgkqgxqMmm4BAQcEELbI50zmaUlcde8xVvQ5HbsEQO+w
tnnAcAfWJDttSERt/MrxdkeUAwFGQhWI7i3TSAsDmA6nDSS0DlH092C2SAA0+x+S
GXTUOl6/HaMV3GdeTXk=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >P-256.p8-md5des.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGwMBsGCSqGSIb3DQEFAzAOBAh9OXNtud5/mwICCAAEgZAoaDd/QuTktpoBtn7O
tNoWvBDTGaU4rOmXu39hZFF+B8AoGjYwqjpk5c7g9QSD6EwnTopT0qzvbHLq3bcX
5EWIBLAU3OY972AQeqLZMyqdJukunOdCB/MHsxmq/vmvTNb1mV06R+igM+TbbSE2
Stg4jQoVtiN35bulChIA0TKubthvf9TIlyS/j5hNxeGuzoA=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-ecb-noparams.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGRME0GCSqGSIb3DQEFDTBAMDEGCSqGSIb3DQEFDDAkBBAyxmo2cXdebV9wF3Cs
MT2lAgIIADAMBggqhkiG9w0CCQUAMAsGCWCGSAFlAwQBAQRAXfAJBUN+4E19anCX
GONfSEqladXeBE2uWVsMzTJ+ww8V86SrB0qmg81+kcV1ngiTP5k6HCOGqOVV25gl
ycfRyQ==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-cfb8.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGTMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBg8UPvQbiEOoeTT3a7
dVOYAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBLAQQ5ggZrVgfFFVOGURQ
YdXEaQQw/b3VCKxdnsxVjM5Y7ZDxx8j6BEsqnk0GLdr7bYbAIadXTte+5BoYGZnS
vHcntuM7
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-ctr.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGSMF4GCSqGSIb3DQEFDTBRMDEGCSqGSIb3DQEFDDAkBBC+1mLilFSBV3g4cfx+
wNeqAgIIADAMBggqhkiG9w0CCQUAMBwGCAOiMQUDAQkdBBAWozBo7PQW5JwTDBK6
6sFYBDBYUu9b22a493is2bqi1wGBPjRQ8j49ZKaF1RX7ah7WlO9iqDbPrdVlWxY5
96FZX7o=
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-ofb.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGTMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBhcO382TmZDKpFIFZA
8v9zAgIIADAMBggqhkiG9w0CCQUAMB0GCSqDGoyabgEBBAQQPyuZiMgkYIhIJYNj
dvMj9AQwHLpjWGXztK2ZBD/lBzw0Qh6sYAlvLEAslPtCabiyqZjd9NS+f3g1KcrH
qIYP4JQi
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >ED25519.p8-kw.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGNMFEGCSqGSIb3DQEFDTBEMDEGCSqGSIb3DQEFDDAkBBBrBy/C3Wn4Id+l1ovx
Pj6dAgIIADAMBggqhkiG9w0CCQUAMA8GCWCGSAFlAwQBBT+AAAAEOIjYOUw2FhKA
B+w99/yQpWoG9KrPL9XzE+zNqKJcq2qszAiHxfxzdIw9yMQCfkVHId9ztDi6l6vM
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cat >P-256.p8-kwp.pem <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHuMFEGCSqGSIb3DQEFDTBEMDEGCSqGSIb3DQEFDDAkBBBKMrIuru51PrfcZPu6
cNpuAgIIADAMBggqhkiG9w0CCQUAMA8GCWCGSAFlAwQBMD+AAAAEgZgKPnzdIF3P
5+9LNHw0JSgBAHUOrw7yYdIdjIgjjYqu0XhU/nXc2jVz0o+Jf9DOfxLJjxAl6fxJ
5tQYMgGjcwpm5RcgA0LztwKGBVm3y5Hc6eVROjep2N3tUSt8Qe4dJ6efhlO63K7b
PrXaDgcbEqQHePsHgbyOy64muYlaxkHco/QiXrL+9srxCBREII17klTTi+isWfze
JA==
-----END ENCRYPTED PRIVATE KEY-----
PEM
}

# trad_encrypt DER TYPE CIPHER FILE: DER, the key of TYPE (EC or RSA), under
# the traditional PEM encryption with CIPHER, the passphrase `secret` and the
# IV 10 11 12 ... of the cipher's IV length.
trad_encrypt() {
  local der=$1 type=$2 cipher=$3 out=$4 len iv key name
  case $cipher in des-*) len=8 ;; *) len=16 ;; esac
  iv=$(hexseq "$len" 16 | tr a-f A-F)
  key=$("$oracle" enc "-$cipher" -P -md md5 -S "${iv:0:16}" -pass pass:secret 2>/dev/null |
    sed -n 's/^key=//p')
  "$oracle" enc "-$cipher" -K "$key" -iv "$iv" -in "$der" -out trad.bin
  case $cipher in chacha20) name=ChaCha20 ;; *) name=$(printf %s "$cipher" | tr a-z A-Z) ;; esac
  trad_pem "$type" "$name,$iv" trad.bin "$out"
  rm -f trad.bin
}

# trad_pem TYPE DEK-INFO CIPHERTEXT FILE: the PEM block of an encrypted
# TYPE PRIVATE KEY with those headers.
trad_pem() {
  { printf -- '-----BEGIN %s PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: %s\n\n' "$1" "$2"
    "$oracle" base64 -in "$3"
    printf -- '-----END %s PRIVATE KEY-----\n' "$1"; } >"$4"
}

# ber_fixtures: the BER key files in the current folder. Each is built from
# DER pieces: ed is the Ed25519 AlgorithmIdentifier, key the privateKey
# contents, and pub the public key as BIT STRING contents.
ber_fixtures() {
  local ed=300506032b6570 seed key pub
  seed=$(printf '07%.0s' {1..32})
  key="0420$seed"
  pub=00ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
  # c18: the PrivateKeyInfo length in two octets.
  unhex "30812e020100${ed}0422$key" ber-c18.der
  # c19: the PrivateKeyInfo length indefinite.
  unhex "3080020100${ed}0422${key}0000" ber-c19.der
  # c17: privateKey as a constructed OCTET STRING of one segment.
  unhex "3030020100${ed}24240422$key" ber-c17.der
  # c14: a version 2 key with its public key as a constructed [1].
  unhex "3053020101${ed}0422${key}a1230321$pub" ber-c14.der
  # c24: a SubjectPublicKeyInfo with its BIT STRING constructed.
  unhex "302c${ed}23230321$pub" ber-c24.der
  # c25: a SubjectPublicKeyInfo with its length in two octets.
  unhex "30812a${ed}0321$pub" ber-c25.der
  {
    echo "-----BEGIN PRIVATE KEY-----"
    "$oracle" base64 -in ber-c19.der
    echo "-----END PRIVATE KEY-----"
  } >ber-c19.pem
  "$oracle" pkeyutl -sign -inkey ber-c18.der -in msg.txt -out ber.sig
}

# enc_fixtures DIR: the files the enc cases read, made by the oracle.
# - text.txt (three lines), 16.bin (00 01 ... 0f), 17.bin, bytes.bin (every
#   byte value four times), big.bin (100,000 bytes of an AES-128-CTR
#   keystream under the zero key and IV), and empty.bin.
# - For each cipher: <cipher>.legacy and <cipher>.pbkdf2, text.txt
#   encrypted under the passphrase `secret` with the salt 01 02 ... 08 by
#   the legacy derivation and by PBKDF2, each after `Salted__` and the salt
#   as encrypting with a random salt writes them; <cipher>.raw, text.txt
#   encrypted under the key 00 01 ... and the IV a0 a1 ... given in hex;
#   and <cipher>.legacy.b64, the first in base64.
# - aes-128-cbc.big.b64 and .big.b64A: big.bin under the passphrase in
#   base64, broken into lines and on one line; aes-128-cbc.badpad, a block
#   whose padding is wrong under the key and IV; aes-128-cbc.short, 15
#   bytes; nomagic.bin, 16 bytes that do not start with `Salted__`.
# - kw8184.b64 and kw8176.b64: the first 8,184 and 8,176 bytes of big.bin
#   wrapped under id-aes128-wrap and the key 00 01 ... 0f, in base64, the
#   second without padding, for the key wraps' unstreamable reads;
#   kw8176-dash.b64, the second, a `-` that ends the base64, and 3,000
#   bytes after it.
enc_fixtures() {
  local dir=$1 cipher key iv salt=0102030405060708 len
  mkdir -p "$dir"
  cd "$dir"
  printf 'first line\nsecond line\nthe third and last line\n' >text.txt
  unhex "$(hexseq 16)" 16.bin
  unhex "$(hexseq 17)" 17.bin
  unhex "$(hexseq 256)$(hexseq 256)$(hexseq 256)$(hexseq 256)" bytes.bin
  : >empty.bin
  head -c 100000 /dev/zero | "$oracle" enc -aes-128-ctr -K 00000000000000000000000000000000 \
    -iv 00000000000000000000000000000000 -out big.bin
  for cipher in aes-128-cbc aes-192-cbc aes-256-cbc aes-128-ecb aes-192-ecb aes-256-ecb \
    aes-128-ctr aes-192-ctr aes-256-ctr chacha20; do
    case $cipher in
      aes-128-*) len=16 ;;
      aes-192-*) len=24 ;;
      *) len=32 ;;
    esac
    key=$(hexseq "$len")
    iv=$(hexseq 16 160)
    { printf 'Salted__'; unhex $salt /dev/stdout; "$oracle" enc "-$cipher" -k secret -S $salt -in text.txt 2>/dev/null; } >"$cipher.legacy"
    { printf 'Salted__'; unhex $salt /dev/stdout; "$oracle" enc "-$cipher" -k secret -S $salt -pbkdf2 -in text.txt; } >"$cipher.pbkdf2"
    case $cipher in
      *-ecb) "$oracle" enc "-$cipher" -K "$key" -in text.txt -out "$cipher.raw" ;;
      *) "$oracle" enc "-$cipher" -K "$key" -iv "$iv" -in text.txt -out "$cipher.raw" ;;
    esac
    "$oracle" enc -a -in "$cipher.legacy" -out "$cipher.legacy.b64"
  done
  { printf 'Salted__'; unhex $salt /dev/stdout; "$oracle" enc -aes-128-cbc -k secret -S $salt -in big.bin 2>/dev/null; } >aes-128-cbc.big
  "$oracle" enc -a -in aes-128-cbc.big -out aes-128-cbc.big.b64
  "$oracle" enc -a -A -in aes-128-cbc.big -out aes-128-cbc.big.b64A
  "$oracle" enc -aes-128-ecb -K "$(hexseq 16)" -nopad -in 16.bin -out aes-128-cbc.badpad
  head -c 8184 big.bin >kw8184.key
  "$oracle" enc -id-aes128-wrap -K "$(hexseq 16)" -in kw8184.key -out kw8184.wrap
  "$oracle" enc -a -in kw8184.wrap -out kw8184.b64
  rm kw8184.key kw8184.wrap
  head -c 8176 big.bin >kw8176.key
  "$oracle" enc -id-aes128-wrap -K "$(hexseq 16)" -in kw8176.key -out kw8176.wrap
  "$oracle" enc -a -in kw8176.wrap -out kw8176.b64
  rm kw8176.key kw8176.wrap
  { cat kw8176.b64; printf -- '-\n'; head -c 3000 /dev/zero | tr '\0' j; } >kw8176-dash.b64
  head -c 15 aes-128-cbc.raw >aes-128-cbc.short
  cp 16.bin nomagic.bin
  cd - >/dev/null
}

# verify_fixtures DIR: the files the verify cases read. Every key comes from
# fixed bytes and every certificate from fixed fields and a deterministic
# signature, so recording again makes the same files.
# - root, int, leaf: an Ed25519 chain valid 2026-01-01 to 2036-01-01, the
#   leaf with the DNS name leaf.example; *-old valid 2020 to 2021, *-new
#   2030 to 2036. The variants of one role share its key.
# - int-noca (CA:FALSE), int-noku (keyUsage digitalSignature only), int-pl0
#   (pathlen 0) with int2 and leaf2 under it, int-nc (permitted DNS
#   allowed.example) with leaf-nc, int-anypol (anyPolicy).
# - leaf-crit and leaf-crit-old (an unknown critical extension),
#   leaf-client (extendedKeyUsage clientAuth), leaf-pol and leaf-pol2
#   (policies 1.2.3.4.5, and 1.2.3.4.6), leaf-q (critical policies with a
#   CPS and a user notice), leaf-uq (a user notice with one number and a
#   BMPString text, and a qualifier of an unknown type), leaf-named-policy
#   (a policy OpenSSL has a name for), leaf-ids (an email address and an IP address
#   too), leaf-names (a subject with multi-valued RDNs, UTF-8, and RFC 2253
#   specials), leaf-weak (an RSA-1024 key, kept as made once).
# - leaf-badsig: a leaf signed by another key under int's name, with no
#   authority key identifier; self: a self-signed end-entity certificate.
# - chain.pem (int, then root), pl0.pem (int-pl0, then int2), the DER forms
#   root.der, int.der and leaf.der, keyleaf.pem (leaf's key, then leaf),
#   pubkey.pem (leaf's public key, no certificate),
#   two.pem (leaf, then leaf-old), root-trust.pem and root-reject.pem (root
#   trusted for and rejected for serverAuth), capath/ (root under its
#   subject hash), garbage.pem and empty.pem.
# - xp/: chains of the x509-path fixtures (scripts/x509-path-fixtures.sh)
#   as the 4.1.1 folder holds them: every post-quantum family, Ed448,
#   ECDSA, RSA, mixed, five that fail, a policy mapping, and a root
#   without keyCertSign.
# - crl/: revocation fixtures of scripts/x509-crl-fixtures.sh as the 4.1.1
#   folder holds them (a revoked leaf and intermediate, CRL dates and
#   -no_check_time, a CRL issuer without cRLSign, a critical CRL
#   extension, a delta CRL, CRLs by reason, an indirect CRL, CRLs in
#   -CAfile and -CApath, ML-DSA and SLH-DSA CRLs), and crl/int.crl.der,
#   the leaf-revoked case's int.crl.pem in DER, and crl/root-and-crl.pem,
#   its root and that CRL in one file.
# - limbo/<case>/: x509-limbo chains from the vectors (trusted.pem,
#   untrusted.pem when the case has intermediates, peer.pem).
verify_fixtures() {
  local dir=$1 vectors=crates/oxi-ssl-conformance/vectors fixture id seed=16 role
  local NB=20260101000000Z NA=20360101000000Z OB=20200101000000Z OA=20210101000000Z
  local CA='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash'
  local CAI="$CA\nauthorityKeyIdentifier=keyid"
  local EE='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName=DNS:leaf.example'
  local EEN='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:leaf.example'
  mkdir -p "$dir"
  for fixture in chain/ml-dsa-44 chain/ml-dsa-65 chain/ml-dsa-87 chain/slh-dsa-sha2-128f \
    chain/slh-dsa-shake-128f chain/ed448 chain/ecdsa-p384 chain/rsa chain/rsa-pss-padding chain/mixed \
    time/leaf-expired issuer/root-untrusted issuer/wrong-key host/exact-match \
    nc/dns-domain-excluded-int-sub policy/mapping ca/root-ku-no-certsign \
    errors/outer-signature-algorithm-differs; do
    mkdir -p "$dir/xp/$fixture"
    cp "$vectors/oracle/4.1.1/x509-path/$fixture"/*.pem "$dir/xp/$fixture/"
  done
  for fixture in basic/good basic/leaf-revoked basic/int-revoked basic/no-crl basic/remove-from-crl \
    time/expired time/not-yet-valid time/no-check-time issuer/no-crl-sign crit/ignore-critical \
    delta/base-and-delta reasons/all-listed scope/indirect sources/cafile-crl sources/capath \
    sources/crlfile-before-cafile family/ML-DSA-65 family/SLH-DSA-SHAKE-128f; do
    mkdir -p "$dir/crl/$fixture"
    cp -R "$vectors/oracle/4.1.1/x509-crl/revocation/$fixture/." "$dir/crl/$fixture/"
  done
  "$oracle" crl -in "$dir/crl/basic/leaf-revoked/int.crl.pem" -outform DER -out "$dir/crl/int.crl.der"
  cat "$dir/crl/basic/leaf-revoked/trusted.pem" "$dir/crl/basic/leaf-revoked/int.crl.pem" >"$dir/crl/root-and-crl.pem"
  for id in cve::cve-2024-0567 rfc5280::nc::permitted-dns-mismatch rfc5280::nc::excluded-ipv4-match \
    rfc5280::validity::expired-intermediate; do
    limbo_case "$vectors/x509-limbo" "$id" "$dir/limbo/${id//::/-}"
  done
  cd "$dir"
  for role in root int leaf int2 self other; do
    unhex "302e020100300506032b657004220420$(hexseq 32 $seed)" "$role.der"
    "$oracle" pkey -inform DER -in "$role.der" -out "$role.key"
    seed=$((seed + 32))
  done
  rm -- *.der
  cat >weak.key <<'PEM'
-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAMX4Nj0e7g2b9BhS
J4mP1tdy9ZC7eM495TZNl1e4IdBfdtFElK+IYnKPINsc2MyRc9R7o0h5Op7XDRh/
CbRYJ+gOvYsfGy104oIYseVxldiuSEW1+VTqwLsk6cPx9msS1f32xhsuahMRu6xr
NI1xVi9GfXhoYPkBEosHJpQarKr/AgMBAAECgYAME65LYD2peuATM7/RtoKmtg6g
+67M9h2riGQ5J7R4X7qB3assYiePUYfxlfrrz9u/FKPLYgnfcsMLwYQ4CkC03bOn
46SHBJd0WrEwkzE3j2wqN9lnMcoxW2YO1NUU7omSFdYClXgZ1A2B38bykm7lxq6J
lYWHucK9r6xSRO2bsQJBAP7WyNeySJ8zuiMDH+yAMfJnH1FZk1MunPrlDspN1swu
vy/a7A2TVVxCq9NPaj/C6eKbCyGyh3mAndLWfqj7n1UCQQDG3xnrbt7fQd24oBdU
DKN9yTmaDQ5apspvuQHO6mtR5Akn/DCSAOtKMpJgQz3/qg2UyOzS999TawfQrbPH
gJkDAkEAzYCE67PAbml3M97EMqJaJMDV93MFo/GV85kdaTSF/5e+4ydmbbgfAMxe
5YNICezzUKJ4wo7GQsvd+XSxJTHsFQJAaNwiUp13LskQG9Vt94difWSo1q2jr/Da
NOacKXo5dEiE+2xiP9n0Nn9L5y4Nds03tAftt5+zRczdpg6xCLSp+QJAWjrCJPaw
IvUqBWlaSM8/xAi6obiQ5ha3WcO16K3JS8PxA3URSOu0xorEr90XPFqMgG7CVwQP
0+TEgNxHNlsijg==
-----END PRIVATE KEY-----
PEM
  issue root root '/C=US/O=oxi-ssl/CN=root' self - "$CA" $NB $NA
  issue int int '/C=US/O=oxi-ssl/CN=int' root root "$CAI" $NB $NA
  issue leaf leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE" $NB $NA
  issue root-old root '/C=US/O=oxi-ssl/CN=root' self - "$CA" $OB $OA
  issue int-old int '/C=US/O=oxi-ssl/CN=int' root root "$CAI" $OB $OA
  issue leaf-old leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE" $OB $OA
  issue int-new int '/C=US/O=oxi-ssl/CN=int' root root "$CAI" 20300101000000Z $NA
  issue leaf-new leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE" 20300101000000Z $NA
  issue int-noca int '/C=US/O=oxi-ssl/CN=int' root root \
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid' $NB $NA
  issue int-noku int '/C=US/O=oxi-ssl/CN=int' root root \
    'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid' $NB $NA
  issue int-pl0 int '/C=US/O=oxi-ssl/CN=int' root root "$CAI\nbasicConstraints=critical,CA:TRUE,pathlen:0" $NB $NA
  issue int2 int2 '/C=US/O=oxi-ssl/CN=int2' int-pl0 int "$CAI" $NB $NA
  issue leaf2 leaf '/C=US/O=oxi-ssl/CN=leaf' int2 int2 "$EE" $NB $NA
  issue int-nc int '/C=US/O=oxi-ssl/CN=int' root root "$CAI\nnameConstraints=critical,permitted;DNS:allowed.example" $NB $NA
  issue leaf-nc leaf '/C=US/O=oxi-ssl/CN=leaf' int-nc int "$EE" $NB $NA
  issue int-anypol int '/C=US/O=oxi-ssl/CN=int' root root "$CAI\ncertificatePolicies=2.5.29.32.0" $NB $NA
  issue leaf-crit leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\n1.2.3.4=critical,DER:0500" $NB $NA
  issue leaf-crit-old leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\n1.2.3.4=critical,DER:0500" $OB $OA
  issue leaf-client leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\nextendedKeyUsage=clientAuth" $NB $NA
  issue leaf-pol leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\ncertificatePolicies=1.2.3.4.5" $NB $NA
  issue leaf-pol2 leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\ncertificatePolicies=1.2.3.4.5,1.2.3.4.6" $NB $NA
  issue leaf-q leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\ncertificatePolicies=critical,@pol\n[pol]\npolicyIdentifier=1.2.3.4.5\nCPS.1=https://cps.example/a\nuserNotice.1=@notice\n[notice]\nexplicitText=\"Explicit text\"\norganization=\"Org\"\nnoticeNumbers=1,2,3" $NB $NA
  issue leaf-uq leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "$EE\ncertificatePolicies=DER:3035303306042a030405302b301e06082b060105050702023012300a0c034f726730030201071e0400680069300906042a0304090c0178" $NB $NA
  issue leaf-named-policy leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE\ncertificatePolicies=1.3.6.1.4.1.311.21.10" $NB $NA
  issue leaf-ids leaf '/C=US/O=oxi-ssl/CN=leaf' int int "$EE,email:user@leaf.example,IP:10.0.0.1" $NB $NA
  issue leaf-names leaf '/C=DE/O=Zürich, Straße+OU=a\+b/CN=日本 "x" <y>;\\z+serialNumber=42' int int "$EE" $NB $NA
  issue leaf-weak weak '/C=US/O=oxi-ssl/CN=leaf' int int "$EE" $NB $NA
  issue int-evil other '/C=US/O=oxi-ssl/CN=int' self - "$CA" $NB $NA
  issue leaf-badsig leaf '/C=US/O=oxi-ssl/CN=leaf' int-evil other "$EEN" $NB $NA
  issue self self '/C=US/O=oxi-ssl/CN=self' self - "$EEN" $NB $NA
  # -x509_strict: one certificate per check 4.1.1 adds, under int unless
  # it says otherwise (docs/research/cli-verify.md, "-x509_strict").
  local SAN='subjectAltName=DNS:leaf.example' IDS='subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid'
  issue strict-ku-cert-sign leaf '/C=US/O=oxi-ssl/CN=leaf' int int "keyUsage=critical,keyCertSign\n$IDS\n$SAN" $NB $NA
  issue strict-ee-pathlen leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,DER:3003020100\nkeyUsage=critical,digitalSignature\n$IDS\n$SAN" $NB $NA
  issue strict-ca-pathlen int '/C=US/O=oxi-ssl/CN=int' root root "basicConstraints=critical,CA:TRUE,pathlen:1\n$IDS" $NB $NA
  issue strict-ee-cert-sign leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyCertSign\n$IDS\n$SAN" $NB $NA
  issue strict-int-no-name int / root root "$CAI" $NB $NA
  issue strict-no-issuer leaf '/C=US/O=oxi-ssl/CN=leaf' strict-int-no-name int "$EE" $NB $NA
  issue strict-no-subject leaf / int int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n$IDS" $NB $NA
  issue strict-crl-sign-no-subject leaf / int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,cRLSign\n$IDS\n$SAN" $NB $NA
  issue strict-no-akid leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\n$SAN" $NB $NA
  issue strict-ca-no-skid leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nauthorityKeyIdentifier=keyid\n$SAN" $NB $NA
  issue strict-empty-san leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n$IDS\nsubjectAltName=DER:3000" $NB $NA
  issue strict-empty-san-trailing leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n$IDS\nsubjectAltName=DER:30000500" $NB $NA
  issue strict-ca-no-ku leaf '/C=US/O=oxi-ssl/CN=leaf' int int "basicConstraints=critical,CA:TRUE\n$IDS\n$SAN" $NB $NA
  issue strict-akid-serial leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=DER:3003820102\n$SAN" $NB $NA
  # A serial number, or an issuer (CN=zzz), alone that int does not have:
  # both oracles find no issuer (20), with or without -x509_strict.
  issue strict-akid-serial-other leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=DER:3003820103\n$SAN" $NB $NA
  issue strict-akid-issuer-other leaf '/C=US/O=oxi-ssl/CN=leaf' int int \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=DER:3014a112a410300e310c300a06035504030c037a7a7a\n$SAN" $NB $NA
  # Every check at once but the CA marks, in the order 4.1.1 reports them.
  issue strict-many leaf / int int \
    "basicConstraints=critical,CA:TRUE,pathlen:0\nauthorityKeyIdentifier=DER:3000\nsubjectAltName=DER:3000" $NB $NA
  printf 'A message for the -x509_strict cases.\n' >strict-msg.txt
  "$oracle" cms -sign -signer strict-no-akid.pem -inkey leaf.key -in strict-msg.txt -nodetach -noattr \
    -outform PEM -out strict-no-akid.cms
  rm strict-msg.txt
  cat leaf.key leaf.pem >keyleaf.pem
  "$oracle" pkey -in leaf.key -pubout -out pubkey.pem
  rm -- *.key int-evil.pem
  cat int.pem root.pem >chain.pem
  cat int-pl0.pem int2.pem >pl0.pem
  cat leaf.pem leaf-old.pem >two.pem
  for role in root int leaf; do
    "$oracle" x509 -in "$role.pem" -outform DER -out "$role.der"
  done
  "$oracle" x509 -in root.pem -trustout -addtrust serverAuth -out root-trust.pem
  "$oracle" x509 -in root.pem -trustout -addreject serverAuth -out root-reject.pem
  mkdir capath
  cp root.pem "capath/$("$oracle" x509 -in root.pem -noout -subject_hash).0"
  printf 'garbage\n' >garbage.pem
  : >empty.pem
  cd - >/dev/null
}

# x509_fixtures DIR KEYS: the files the x509 cases read, made by the oracle
# from the keys in KEYS. Every certificate is signed by a deterministic key
# over fixed fields, so recording again makes the same files.
# - ca.pem: a self-signed Ed25519 CA (KEYS/ED25519.pem) with a subject key
#   identifier and an alternative name; ca.srl: the serial file that names
#   02 as its last serial number.
# - leaf.csr and leaf.csr.der: a request by ED448.pem with an email address
#   in the subject, a subjectAltName and a keyUsage; mldsa.csr: one by
#   ML-DSA-44.pem signed deterministically; bad.csr.der: leaf.csr.der with
#   its last signature octet changed.
# - mldsa.pem, slhdsa.pem, p256.pem, rsa.pem: self-signed certificates of
#   those families with every common extension, for the text form.
# - ext.cnf: extension sections, one per kind; inc/: files and a folder
#   for the .include cases.
x509_fixtures() {
  local dir=$1 keys=$2 key
  mkdir -p "$dir/inc/dir"
  cd "$dir"
  cat >ca.cnf <<'CNF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
subjectAltName = DNS:ca.example
[full]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
extendedKeyUsage = serverAuth, clientAuth, 1.2.3.4
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer:always
subjectAltName = DNS:www.example, IP:192.0.2.1, IP:2001:db8::1, email:a@x.example, URI:https://x.example/, RID:1.2.3.4, otherName:1.3.6.1.4.1.311.20.2.3;UTF8:upn@x.example, dirName:dn
issuerAltName = DNS:issuer.example
authorityInfoAccess = OCSP;URI:http://ocsp.example/, caIssuers;URI:http://ca.example/ca.der
crlDistributionPoints = URI:http://crl.example/a.crl, dp
certificatePolicies = 2.5.29.32.0, @policy
policyConstraints = requireExplicitPolicy:1
inhibitAnyPolicy = 0
nameConstraints = permitted;DNS:example, permitted;IP:192.0.2.0/255.255.255.0, excluded;email:bad.example
nsComment = "a comment"
tlsfeature = status_request
[dn]
C = US
O = oxi-ssl
CN = dirname
[dp]
fullname = URI:http://crl.example/b.crl
reasons = keyCompromise, CACompromise
CRLissuer = DNS:crl-issuer.example
[policy]
policyIdentifier = 1.2.3.4.5
CPS.1 = https://cps.example/
userNotice.1 = @notice
[notice]
explicitText = "Explicit text"
organization = "oxi-ssl"
noticeNumbers = 1, 2
CNF
  "$oracle" x509 -new -key "$keys/ED25519.pem" -subj '/C=US/O=oxi-ssl/CN=ca' -set_serial 1 \
    -not_before 20260101000000Z -not_after 20360101000000Z -extfile ca.cnf -extensions ca -out ca.pem
  printf '02\n' >ca.srl
  "$oracle" req -new -key "$keys/ED448.pem" -subj '/C=US/O=oxi-ssl/CN=leaf/emailAddress=leaf@x.example' \
    -addext 'subjectAltName=DNS:leaf.example' -addext 'keyUsage=critical,digitalSignature' -out leaf.csr
  "$oracle" req -in leaf.csr -outform DER -out leaf.csr.der
  "$oracle" req -new -key "$keys/ML-DSA-44.pem" -subj '/CN=mldsa' -sigopt deterministic:1 -out mldsa.csr
  python3 -I -c 'import sys; d = bytearray(open(sys.argv[1], "rb").read()); d[-1] ^= 1; open(sys.argv[2], "wb").write(d)' \
    leaf.csr.der bad.csr.der
  for key in ML-DSA-65:mldsa SLH-DSA-SHA2-128f:slhdsa P-256:p256 RSA:rsa; do
    local sigopt=()
    case ${key%%:*} in
      ML-DSA-* | SLH-DSA-*) sigopt=(-sigopt deterministic:1) ;;
      P-*) sigopt=(-sigopt nonce-type:1) ;;
    esac
    "$oracle" x509 -new -key "$keys/${key%%:*}.pem" -subj "/C=US/O=oxi-ssl/CN=${key##*:}" -set_serial 2 \
      -not_before 20260101000000Z -not_after 20360101000000Z "${sigopt[@]}" \
      -extfile ca.cnf -extensions full -out "${key##*:}.pem"
  done
  printf '[e]\nnsComment = from-include\n' >inc/a.cnf
  printf 'basicConstraints = CA:TRUE\n' >inc/dir/b.cnf
  printf 'nsComment = skipped\n' >inc/dir/c.txt
  cd - >/dev/null
}

# issue NAME KEY SUBJECT ISSUER SIGNER EXTENSIONS NOT_BEFORE NOT_AFTER: the
# certificate NAME.pem for KEY.key, with the extensions given as config
# lines (`\n` between them), serial 1 when ISSUER is `self` and it signs
# itself, else serial 2, issued by ISSUER.pem and signed with SIGNER.key.
issue() {
  local name=$1 key=$2 subject=$3 issuer=$4 signer=$5 extensions=$6 not_before=$7 not_after=$8
  printf '[e]\n%b\n' "$extensions" >"$name.ext"
  if [ "$issuer" = self ]; then
    "$oracle" req -new -x509 -utf8 -multivalue-rdn -key "$key.key" -subj "$subject" -set_serial 1 \
      -not_before "$not_before" -not_after "$not_after" -config "$name.ext" -extensions e -out "$name.pem"
  else
    "$oracle" req -new -utf8 -multivalue-rdn -key "$key.key" -subj "$subject" -config /dev/null -out "$name.csr"
    "$oracle" x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$signer.key" -set_serial 2 \
      -not_before "$not_before" -not_after "$not_after" -extfile "$name.ext" -extensions e -out "$name.pem" 2>/dev/null
    rm "$name.csr"
  fi
  rm "$name.ext"
}

# limbo_case VECTORS ID DIR: the x509-limbo case ID as PEM files in DIR:
# trusted.pem, untrusted.pem when it has intermediates, and peer.pem.
limbo_case() {
  local vectors=$1 id=$2 out=$3 field index
  mkdir -p "$out"
  for field in trusted untrusted peer; do
    for index in $(awk -v id="$id" -v field="$field" '
        $1 == "id" { here = ($3 == id) }
        here && $1 == field { gsub(",", " ", $3); print $3; exit }' "$vectors/cases.kat"); do
      unhex "$(awk -v want="$index" '$1 == "index" { here = ($3 == want) }
        here && $1 == "der" { print $3; exit }' "$vectors/certs.kat")" "$out/cert.der"
      "$oracle" x509 -inform DER -in "$out/cert.der" >>"$out/$field.pem"
    done
  done
  rm -f "$out/cert.der"
}

# cms_fixtures DIR: the files the cms, smime, pkcs7 and crl2pkcs7 cases
# read, copied from the CMS fixtures of scripts/cms-fixtures.sh as the 4.1.1
# folder holds them, so recording again makes the same files.
# - certs/ and keys/: an Ed25519 root (ca), its intermediate (int), an
#   unrelated root (other), a signer for every family (RSA, RSA-PSS, P-256,
#   P-384, P-521, ED25519, ED448, ML-DSA-44/65/87, twelve SLH-DSA sets), a
#   recipient of every kind (RSA, ecdh and ecdh2 on P-256, p384, p521,
#   x25519, x448, kem, kem2, kem512, kem1024, rsa2), tls (serverAuth only),
#   crl.pem (int's CRL), and their keys.
# - msg.txt: the content the messages sign, already in canonical form with
#   a text/plain header; bad.txt: a changed copy.
# - sign/, smime/, enc/, other/, pkcs7/, crafted/: messages the oracle
#   signed, encrypted and wrote, a few of each kind (scripts/cms-fixtures.sh
#   names them); receipt/ and options/: the receipts, receipt requests and
#   messages of the cms options (scripts/cms-option-fixtures.sh), whole.
# - signed.eml and opaque.eml: msg.txt signed by ED25519 with
#   -no_signing_time, detached (its boundary made fixed) and opaque; and
#   smime-signed.eml, smime/RSA/detached.der and msg.txt as the
#   multipart/signed message smime writes, x-pkcs7 types and all;
#   smime-opaque.eml, enc.eml, enc-gcm.eml, enc-kem.eml and smime-enc.eml:
#   messages of those folders as S/MIME parts.
# - capath/: the root under its subject hash; ca-crl.pem: the root and
#   int's CRL in one file.
cms_fixtures() {
  local dir=$1 src=crates/oxi-ssl-conformance/vectors/oracle/4.1.1/cms file
  mkdir -p "$dir"
  cp -R "$src/certs" "$src/keys" "$src/receipt" "$src/options" "$dir/"
  cp "$src/inputs/msg.txt" "$src/inputs/bad.txt" "$dir/"
  for file in sign/ED25519/attached.der sign/ED25519/detached.der sign/ED25519/detached.pem \
    sign/ED25519/noattr.der sign/ED25519/nocerts.der sign/ED25519/keyid.der sign/ED25519/cades.der \
    sign/ED25519/stream.der sign/ED25519/plain.der sign/ED25519/econtent-type.der \
    sign/ED25519/detached-noattr.der sign/ED448/noattr.der \
    sign/RSA/attached.der sign/RSA/detached.der sign/RSA/noattr.der sign/RSA/keyid.der \
    sign/RSA/cades.der sign/RSA/sha384.der sign/RSA+PSS/attached.der sign/RSA-PSS/attached.der \
    sign/P-256/attached.der sign/P-256/detached.der sign/P-256/tls.der sign/P-384/attached.der \
    sign/ML-DSA-44/attached.der sign/ML-DSA-44/detached.der sign/ML-DSA-44/noattr.der \
    sign/ML-DSA-65/attached.der sign/ML-DSA-87/attached.der \
    sign/SLH-DSA-SHAKE-128s/attached.der sign/SLH-DSA-SHA2-128s/attached.der sign/multi/attached.der \
    smime/RSA/attached.der smime/RSA/attached.pem smime/RSA/detached.der smime/RSA/noattr.der \
    smime/RSA/nocerts.der smime/P-256/attached.der \
    enc/aes-128-cbc/ktri.der enc/aes-128-cbc/oaep.der enc/aes-128-cbc/kari.der \
    enc/aes-128-cbc/kek.der enc/aes-128-cbc/pwri.der enc/aes-128-cbc/kem.der enc/aes-128-cbc/multi.der \
    enc/aes-256-gcm/ktri.der enc/aes-256-gcm/kem.der enc/aes-256-gcm/pwri.der \
    enc/des-ede3-cbc/ktri.der enc/forms/ktri-stream.der enc/forms/kem-512.der enc/forms/kem-1024.der \
    enc/forms/kari-p384.der enc/forms/kari-p521.der enc/forms/oaep-params.der enc/forms/kek-256.der \
    enc/forms/kem-sha512-ukm.der enc/forms/multi-pem.pem enc/smime/default.der enc/smime/des3.der \
    enc/crafted/cbc-padding.der enc/crafted/cipher-unknown.der enc/crafted/cbc-no-content.der \
    enc/crafted/cbc-no-content.bin \
    other/data.der other/digested.der other/digested-sha512.der other/encrypted.der \
    other/enveloped-ktri.der other/enveloped-kekri.der other/enveloped-pwri.der \
    other/enveloped-stream.der other/pkcs7-enveloped.der \
    pkcs7/certs.der pkcs7/certs-crl.der pkcs7/certs3.pem pkcs7/crl.der pkcs7/empty.der \
    pkcs7/smime-rsa.pem pkcs7/stream-cmsout.der \
    crafted/bad-signature.der crafted/bad-content.der crafted/no-message-digest.der \
    crafted/content-type-other.der crafted/cades-wrong-hash.der; do
    mkdir -p "$dir/$(dirname "$file")"
    cp "$src/$file" "$dir/$file"
  done
  cd "$dir"
  "$oracle" cms -sign -in msg.txt -signer certs/ED25519.pem -inkey keys/ED25519.pem -no_signing_time \
    -certfile certs/int.pem -out signed.tmp
  sed 's/----[0-9A-F]\{32\}/----0123456789ABCDEF0123456789ABCDEF/' signed.tmp >signed.eml
  "$oracle" cms -sign -in msg.txt -signer certs/ED25519.pem -inkey keys/ED25519.pem -no_signing_time \
    -certfile certs/int.pem -nodetach -out opaque.eml
  {
    printf 'MIME-Version: 1.0\nContent-Type: multipart/signed; protocol="application/x-pkcs7-signature"; micalg="sha-256"; boundary="----FEDCBA9876543210FEDCBA9876543210"\n\n'
    printf 'This is an S/MIME signed message\n\n------FEDCBA9876543210FEDCBA9876543210\n'
    cat msg.txt
    printf '\n------FEDCBA9876543210FEDCBA9876543210\nContent-Type: application/x-pkcs7-signature; name="smime.p7s"\n'
    printf 'Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename="smime.p7s"\n\n'
    "$oracle" base64 -in smime/RSA/detached.der
    printf '\n------FEDCBA9876543210FEDCBA9876543210--\n\n'
  } >smime-signed.eml
  "$oracle" cms -cmsout -inform DER -in smime/RSA/attached.der -out opaque.tmp
  sed 's|application/pkcs7-mime|application/x-pkcs7-mime|' opaque.tmp >smime-opaque.eml
  "$oracle" cms -cmsout -inform DER -in enc/aes-128-cbc/ktri.der -out enc.eml
  "$oracle" cms -cmsout -inform DER -in enc/aes-256-gcm/ktri.der -out enc-gcm.eml
  "$oracle" cms -cmsout -inform DER -in enc/aes-128-cbc/kem.der -out enc-kem.eml
  mkdir capath
  cp certs/ca.pem "capath/$("$oracle" x509 -in certs/ca.pem -noout -subject_hash).0"
  cat certs/ca.pem certs/crl.pem >ca-crl.pem
  "$oracle" cms -cmsout -inform DER -in enc/smime/default.der -out smime-enc.tmp
  sed 's|application/pkcs7-mime|application/x-pkcs7-mime|' smime-enc.tmp >smime-enc.eml
  rm -f -- *.tmp
  cd - >/dev/null
}

# pkcs12_fixtures DIR: the files the pkcs12 cases read.
# - ca/, keys/, files/, passwords/, legacy/, unsupported/: the certificates,
#   keys and PKCS #12 files of vectors/oracle/4.1.1/pkcs12/, which
#   scripts/pkcs12-fixtures.sh made once with the oracle (their passphrase
#   is `oxi-ssl fixture passphrase`, and cases.tsv there names each file's
#   options and password); rfc9579/: RFC 9579's appendix A files.
# - store/: files of ca/root.pem made once with the oracle for the
#   -certfile store and kept as written (docs/research/cli-pkcs12.md):
#   sm4-key.p12 (the key under SM4-CBC, the MAC under ""), twopass-key.p12
#   and twopass-mac.p12 (-twopass: the MAC under "" and the key under x, and
#   the other way round), nomac-key.p12 (no MAC, the key under x),
#   iter-260000.p12 (-nokeys, the MAC and safe at 260,000 iterations under
#   secret), nomac-3des-empty.p12 (no MAC, the safe under PBE-SHA1-3DES and
#   ""), name-odd.p12 and name-surrogate.p12 (-caname ab, no MAC or
#   encryption, the name's BMPString edited to 00 61 00 62 00 and to
#   00 61 d8 00 00 62), and pbmac1-key-length-minus1.p12 and
#   pbmac1-key-length-2-63.p12 (-pbmac1_pbkdf2 under x, the key length
#   edited to -1 and to 2^63).
# - twopass.p12 (the MAC under mac1, the rest under enc1), keyonly.p12
#   (certificates in the clear, the key shrouded under `right`),
#   legacy-password.p12 (under `cafÃ©`, the legacy form of `café`) and
#   enckey.pem (P-256's key encrypted under kpw): written once by the
#   oracle and kept as written, as their salts are random.
# - scrypt/: keys/ED25519/cert.pem in a safe and keys/ED25519/key.pem as a
#   shrouded key, each under scrypt in PBES2 with AES-256-CBC, with an
#   HMAC-SHA-256 MAC, all under `secret`, written once by oxi-ssl and kept
#   as written: at.p12 at the 32 MiB the oracle allows (N 4, r 32768,
#   p 2); over.p12, over-key.p12 (the key alone) and over-cert.p12 (the
#   safe alone) 128 bytes over it (N 2, r 52429, p 1); and p4.p12 at N 16384,
#   r 8, p 4, within 32 MiB but 524,288 of work, past one derivation's
#   500,000 in oxi-ssl.
# - attrs.p12 and bags.p12: files without a MAC or encryption, built with
#   the oracle's asn1parse -genconf: a certificate carrying values of every
#   kind as attributes, and secret, nested, CRL, non-X.509 and unknown bags.
# - export inputs: mixed.pem (int, leaf, root), keyin.pem (int, key, leaf),
#   ee-other.pem (leaf, an Ed25519 certificate, root), ee-twice.pem,
#   twokeys.pem (P-256's and Ed25519's keys, then the leaf), cert.der and
#   key.der (the P-256 leaf and key in DER);
#   pem.p12 (a file in base64 between PEM lines), trunc.p12 (its first 500
#   bytes) and empty.p12.
pkcs12_fixtures() {
  local dir=$1 src=crates/oxi-ssl-conformance/vectors/oracle/4.1.1/pkcs12 sub cert head
  mkdir -p "$dir/rfc9579" "$dir/ca"
  cp -R "$src/keys" "$dir/"
  cp "$src/ca/"*.pem "$dir/ca/"
  for sub in files passwords legacy unsupported store; do
    mkdir -p "$dir/$sub"
    cp "$src/$sub/"*.p12 "$dir/$sub/"
  done
  cp crates/oxi-ssl-conformance/vectors/rfc9579/*.p12 "$dir/rfc9579/"
  "$oracle" base64 -d -out "$dir/twopass.p12" <<'B64'
MIIEJwIBAzCCA9UGCSqGSIb3DQEHAaCCA8YEggPCMIIDvjCCAkoGCSqGSIb3DQEH
BqCCAjswggI3AgEAMIICMAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqG
SIb3DQEFDDAkBBCyT6UAFGs+gK2gxCoa6kPBAgIIADAMBggqhkiG9w0CCQUAMB0G
CWCGSAFlAwQBKgQQS8LMPCE575Q4oCSL5RxuFICCAcC+TPBt7hupaM681U5BHHs6
dI2rIkRZQTtrZEDD+yES7+ROwnmWRyDri1hW/Fj1qP/HvVgHsZBUsE9K/KRHrItl
Bm3cyi+MgKtXOVpzZMxjTU44PgnL7pJ7VuO+9f8WwNZhbLOrURc16rJsjk8d2hD/
cADcFU7gbLCD0v/PphXT0cR7Z0Fg9rUEyM7ZYV3JnhKoEfUaluHAbgkNbqn/KZLy
I2Cir34eYaeW1I2Wc7nZnZXQQVO/2/DTyEIO4/h/Ue8cFVG/Z5EuExnDDJJj9LNp
6V77ujKX3WZHlneJ8QycOVki3fdapEtYJvr5l5pLIQ5U8O9tVW7kv49CeJeaDeTX
BiWuRXQKTrDp4/ckx6WFlSNN7KKMNUri/u6MsQJDKndnAU4dz3DyfN55gw7bsNfe
1OYNzq0yXigxDD1X1WfNLl6s1MAb+jXoxY/AfW9nL53w5JhpmsStybWMvaAC5ZOp
/66bwIutlXwHCjh/czv5mbUtuGwWUQY5dVGAmw5jFVS6jDLIe5URxvJMyqilrNTN
uhvK0cENUaXd/0MnsD0MhCojdGl6sjmx3GgpnSWYUCi+oXWYF1P8pHqKQiFyoMLe
MIIBbAYJKoZIhvcNAQcBoIIBXQSCAVkwggFVMIIBUQYLKoZIhvcNAQwKAQKggfcw
gfQwXwYJKoZIhvcNAQUNMFIwMQYJKoZIhvcNAQUMMCQEEL8e6wMlFU7cP8cULcrn
O/kCAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBCdIo/BfLOunI2erDEc
9U7ZBIGQGUeBt45XyT2otvdEVMERxV4AgSda88Og/5wN+t9cClwltsSmSgvGUQLq
b9TL0WOUNzizVXH6kr7wQuNzRgjWb/Bt0WhEuN0wCtq6Q/KDBBvNJsjI8cdZU5B+
cYf5SUusQjx+bKYeidHXtYTDUt+ZvGBtlmQf1a1Mza2imFqas3ztU0QIj0B36yIM
l2VCuIKsMUgwIQYJKoZIhvcNAQkUMRQeEgBQAC0AMgA1ADYAIABrAGUAeTAjBgkq
hkiG9w0BCRUxFgQU4JV5uFN4PDVYp9LBDYzRv/6dxCEwSTAxMA0GCWCGSAFlAwQC
AQUABCApTWzv0MZpapBlb68H4zmC0ve1fxGZLbz12ndlem6TTQQQrmZSAA4wpepb
uf3m1hZ6uwICCAA=
B64
  "$oracle" base64 -d -out "$dir/keyonly.p12" <<'B64'
MIIDXQIBAzCCAwsGCSqGSIb3DQEHAaCCAvwEggL4MIIC9DCCAaMGCSqGSIb3DQEH
AaCCAZQEggGQMIIBjDCCAYgGCyqGSIb3DQEMCgEDoIIBUDCCAUwGCiqGSIb3DQEJ
FgGgggE8BIIBODCCATQwgdugAwIBAgIUdOh5VNOESjIOVLoH+4EJGLsJBQIwCgYI
KoZIzj0EAwIwHjEcMBoGA1UEAwwTcGtjczEyLWludGVybWVkaWF0ZTAeFw0yNjEy
MDYwNzQ0NDdaFw00NjEyMDEwNzQ0NDdaMBcxFTATBgNVBAMMDHBrY3MxMiBQLTI1
NjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKzZeqwbjlhnYz3vrLrxZCxYF/Ku
7fGY2nhT2lMZJ4wbvxPgUex7jhzTTzqcar7DpBHyuZxP72gyr2q1JD6AWtQwCgYI
KoZIzj0EAwIDSAAwRQIhAOi9Asc9A+VQL03mUYuqgvE/HolY0j9iSCtiTg1RXk5Q
AiAtvv/vwv0VEfEha+Wbfsl/mzG8WBe6odmryEBW3RRbxDElMCMGCSqGSIb3DQEJ
FTEWBBTglXm4U3g8NVin0sENjNG//p3EITCCAUkGCSqGSIb3DQEHAaCCAToEggE2
MIIBMjCCAS4GCyqGSIb3DQEMCgECoIH3MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqG
SIb3DQEFDDAkBBBhv04Ha5vvGk/E/u/lkBuzAgIIADAMBggqhkiG9w0CCQUAMB0G
CWCGSAFlAwQBKgQQJw9FqKpppEesM1AcKZJGCwSBkA4XqezngvYy9YtCQ/vIngSk
NWplM+ktkUXTPvcGwUgAFMwST8MfJBhuzpsjILfJCQCyogk0TFCGsI8gWRV1LoxM
L4DwFUFIna3XW3c+JU9ZEbgQPGQW43TuziUpIxukHDPGofBWh3OPyPPsuyvsuzT3
fV3UOeJlZlSU3biXvwrAyHEyMs1Mtli4lVC9O1paejElMCMGCSqGSIb3DQEJFTEW
BBTglXm4U3g8NVin0sENjNG//p3EITBJMDEwDQYJYIZIAWUDBAIBBQAEIB4ZPihL
EbYQU4pYX9yd/aEF1dYBio6meHhFzw6HoO5iBBDwdyijoQ1SKo5YDWXo5ZSVAgII
AA==
B64
  "$oracle" base64 -d -out "$dir/legacy-password.p12" <<'B64'
MIIEJwIBAzCCA9UGCSqGSIb3DQEHAaCCA8YEggPCMIIDvjCCAkoGCSqGSIb3DQEH
BqCCAjswggI3AgEAMIICMAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqG
SIb3DQEFDDAkBBBpPUCTMy9HP7pFaPFDoqQaAgIIADAMBggqhkiG9w0CCQUAMB0G
CWCGSAFlAwQBKgQQoExwRrXKXPv+C3E7QOH074CCAcCix5ufgR2OQ81Wfm+lwYxH
y01RfSYbl8xFoRMl7ILGH50KaxAieV2bKKPt60wTDZ91gTCVgI3pdwaQ9GU+Qs54
QnsKusvuTLqnc3nQ9oMTsGp6bKaUGWhILyzHpXm95PHqlcsMa44DwvYjcUwD3349
TJmpGpZkX4HdKRgufNJXJILxFcfDvNBJjIPtvxmgQgukkz0q306KcW7fdEM0dg8u
4hyXdT+qS6Z/uLFLc/zRKpOazXy8Dl9hPwXc6iZZnk3phigeADpvQn/U8Hxo6e6l
aVBIXYZPzR7I/yN3Qo555oqxvat7/g1RDe7P8uS8trghwk6671AoLKjKACmCqNem
xQ4dlyHEry/p4NpXplwOPvmynqdATf5IJYEIV/c5bCkHvkdsNv8kUXn1NVjIHQAP
ut9t9Yg88+pAQTMcq2KVkalWdPty+ixNvJujtuYBoNsrEpu7xhjvygsxvS7LaAPD
rXhIvux9fqdnflBMHcFm+dRjekjUGFfyV5Ttvip0HDO2EeFxXuCNNxLTiHf8XoZD
Sh+3v5IqmDfdvbfRhk6SEUD9Ewd0Ibp86F9IdwS9pMSR14NceoWnOa44Re3NRfwO
MIIBbAYJKoZIhvcNAQcBoIIBXQSCAVkwggFVMIIBUQYLKoZIhvcNAQwKAQKggfcw
gfQwXwYJKoZIhvcNAQUNMFIwMQYJKoZIhvcNAQUMMCQEEGohqBHa3pzTDwNjfVgd
GIQCAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBCPOx+l2B61W6idynEy
S7p6BIGQ3+Sb6RAAgTNIxnzYZAOCxHK/NUTiPx8WDyYe129uPQeZee40nxA4zJ6p
9RugQhKM1ElpByniQA6e9uPJEFh6uAUaAOHAZPHT2EOonnqSKquDhihZ2f/pRjD/
uqU3xqbe8V3813nz61VRu7r8pwONYuBxB6e2cg0RD4ZjZDtGd9qT5O2S1RMnfY4U
hMmveMm5MUgwIQYJKoZIhvcNAQkUMRQeEgBQAC0AMgA1ADYAIABrAGUAeTAjBgkq
hkiG9w0BCRUxFgQU4JV5uFN4PDVYp9LBDYzRv/6dxCEwSTAxMA0GCWCGSAFlAwQC
AQUABCBDalW41gNlYE6mR5/nHDCO5wv299fZe70Fvh6RV1RvPgQQm8MTLyWcRql2
uokpAVDNewICCAA=
B64
  mkdir -p "$dir/scrypt"
  "$oracle" base64 -d -out "$dir/scrypt/at.p12" <<'B64'
MIIC+QIBAzCCAqcGCSqGSIb3DQEHAaCCApgEggKUMIICkDCCAcMGCSqGSIb3DQEH
BqCCAbQwggGwAgEAMIIBqQYJKoZIhvcNAQcBMFgGCSqGSIb3DQEFDTBLMCoGCSsG
AQQB2kcECzAdBBB88Mszb0Oy6Xl5tNUR5tI8AgEEAgMAgAACAQIwHQYJYIZIAWUD
BAEqBBADFf8Lo2rJqhwHzSz/0t/bgIIBQGfRQIZdoB9UVlBrTaSuHv5xMqQDgkx6
NluMjStjpgWfGAprBovjPt8xO6Ya9TIZNVt7R5HxSXVMjnAX8Ti4HpD87URgE0yg
lDwsK14OF8NDYEq6bpSNyHxwMNNMaWtHMIY6U6u1YpnNxJn+Ak+nO4nDM+Kdmpu7
b/GFyMHkk68zJk9d2D4mZfQxoox3uaDbGVze0CFbQJ1eo61xg6y+f9LNUW3wBShQ
yQjgb+TFMWDQeRVHudSlQ7AbceghQ7Bw+eG4oU6ZnVn5RCTmuKUY3LVQp4zrSRQy
EIYB4nvtKOZWBAnoaFQN0cZ6AWnd0rCYH6WyktOvS1hy1xwTIg03zqpCPw3/Avlo
ONo+/4HmQjSD2iOy0NKiu6yABIgrL0VE55XStz3rjHpbwYmIctaj67SbEd7IxLmg
Qk+2sxH8VK3MMIHGBgkqhkiG9w0BBwGggbgEgbUwgbIwga8GCyqGSIb3DQEMCgEC
oIGfMIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBAWFAWLjTVghdRD
/do+L272AgEEAgMAgAACAQIwHQYJYIZIAWUDBAEqBBBBXbWfdVYvZPt1Vqa+t8am
BEAhYQnZNjNQMH9OCtjJYUZ+kZf/FB2ry5aES40HfpT5CYuiHsAr9fzuWa/EbWzV
StIR6t0yPluWBFZzdJ9Exw0hMEkwMTANBglghkgBZQMEAgEFAAQgxl3MTUbjfzt9
UEFbMCSkqvIZ/x5P5OyPzVO7MlU1ubwEEL29MnI48FwM4owDUxJsmswCAggA
B64
  "$oracle" base64 -d -out "$dir/scrypt/over.p12" <<'B64'
MIIC+QIBAzCCAqcGCSqGSIb3DQEHAaCCApgEggKUMIICkDCCAcMGCSqGSIb3DQEH
BqCCAbQwggGwAgEAMIIBqQYJKoZIhvcNAQcBMFgGCSqGSIb3DQEFDTBLMCoGCSsG
AQQB2kcECzAdBBDZbm33o1uNshHdH/USk0Q1AgECAgMAzM0CAQEwHQYJYIZIAWUD
BAEqBBABSTKBSDnO5ZnlO0PCf+3pgIIBQLkRndF2yx5lZd5YjEvQd1/MkclAycbC
vdPfvoTAL20gbxY5OFWwZ0pvW/KksgstuJOymJNPwZ6IGRAdRbCSpPCVCacwDQFR
MdMCjZ2YIrOy/3fEH6r3pVP5Xih0OiMU/BZwEnxjX0NYbOyB8hQMydGbDA88vvBH
cUP96P3STmgAF6VgBjTsnf37eZT5P80ONbSZHcXRsmfnt/1kqYa3xEb2mpTn8FYX
ogHGS6yVRizaY2AQe8/33d+NTzu/gtQ0rQ0zTc+fBAEmDtdp/wWPYhTOtB2TPJKn
hH+xV1ciaXiVuDLgeVlfPLkwyUI3WWJFgw2/KtzmS9VP0hlhgoNM68OM1OYQITzq
HQUWsUOtxyPwq33Rf7rkXItuw9YWwRb51V7bHDqV1z8br5N2fi4snd0ZgwlRAj+U
exFHR+LjQcAfMIHGBgkqhkiG9w0BBwGggbgEgbUwgbIwga8GCyqGSIb3DQEMCgEC
oIGfMIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsGAQQB2kcECzAdBBCshRuPeFPba4IJ
KGRT/FWzAgECAgMAzM0CAQEwHQYJYIZIAWUDBAEqBBDr4N0d1aNPyTzIWDq1aC8e
BEB1iu/Pe+vWyTj5vpummAgirqN7qFuejZErN1tvSegxmV7T8KQTsKoKK8UdoX/5
/MY9eOWplgLTwDWcqjJrLu2gMEkwMTANBglghkgBZQMEAgEFAAQgs0vXL8fJ1cc/
+VEcEiidHmew0CgLpXnkP4HfPBlFrWcEEL29MnI48FwM4owDUxJsmswCAggA
B64
  "$oracle" base64 -d -out "$dir/scrypt/over-key.p12" <<'B64'
MIIBLgIBAzCB3QYJKoZIhvcNAQcBoIHPBIHMMIHJMIHGBgkqhkiG9w0BBwGggbgE
gbUwgbIwga8GCyqGSIb3DQEMCgECoIGfMIGcMFgGCSqGSIb3DQEFDTBLMCoGCSsG
AQQB2kcECzAdBBCshRuPeFPba4IJKGRT/FWzAgECAgMAzM0CAQEwHQYJYIZIAWUD
BAEqBBDr4N0d1aNPyTzIWDq1aC8eBEB1iu/Pe+vWyTj5vpummAgirqN7qFuejZEr
N1tvSegxmV7T8KQTsKoKK8UdoX/5/MY9eOWplgLTwDWcqjJrLu2gMEkwMTANBglg
hkgBZQMEAgEFAAQgk4tP3P/1aeotlQtBuDfPa23XGl+fbzmKkU56t6vRf+0EEL29
MnI48FwM4owDUxJsmswCAggA
B64
  "$oracle" base64 -d -out "$dir/scrypt/over-cert.p12" <<'B64'
MIICMAIBAzCCAd4GCSqGSIb3DQEHAaCCAc8EggHLMIIBxzCCAcMGCSqGSIb3DQEH
BqCCAbQwggGwAgEAMIIBqQYJKoZIhvcNAQcBMFgGCSqGSIb3DQEFDTBLMCoGCSsG
AQQB2kcECzAdBBDZbm33o1uNshHdH/USk0Q1AgECAgMAzM0CAQEwHQYJYIZIAWUD
BAEqBBABSTKBSDnO5ZnlO0PCf+3pgIIBQLkRndF2yx5lZd5YjEvQd1/MkclAycbC
vdPfvoTAL20gbxY5OFWwZ0pvW/KksgstuJOymJNPwZ6IGRAdRbCSpPCVCacwDQFR
MdMCjZ2YIrOy/3fEH6r3pVP5Xih0OiMU/BZwEnxjX0NYbOyB8hQMydGbDA88vvBH
cUP96P3STmgAF6VgBjTsnf37eZT5P80ONbSZHcXRsmfnt/1kqYa3xEb2mpTn8FYX
ogHGS6yVRizaY2AQe8/33d+NTzu/gtQ0rQ0zTc+fBAEmDtdp/wWPYhTOtB2TPJKn
hH+xV1ciaXiVuDLgeVlfPLkwyUI3WWJFgw2/KtzmS9VP0hlhgoNM68OM1OYQITzq
HQUWsUOtxyPwq33Rf7rkXItuw9YWwRb51V7bHDqV1z8br5N2fi4snd0ZgwlRAj+U
exFHR+LjQcAfMEkwMTANBglghkgBZQMEAgEFAAQgAXyKdVjAlvaEGtInAGC8CYe5
uPRUDaNzL4X5ThxHBv0EEL29MnI48FwM4owDUxJsmswCAggA
B64
  "$oracle" base64 -d -out "$dir/scrypt/p4.p12" <<'B64'
MIIC9wIBAzCCAqUGCSqGSIb3DQEHAaCCApYEggKSMIICjjCCAcIGCSqGSIb3DQEH
BqCCAbMwggGvAgEAMIIBqAYJKoZIhvcNAQcBMFcGCSqGSIb3DQEFDTBKMCkGCSsG
AQQB2kcECzAcBBBCnoNTVYyJbP10bI6oqgCsAgJAAAIBCAIBBDAdBglghkgBZQME
ASoEEHAVo4cFk4OrNckHdioutJyAggFATqQE35HUn3NiTok6k15TFTrLbZL2dp+9
43Qs48PpWlASl2s/M6AuBMSxQZugv+fcVmrf4lpB0P7EQ/M0md2AtxOPh7el4VOn
Fevwlfulg7G5YHvu1XPzO1erlcRaF5XNpLdickz6kuJ4S0AFpllLT45V2TNdDOgJ
kG5W8o8D6NvCTrl+A22W36r77/5M2eKCeE04bc9s8fJK2FWNXzsB8zhGR7/scACo
ErjDRpxSS/YUpW0ZSUecggvR0UYtFQoBJK+w3a/MSF9MgAOrg6WI9UWll9B28lvO
MoFwNN2L5a8rAKp6spdHLFgYuxFWdE1lemWFMG/UQcsDM6Kevsqcb7Eug1yScOvI
CHCo/8BC3l7zSiulU9Q0EXmTLobD8Tm7QSlF1EgZflSVKbvRi2GdA+YyElFa8wKN
vKBE2B/QvCcwgcUGCSqGSIb3DQEHAaCBtwSBtDCBsTCBrgYLKoZIhvcNAQwKAQKg
gZ4wgZswVwYJKoZIhvcNAQUNMEowKQYJKwYBBAHaRwQLMBwEEBm3EqIAacBhFjut
PTyVIAcCAkAAAgEIAgEEMB0GCWCGSAFlAwQBKgQQ2YdMzF2hFlNbDMV0QWSQ8gRA
X/d/jC+ruRgkBalZzbyV/3cPGSVoFKddmRuMl/nk17BjYcdnRqsaWa4tBEXlK15Z
X8I+EO74mQfJegG3Hsr5fTBJMDEwDQYJYIZIAWUDBAIBBQAEIJzlqlInSjzBWLJw
01pddy2TYDttOIKVTYP5Q55bECdOBBC9vTJyOPBcDOKMA1MSbJrMAgIIAA==
B64
  cat >"$dir/enckey.pem" <<'PEM'
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAMxtLXzUlSr+DOKy2Y
UPzFAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQrnojQVI5YHEjVAyI
s3ZfTwSBkC1pbmNijYN6nWsh5J4W8SJDW9Dpn2cWTwEd7f1zDGOalyl7ZLpOx8/F
Qn78MLrgdK5XEFH59Pt2z6odycQqms4wxNeINnRDZVAd9oP254x6prDxkRz0gkLi
kKcVg0MhOvlfJ41WLrI+Xe9UABlpV2cK1dko+ainPWsrZV3E/s/EzZGIRIMQJFz0
3sNkp9e9Wg==
-----END ENCRYPTED PRIVATE KEY-----
PEM
  cert=$("$oracle" x509 -in "$dir/keys/P-256/cert.pem" -outform DER | od -An -tx1 -v | tr -d ' \n')
  # A PFX with no MAC around one data safe holding the bags of [bags].
  head="asn1 = SEQUENCE:pfx
[pfx]
version = INTEGER:3
authsafe = SEQUENCE:authsafe_ci
[authsafe_ci]
type = OID:pkcs7-data
content = EXPLICIT:0,OCTWRAP,SEQUENCE:authsafe
[authsafe]
safe1 = SEQUENCE:safe1_ci
[safe1_ci]
type = OID:pkcs7-data
content = EXPLICIT:0,OCTWRAP,SEQUENCE:bags
[cert1]
type = OID:1.2.840.113549.1.9.22.1
value = EXPLICIT:0,FORMAT:HEX,OCTETSTRING:$cert"
  "$oracle" asn1parse -noout -out "$dir/attrs.p12" -genconf /dev/stdin <<EOF2
$head
[bags]
b1 = SEQUENCE:certbag1
[certbag1]
id = OID:1.2.840.113549.1.12.10.1.3
value = EXPLICIT:0,SEQUENCE:cert1
attrs = SET:attrs1
[attrs1]
a1 = SEQUENCE:a1
a2 = SEQUENCE:a2
a3 = SEQUENCE:a3
a4 = SEQUENCE:a4
a5 = SEQUENCE:a5
a6 = SEQUENCE:a6
a7 = SEQUENCE:a7
a8 = SEQUENCE:a8
a9 = SEQUENCE:a9
a10 = SEQUENCE:a10
a11 = SEQUENCE:a11
a12 = SEQUENCE:a12
a13 = SEQUENCE:a13
a14 = SEQUENCE:a14
a15 = SEQUENCE:a15
a16 = SEQUENCE:a16
a17 = SEQUENCE:a17
[a1]
oid = OID:1.2.3.4.5
vals = SET:v1
[v1]
v = UTF8:hello
[a2]
oid = OID:friendlyName
vals = SET:v2
[v2]
v1 = BMPSTRING:ab
v2 = BMPSTRING:cd
[a3]
oid = OID:localKeyID
vals = SET:v3
[v3]
v = OCTETSTRING:
[a4]
oid = OID:1.2.3.4.6
vals = SET:v4
[v4]
v = INTEGER:300
[a5]
oid = OID:1.2.3.4.7
vals = SET:v5
[v5]
v = IMPLICIT:30U,FORMAT:HEX,OCTETSTRING:004101000042
[a6]
oid = OID:1.2.3.4.8
vals = SET:v6
[v6]
v = IA5STRING:ia5 text
[a7]
oid = OID:1.2.3.4.9
vals = SET:v7
[v7]
v = BOOLEAN:TRUE
[a8]
oid = OID:1.2.3.4.10
vals = SET:v8
[v8]
v = NULL
[a9]
oid = OID:1.2.3.4.11
vals = SET:v9
[v9]
v = SEQUENCE:inner
[inner]
x = INTEGER:1
[a10]
oid = OID:1.2.3.4.12
vals = SET:v10
[v10]
[a11]
oid = OID:1.2.3.4.13
vals = SET:v11
[v11]
v1 = OID:serverAuth
v2 = OID:1.9.9.9
[a12]
oid = OID:1.2.3.4.14
vals = SET:v12
[v12]
v = FORMAT:HEX,BITSTRING:A0B1
[a13]
oid = OID:1.2.3.4.15
vals = SET:v13
[v13]
v = IMPLICIT:3U,FORMAT:HEX,OCTETSTRING:041F
[a14]
oid = OID:1.2.3.4.16
vals = SET:v14
[v14]
v = IMPLICIT:3U,FORMAT:HEX,OCTETSTRING:00A000
[a15]
oid = OID:1.2.3.4.17
vals = SET:v15
[v15]
v = IMPLICIT:12U,FORMAT:HEX,OCTETSTRING:610062
[a16]
oid = OID:1.2.3.4.18
vals = SET:v16
[v16]
v = IMPLICIT:30U,FORMAT:HEX,OCTETSTRING:006100000062
[a17]
oid = OID:1.2.3.4.19
vals = SET:v17
[v17]
v1 = IMPLICIT:0,INTEGER:5
v2 = IMPLICIT:5A,INTEGER:6
v3 = EXPLICIT:1,INTEGER:7
v4 = IMPLICIT:40U,INTEGER:7
v5 = UTF8:
v6 = BMPSTRING:
v7 = T61STRING:t61
v8 = GENERALIZEDTIME:20250101000000Z
EOF2
  "$oracle" asn1parse -noout -out "$dir/bags.p12" -genconf /dev/stdin <<EOF2
$head
[bags]
b1 = SEQUENCE:secretbag
b2 = SEQUENCE:unknownbag
b3 = SEQUENCE:nested
b4 = SEQUENCE:crlbag
b5 = SEQUENCE:sdsibag
[secretbag]
id = OID:1.2.840.113549.1.12.10.1.5
value = EXPLICIT:0,SEQUENCE:secret
[secret]
type = OID:1.2.3.4
value = EXPLICIT:0,OCTETSTRING:shh
[unknownbag]
id = OID:1.2.3.4.99
value = EXPLICIT:0,INTEGER:5
[nested]
id = OID:1.2.840.113549.1.12.10.1.6
value = EXPLICIT:0,SEQUENCE:nestedbags
attrs = SET:nestattrs
[nestattrs]
a = SEQUENCE:fnattr
[fnattr]
oid = OID:friendlyName
vals = SET:fnv
[fnv]
v = BMPSTRING:nest
[nestedbags]
c = SEQUENCE:certbag
[certbag]
id = OID:1.2.840.113549.1.12.10.1.3
value = EXPLICIT:0,SEQUENCE:cert1
[crlbag]
id = OID:1.2.840.113549.1.12.10.1.4
value = EXPLICIT:0,SEQUENCE:crl
[crl]
type = OID:1.2.840.113549.1.9.23.1
value = EXPLICIT:0,OCTETSTRING:notacrl
[sdsibag]
id = OID:1.2.840.113549.1.12.10.1.3
value = EXPLICIT:0,SEQUENCE:sdsi
[sdsi]
type = OID:1.2.840.113549.1.9.22.2
value = EXPLICIT:0,IA5STRING:c2RzaQ==
EOF2
  cat "$dir/ca/int.pem" "$dir/keys/P-256/cert.pem" "$dir/ca/root.pem" >"$dir/mixed.pem"
  cat "$dir/ca/int.pem" "$dir/keys/P-256/key.pem" "$dir/keys/P-256/cert.pem" >"$dir/keyin.pem"
  cat "$dir/keys/P-256/cert.pem" "$dir/keys/ED25519/cert.pem" "$dir/ca/root.pem" >"$dir/ee-other.pem"
  cat "$dir/keys/P-256/cert.pem" "$dir/keys/P-256/cert.pem" >"$dir/ee-twice.pem"
  cat "$dir/keys/P-256/key.pem" "$dir/keys/ED25519/key.pem" "$dir/keys/P-256/cert.pem" >"$dir/twokeys.pem"
  "$oracle" x509 -in "$dir/keys/P-256/cert.pem" -outform DER -out "$dir/cert.der"
  "$oracle" pkey -in "$dir/keys/P-256/key.pem" -outform DER -out "$dir/key.der"
  {
    echo "-----BEGIN PKCS12-----"
    "$oracle" base64 -in "$dir/files/P-256.p12"
    echo "-----END PKCS12-----"
  } >"$dir/pem.p12"
  head -c 500 "$dir/files/P-256.p12" >"$dir/trunc.p12"
  : >"$dir/empty.p12"
}

# ocsp_fixtures DIR: the files the ocsp cases read, copied from the OCSP
# fixtures of scripts/ocsp-fixtures.sh as the 4.1.1 folder holds them, so
# recording again makes the same files: the Ed25519 root (ca), a second
# root (ca2) and ca-bundle.pem, the intermediate (int), the leaves 16 to
# 18, delegated responders and their keys, index.txt, requests, responses
# signed by -index runs, and crafted ones; requests/plain.trail.der and
# responses/ca.trail.der, a request and a response with bytes after them,
# which -reqin and -respin leave unread. Every response either has no
# nextUpdate or one in 2036, so the cases verify alike until then.
ocsp_fixtures() {
  local dir=$1 src=crates/oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp file
  mkdir -p "$dir/certs" "$dir/keys" "$dir/requests" "$dir/responses/status" "$dir/responses/family" "$dir/crafted"
  for file in ca ca2 ca-bundle int leaf16 leaf17 leaf18 resp-ED25519 resp-RSA resp-P-256 noeku anyeku nocheck other; do
    cp "$src/certs/$file.pem" "$dir/certs/"
  done
  for file in ca resp-ED25519 resp-RSA resp-P-256; do
    cp "$src/keys/$file.pem" "$dir/keys/"
  done
  for file in plain no-nonce signed signed-other three sha512; do
    cp "$src/requests/$file.der" "$dir/requests/"
  done
  for file in ca ca-nonce ca-no-nonce ndays all deleg deleg-key deleg-nocerts noeku anyeku nocheck other rcid256 \
    sha256 status/00 status/01 status/04 family/ED25519 family/ML-DSA-44; do
    cp "$src/responses/$file.der" "$dir/responses/$file.der"
  done
  for file in bad-signature revoked-reason-7 certid-no-params critical-false-signed-der; do
    cp "$src/crafted/$file.der" "$dir/crafted/"
  done
  { cat "$src/requests/plain.der"; printf 'xyz'; } >"$dir/requests/plain.trail.der"
  { cat "$src/responses/ca.der"; printf '\000'; } >"$dir/responses/ca.trail.der"
  cp "$src/inputs/index.txt" "$dir/index.txt"
}

# session_fixtures DIR: the session files the sess_id cases read, written
# once by each oracle's `s_client -sess_out` and kept as written, as they
# hold random session IDs, secrets, tickets, and start times. For each
# oracle, 4.1.1 and 3.5.10:
# - tls13: TLS 1.3 by ticket, with an ECDSA server certificate, ALPN h2,
#   and 0-RTT allowed (s_server -early_data -alpn h2; s_client -servername
#   localhost -alpn h2);
# - tls12-ticket and tls12-id: TLS 1.2 with the same certificate, by ticket
#   and by session ID (s_client -no_ticket);
# - psk12-ticket and psk12-id: TLS 1.2 with the pre-shared key
#   a1b2c3d4e5f60718293a4b5c6d7e8f90 and no certificate (s_server -nocert
#   -psk_hint hint), by ticket and by session ID;
# - psk13: TLS 1.3 with the same key as an external PSK, which OpenSSL saves
#   with the verify result 1 since no certificate was checked.
# 4.1.1-tls13.der and 4.1.1-tls12-id.der are two of them in DER, written by
# the oracle's sess_id.
session_fixtures() {
  local dir=$1
  mkdir -p "$dir"
  cat >"$dir/4.1.1-tls13.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIICTwIBAQICAwQEAhMCBCD6L9xhbLQZtcb3R/zzygTgg2CxRo1gglBgnklQ0rsJ
DwQwI0fMltYrnj+PIhSPVeNhmzrmvpk3g+0upyKvyX4cQVFgI5mORkRCQjlLVUXU
8sTOoQYCBGsVaAKiBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAKkE
AgIcIKoiBCA79yKGYygLqVU4GE6nT7ghs4KQizB2jQkppNWIlcg+Aq4HAgUAkATr
2a8EAgJAALAEBAJoMrMEAgIR7A==
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/4.1.1-tls12-ticket.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIC0AIBAQICAwMEAsAsBCCq+M3K6rL62ECC0PzgxFGfGUNqQ4an0WUDKDJRP671
kAQw18DfASLugY/ElXGKefITtNhDkyXqdbpD77k2x0j+lmWqAj7tzT4V/3gnyxNp
7PSroQYCBGsVaASiBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAKkE
AgIcIKqBswSBsN9Jd/ciUsB4HNIIYpwLZbw8OuXTNWV/WmynMHmJpWcxULdIKIn1
v4yiOENb4bYeWGq8x9jFI6//bKMhzKqQKZjzBtE/GcgvPLItpX96l7B58aCXBprP
EaFg1p/6NF3NLPWPeSFwhYzunYZMqba/jh/CNMgbaw2zGpObKgP+Kvyl1wOp2jvg
+1u2VaiLR257EBHnuHmRAglYApvA69V+iVum8oj47Pio0159dzyHUVhtrQMCAQGz
AwIBHQ==
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/4.1.1-tls12-id.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIICFAIBAQICAwMEAsAsBCBQY7z/FHsyB1wZpwj+fT4UyjatJKEUYDj2y6vivqpo
0gQwBBsmXPT0jG/osqwk1pHLVe1apr0J9neTjdF2S9ECXjeQBKL5SlrEm0U7LJHi
9m6WoQYCBGsVaAWiBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAK0D
AgEBswMCAR0=
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/4.1.1-psk12-ticket.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIBYgIBAQICAwMEAgCrBCBC/rtTNav0KUD922YIse6L8WK4jJZV6lng6BRAmbYG
FAQwFqTnv/W3M2BOzK5sC6iKtzg468TV93o8UKrcNXlJ0Dn9MV0Q0SX2xzKOp5ty
BxBMoQYCBGsVaAaiBAICHCCkAgQApwYEBGhpbnSoEQQPQ2xpZW50X2lkZW50aXR5
qQQCAhwgqoHDBIHAWPVu4ghDn6TtUNYHMNRW9e+2bCNYA/r41/c7RHkUHq6KsbmC
aqR+4PjrT9einGOxEJXbvuj8UVgNppi9ImUeg/d0piGNIn5zajjzjR1uovvoZ5Ju
xZ6lmZKzFOa5FVEGUIy7PHsymz2OBpUreDGjarPZcKHO5irso/quogp7eYW3s82h
ifI7o0dAwPrSzL2c/9JcJOGB8QVAx3cw6l7GsnrXQdTMI+iUMgP5Ghbjfy8HJPpS
wA1oF288GBouK4wyrQMCAQGzAwIBAA==
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/4.1.1-psk12-id.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIGWAgEBAgIDAwQCAKsEIP7jXcOZlaUZIwId1El2zpJWyf+C1Cu3LrQPSYc6T0Q4
BDDci+BCiz2Ciok4yJlf+/Essf81g+rBvuNLr0fn+VqKYCweHUI0Sblq0aYpod4Q
o8ChBgIEaxVoB6IEAgIcIKQCBACnBgQEaGludKgRBA9DbGllbnRfaWRlbnRpdHmt
AwIBAbMDAgEA
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/4.1.1-psk13.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIBQAIBAQICAwQEAhMDBCApYiolkQWMZBND/UH8XQZPXZEjQ7MQj5Gknu7csZ+A
PwQgagRg7oUANtV4utmzkrnEbHtx2L166w2rikWtNF161V2hBgIEaxVoCaIEAgIB
MKQCBAClAwIBAakEAgIBMKqBwwSBwK3VZqMMvkzgWw36IPY0ueJf+HpFjnZNIWwN
D7kbSpGvk/+T7FT0KQtrSv5AKmqX0HMU02LbBz62OHf9zaFDqVWTY5YKveNssDEL
FGyWAOHtdsi/fGQX7TejDx+YoFaq+d3KG7psg+sMfRNiekE91gpC+OX2bg54f0wM
pd6/joV4cyrDbHzN5yb1gLy+BVDfxOXfb+3q0EhXnbREa2p/F5FpmSG4eMWYA7hd
/wwdWkY7GfWfriloFfpHBDnWeSI7664GAgRoYHbdswQCAhHs
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-tls13.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIICTgIBAQICAwQEAhMCBCDIRiZ+8I/tEEGYPh3rEQkfp9Rn6MTY6xEkFUEetgz4
SQQwSMYOGN8qetUSYNfR7StGHmXIukWgmm8S3EK2TrEKyhHIPF9DGga89a3Hk6ou
ALWWoQYCBGsVaAqiBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAKkE
AgIcIKoiBCDexV3JYLSEm5ydGOipmoyqQtjybqPIOIJNG4PvkQtrj64GAgQnHVQm
rwQCAkAAsAQEAmgyswQCAhHs
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-tls12-ticket.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIC0AIBAQICAwMEAsAsBCDv2R4TBqtPMlE+jlgdpCHhkoPKYVYAaFfbmWK9omKf
4AQwb/U7xHdEoGqlyjW1I6O8yun1gHaJpGMGYn3IPcle0bVkPpSemVpNqp6Mgme6
GWiXoQYCBGsVaAuiBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAKkE
AgIcIKqBswSBsMliw4IyV3BDHPanXtgnTQXuqgTRZHSDqOTE0JDFPpmCWvyQIKPH
7oLc/qynauRYOjt/Z42DbzcdpmMyxndxQqOzNy2cpJzjM3Vwq8ZJRN+yOYEBGRoW
/o1yqVUx2Dhr0n6dED+FafdgoALYbeBBg3jbI3HgnJ1orGnRrPgNtnkEBxU3D1lY
yD8yRhu3eCROCSInrR9U8K4crMRNQgmfbjPg0jdxecB4Xj8rfyJ1j+WurQMCAQGz
AwIBHQ==
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-tls12-id.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIICFAIBAQICAwMEAsAsBCDN/fxGv9LqxxO8itgjeFeAImLbPXNRKVrlU9Inynx9
rwQwVxVGTNM1XIi6lM537LK9SmTlX/LH1srsBgBQj0ifg+UyJYRrmbjFombLEaUh
4SsHoQYCBGsVaA2iBAICHCCjggGVMIIBkTCCATigAwIBAgICIAAwCgYIKoZIzj0E
AwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEFgr0/uNQJcSI6dZo9iicqiriX8HTbMhVXS7pauhJJosssX0YjaTn
GOTzKu2indR2OFUIO7quLeso1SAZ9bJyfqN6MHgwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUYb+2JEPw/4iXpEGj+j2U
Hl6FY5kwCgYIKoZIzj0EAwIDRwAwRAIgGmIhBTbTcMaZ+adPfg+pbtNE28kGhgcG
n5e9KxdD4U4CIENufxHlP69YLOgCnQVZn8F0Ws5zNVKuJtofUgwWas89pAIEAK0D
AgEBswMCAR0=
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-psk12-ticket.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIBYgIBAQICAwMEAgCrBCB7USBHSE76EYZGly7inA/FcHwor6gUB7PiPZ5LBQej
/gQw1Qx+NUV3bEgD8HJDrGyxDrG+cvFjGoSXiF50vDd4mOSpYoLcNs70HYXTSfwr
oTWXoQYCBGsVaA6iBAICHCCkAgQApwYEBGhpbnSoEQQPQ2xpZW50X2lkZW50aXR5
qQQCAhwgqoHDBIHACMhEQJfsmHr2/S9QCJK3CrDUwGhe61usx9krMPTWICc6BNLI
XzXoyUEVNRid9Vl9QoXfC/tBoXHsw/gjgdNCxtx1b9RkiI+HBgav4gOAISo21JIc
4WktlzLBVL80QN2iySSgBPV6OgTF624S20ki4crkM+Lj7F4Tz4dO/CBzHJjE9LIF
5PvfgHB4lSJYMyQDrmGZqaBzRDg6xSBObvq3eUgnoreGnvRT4Ax9zY01rK93KZz2
pggIFRAHkN20pOu5rQMCAQGzAwIBAA==
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-psk12-id.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIGWAgEBAgIDAwQCAKsEIESzkKu5/OW175K0LjazMGCQNIkhEUi8l0Rsckgy72kU
BDC9t51kaZk9T9PwTZv7cLkDhXdm9qKI1WRRV9sCr8zr2jdEeVI0IG8KbdfyQzID
QGyhBgIEaxVoD6IEAgIcIKQCBACnBgQEaGludKgRBA9DbGllbnRfaWRlbnRpdHmt
AwIBAbMDAgEA
-----END SSL SESSION PARAMETERS-----
PEM
  cat >"$dir/3.5.10-psk13.pem" <<'PEM'
-----BEGIN SSL SESSION PARAMETERS-----
MIIBQQIBAQICAwQEAhMDBCDQXxFKOjnuNjXT/QV7nRH9HGuX5els1OOPoTgle4VL
NwQgEnR83cwPP4xHm4LMEy6tz9AQh2QcEAF0dJy/vZ7Vl52hBgIEaxVoEaIEAgIB
MKQCBAClAwIBAakEAgIBMKqBwwSBwEHCwKhBElDDfDZZgSbH9fPTeRPQ8OLJj4XT
wccCWHr2y2XxcPIatZS0TcUFUaFijQcZtJa/GGRkYZLIr3M+yKdfw+xbvs7JxOpl
b6g/IVCatVI/SUZ8ZgMJUw/8wJdOvz05JZKAv9Y/TTVvJRtNaWlN4TYkORwn83tx
FLhnEanVC2pG+BNgjLZzbSIBgJW7Zo5E3LH5cxg2t0SEopIbnZJHGB0ruawz/mKV
2bX/Gha5h4dUVLnGFbHyux/NUA+zna4HAgUA5J8yArMEAgIR7A==
-----END SSL SESSION PARAMETERS-----
PEM
  "$oracle" sess_id -in "$dir/4.1.1-tls13.pem" -outform DER -out "$dir/4.1.1-tls13.der"
  "$oracle" sess_id -in "$dir/4.1.1-tls12-id.pem" -outform DER -out "$dir/4.1.1-tls12-id.der"
}

# --fixtures DIR [ORACLE]: make the fixture folders in DIR and stop, for a
# test that runs both binaries over the same files.
if [ -n "$fixtures" ]; then
  export OPENSSL_CONF=/dev/null
  key_fixtures "$fixtures/keys" </dev/null
  enc_fixtures "$fixtures/enc" </dev/null
  verify_fixtures "$fixtures/verify" </dev/null
  x509_fixtures "$fixtures/x509" "$fixtures/keys" </dev/null
  session_fixtures "$fixtures/sessions"
  cms_fixtures "$fixtures/cms" </dev/null
  pkcs12_fixtures "$fixtures/pkcs12" </dev/null
  ocsp_fixtures "$fixtures/ocsp"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export OPENSSL_CONF=/dev/null
key_fixtures "$work/keys" </dev/null
enc_fixtures "$work/enc" </dev/null
verify_fixtures "$work/verify" </dev/null
x509_fixtures "$work/x509" "$work/keys" </dev/null
session_fixtures "$work/sessions"
cms_fixtures "$work/cms" </dev/null
pkcs12_fixtures "$work/pkcs12" </dev/null
ocsp_fixtures "$work/ocsp"
"$oracle" pkeyutl -verify -inkey "$work/keys/P-256.pub" -pubin -in "$work/keys/P-256.digest" \
  -sigfile "$work/keys/P-256.sig" >/dev/null
npx --yes -p rust-anything@5.1.1 rust-anything app record "$work" --no-traps \
  --inputs "$PWD/$cases/cases.jsonl" \
  --fresh keys \
  --fresh enc \
  --fresh verify \
  --fresh x509 \
  --fresh sessions \
  --fresh cms \
  --fresh pkcs12 \
  --fresh ocsp \
  --normalize "rand=$rand_regex" \
  --normalize "stack=$stack_regex" \
  --normalize "stack-inner=$stack_inner_regex" \
  --normalize "stack-connect=$stack_connect_regex" \
  --normalize "boundary=$boundary_regex" \
  -- "$oracle"

find "$cases" -mindepth 1 -maxdepth 1 \
  ! -name cases.jsonl ! -name pending.jsonl ! -name platforms.jsonl ! -name README.md \
  ! -name .gitignore ! -name .gitattributes \
  -exec rm -rf {} +
cp -R "$work/$cases/." "$cases/"
rm -f "$cases/replay-report.md"
echo "cli-cases: recorded $(grep -c . "$cases/cases.jsonl") cases from $version"
