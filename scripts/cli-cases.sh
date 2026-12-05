#!/usr/bin/env bash
# Records rust/app-cases/ from the oracle: every case in
# rust/app-cases/cases.jsonl, run twice by `rust-anything app record`.
#
#   scripts/cli-cases.sh [ORACLE]    ORACLE defaults to `openssl` on PATH
#
# The recording runs in an empty folder, so the documented examples under
# docs/ are not recorded, and is copied over the recorded files here. The
# hand-written files (cases.jsonl, pending.jsonl, README.md, .gitignore,
# .gitattributes) stay.
#
# Two normalizers apply to both sides at replay:
# - stack: OpenSSL's error-stack lines (`<thread>:error:<code>:...`) at the end
#   of a stream carry thread ids and OpenSSL's source paths. They are removed:
#   the end of every stream becomes one placeholder, whether stack lines were
#   there or not, so the readable lines before them still compare exactly.
# - stack-inner: pkeyutl prints the stack between the line that says why a
#   key did not load and its own `pkeyutl: Error loading key`. The stack and
#   that closing line become one placeholder at the end of the line before,
#   on both sides, so the line before still compares exactly and oxi-ssl must
#   print the closing line too. A replay compares the normalized text
#   exactly; a placeholder is not a wildcard.
# - rand: a stream made only of lines that are hex or base64 of a length the
#   rand cases ask for becomes one placeholder. A rand case must ask for a
#   length listed here; a body of any other length stays literal and fails
#   the replay. A PEM block stays literal, since its BEGIN line is no such
#   line.
#
# The key cases read keys/, a folder of keys, ciphertexts, and signatures the
# oracle makes here from fixed seeds (key_fixtures below), so every recording
# makes the same files. It is snapshotted into rust/app-cases/files/keys/ and
# copied into each case's folder before the case runs.
set -euo pipefail
cd "$(dirname "$0")/.."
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
stack_inner_regex='\n(?:[0-9A-F]+:error:[^\n]*\n)*[a-z]+: Error loading key'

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
#   ECDSA signature of the digest P-256.digest; P-256.msg.sig and
#   P-384.msg.sig: deterministic ECDSA signatures (RFC 6979) of msg.txt
#   under SHA-256 and SHA-384.
# - P-256.sec1.pem, P-256.sec1.der, P-521.sec1.pem: those EC keys as SEC 1
#   ECPrivateKeys, the form `ec` writes and OpenSSL 3.5's pkey -outform DER.
# - ber-c14.der to ber-c25.der, and ber-c19.pem: an Ed25519 key with the
#   seed 07 07 ... in BER that is not DER, which RFC 5958 asks readers to
#   take (docs/research/key-formats.md, "BER key files", names each);
#   ber.sig: its signature of msg.txt.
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
  for set in X25519 X25519-peer X448 X448-peer ED25519 ED448; do
    "$oracle" pkey -inform DER -in "$set.der" -out "$set.pem"
  done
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
  "$oracle" ec -in P-256.pem -out P-256.sec1.pem 2>/dev/null
  "$oracle" ec -in P-256.pem -outform DER -out P-256.sec1.der 2>/dev/null
  "$oracle" ec -in P-521.pem -out P-521.sec1.pem 2>/dev/null
  ber_fixtures
  unhex 3046022100fa235e8a5670ec410c0c6535102bce92c5d90e3cb3dc32bef5654cf93c70d239022100d8bacf9640c6948db2457124af6e4a1fe7dc3d611376579c13e469109a951b44 P-256.sig
  head -n 3 ML-DSA-44.pem >truncated.pem
  printf 'not a key\n' >garbage.pem
  cd - >/dev/null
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

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export OPENSSL_CONF=/dev/null
key_fixtures "$work/keys"
"$oracle" pkeyutl -verify -inkey "$work/keys/P-256.pub" -pubin -in "$work/keys/P-256.digest" \
  -sigfile "$work/keys/P-256.sig" >/dev/null
rust-anything app record "$work" --no-traps \
  --inputs "$PWD/$cases/cases.jsonl" \
  --fresh keys \
  --normalize "rand=$rand_regex" \
  --normalize "stack=$stack_regex" \
  --normalize "stack-inner=$stack_inner_regex" \
  -- "$oracle"

find "$cases" -mindepth 1 -maxdepth 1 \
  ! -name cases.jsonl ! -name pending.jsonl ! -name README.md ! -name .gitignore ! -name .gitattributes \
  -exec rm -rf {} +
cp -R "$work/$cases/." "$cases/"
rm -f "$cases/replay-report.md"
echo "cli-cases: recorded $(grep -c . "$cases/cases.jsonl") cases from $version"
