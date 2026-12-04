# PEM leniency: OpenSSL 4.1.1 and 3.5.10 against `oxi_ssl::pem`

RFC 7468 leaves a PEM parser room to be lenient, and OpenSSL uses it. This note records what the two oracle releases accept, case by case, and what `oxi_ssl::pem` returns for the same text. Its readers match the leniency that cannot change which bytes come out, and refuse the rest on purpose. The first table compares `decode`, which reads the first block whatever its label, with what OpenSSL's PEM reader alone accepts; each row is a test in `crates/oxi-ssl-conformance/tests/pem_leniency.rs`. The second compares `decode_labeled`, which reads the first block with a given label, with how OpenSSL picks a key out of a file with several blocks; each row is a test in `crates/oxi-ssl-conformance/tests/pem_labeled.rs`.

## How the tables were made

- Every leniency case starts from `crates/oxi-ssl-conformance/vectors/oracle-der/ec-p256.pkcs8.der` (138 bytes, so its base64 needs no padding), `ec-p256.spki.der` (91 bytes, so its base64 ends in `==`), or `ed25519.spki.der` (44 bytes, so its base64 ends in one `=`), written as PEM and then edited the way the case name says.
- The asn1parse column runs `openssl asn1parse -noout -in CASE.pem -out CASE.der` and compares the DER it wrote with the fixture. asn1parse takes any label, so it shows what OpenSSL's PEM reader alone accepts.
- The pkey column runs `openssl pkey -noout -passin pass: -in CASE.pem`, with `-pubin` for the public-key cases and stdin closed, so no case can stop at a passphrase prompt. pkey only loads labels it knows as keys, so it shows what an application reading a key gets.
- The label-first cases join `ed25519.pkcs8.pem`, `x25519.pkcs8.pem`, `ed25519.spki.pem`, and `cert.pem` with broken or foreign blocks. Their pkey column runs `openssl pkey -pubout -passin pass: -in CASE.pem` and names the key whose public half it writes.
- The `decode` and `decode_labeled` columns are what `oxi_ssl::pem` returns: the label and which DER came out, or the error. `decode_labeled` is asked for `PRIVATE KEY`, or `PUBLIC KEY` in the public cases.
- To reproduce, run `OXI_SSL_ORACLES=/home/linuxbrew/.linuxbrew/Cellar/openssl@4/4.1.1/bin/openssl:/home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.10/bin/openssl cargo test -p oxi-ssl-conformance --test pem_leniency --test pem_labeled -- --nocapture`. It prints both tables and fails if either oracle departs from them. The `oxi_ssl::pem` columns are checked on every run, with or without an oracle.

## What the oracles do

The two releases agree on all 75 leniency cases and all 37 label-first cases. The one difference this work found between them is outside the PEM reader: `openssl pkey -outform DER` on an EC PKCS#8 key writes PKCS#8 in 4.1.1 and a SEC1 `ECPrivateKey` in 3.5.10. Their PEM output is byte-identical for all 17 fixtures in `vectors/oracle-der/`.

Both releases accept, and so does `decode`:

- text before the block, a NUL byte included, which RFC 7468 section 2 permits, and text after it;
- LF, CRLF, or a mix of them;
- base64 lines of any length, a single line included;
- spaces and tabs anywhere in the base64, including before the padding;
- one blank or whitespace-only line right after BEGIN, when every base64 line after it is 64 characters long but the last, which holds 1 to 64; trailing spaces, tabs, and CRs do not count, and leading or inner spaces do;
- spaces and tabs after the BEGIN and END lines, and no newline after END;
- padding whose discarded bits are not zero.

Both releases refuse, and so does `decode`:

- CR-only line endings, which hide the BEGIN line (`NoBlock`);
- anything before BEGIN on its line, anything after `-----BEGIN LABEL-----` on its line, six hyphens, or no space after BEGIN (`NoBlock`);
- an END line that is indented, has text after it, has four hyphens, shares a line with base64, is missing, or comes after a second BEGIN (`MissingEnd`);
- an END label that differs from the BEGIN label, case, an extra letter, and a missing word included (`LabelMismatch`); RFC 7468 lets a parser ignore the END label, and OpenSSL does not, so neither does `decode`;
- a vertical tab in the base64, a symbol outside the alphabet, two blank lines after BEGIN, a blank line before END, and every wrong padding: missing, short, extra, followed by more base64, or in the middle of the text (`InvalidBase64`); the lax grammar in RFC 7468 section 3 counts VT and FF as whitespace, but OpenSSL does not, and `decode` follows OpenSSL;
- after a blank line right after BEGIN, any other layout: the base64 on one line, lines of 76 or of 16, a short line before a full one, a space that makes a line 65 characters, a last line past 64, or no base64 at all (`InvalidBase64`);
- a header line with no blank line after it, or a colon in the first base64 line (`Headers`).

## Where `decode` differs on purpose

- **Headers.** asn1parse skips RFC 1421 headers (`Proc-Type`, `DEK-Info`, `Comment`, continuation lines) when a blank line follows them, and decodes what comes after. pkey fails on all of them. `decode` returns `Error::Headers`: RFC 7468 section 2 says textual encoding does not permit headers, and what OpenSSL uses them for, legacy encrypted keys, is out of scope.
- **A blank line inside the base64.** asn1parse treats the lines before it as headers and decodes only the lines after it, so it returns different bytes from the ones written, with LF or CRLF line endings alike. pkey fails. `decode` returns `Error::InvalidBase64`, as pkey does, because returning other bytes is worse than failing.
- **A vertical tab after a blank line.** In the layout after a blank line, OpenSSL also drops a vertical tab at the end of a line. `decode` refuses a vertical tab anywhere, since OpenSSL refuses one in the base64 everywhere else.
- **An empty body.** Both oracles fail, but a CLI cannot show whether PEM or the zero bytes of DER failed. RFC 7468's lax grammar allows an empty body, so `decode` returns the label with no contents and leaves the refusal to the DER reader, which rejects empty input. After a blank line, an empty body is refused, as the layout rule above says.
- **Labels pkey does not know.** asn1parse reads a lowercase label, an empty label, or a label with two spaces in it. pkey fails on all three, because it only loads key labels. `decode` returns the label as written, as asn1parse does, and the caller compares it with the label it expects, so an odd label cannot pass for a known one. The empty label fits RFC 7468's label grammar; the double space does not.
- **A label with a tab or a byte outside printable ASCII.** OpenSSL starts a block at such a BEGIN line: asn1parse reads the block, and fails with "bad end line" when the next line that starts with five hyphens is another BEGIN line. RFC 7468 section 3 allows only printable ASCII in a label, so `decode` takes the line as text before a block: it returns `NoBlock` for a lone block with such a label, and reads the next block when one follows, where both oracles fail.
- **The first block has another label.** asn1parse decodes the first block; pkey skips a `PUBLIC KEY` block to find the `PRIVATE KEY` one. `decode` returns the first block whatever its label, as asn1parse does. A caller that wants a given label uses `decode_labeled`, below.

## The leniency cases

| Case | 4.1.1 asn1parse | 4.1.1 pkey | 3.5.10 asn1parse | 3.5.10 pkey | `decode` |
| --- | --- | --- | --- | --- | --- |
| canonical | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| text before the block | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| text after the block | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| NUL byte in the text before | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| CRLF line endings | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| LF and CRLF mixed | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| CR line endings only | fails | fails | fails | fails | `Error::NoBlock` |
| base64 on one line | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| lines of 76 | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| lines of 16 | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| lines of uneven length | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| space inside the base64 | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| tab inside the base64 | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| vertical tab inside the base64 | fails | fails | fails | fails | `Error::InvalidBase64` |
| spaces before each line | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| spaces after each line | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| blank line after BEGIN | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| whitespace-only line after BEGIN | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| two blank lines after BEGIN | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, base64 on one line | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, lines of 76 | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, lines of 16 | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, a short line then a full one | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, space inside a full line | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, spaces before the last line | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| blank line after BEGIN, last line past 64 with spaces | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line after BEGIN, spaces after each line | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| blank line after BEGIN, vertical tab after a full line | PKCS#8 key | loads | PKCS#8 key | loads | `Error::InvalidBase64` |
| blank line after BEGIN, CRLF line endings | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| blank line after BEGIN, then END | fails | fails | fails | fails | `Error::InvalidBase64` |
| blank line inside the base64 | other bytes | fails | other bytes | fails | `Error::InvalidBase64` |
| whitespace-only line inside the base64 | other bytes | fails | other bytes | fails | `Error::InvalidBase64` |
| CRLF blank line inside the base64 | other bytes | fails | other bytes | fails | `Error::InvalidBase64` |
| blank line before END | fails | fails | fails | fails | `Error::InvalidBase64` |
| no final newline | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| whitespace after BEGIN and END | PKCS#8 key | loads | PKCS#8 key | loads | `PRIVATE KEY`, PKCS#8 key |
| space before BEGIN | fails | fails | fails | fails | `Error::NoBlock` |
| text before BEGIN on its line | fails | fails | fails | fails | `Error::NoBlock` |
| text after BEGIN on its line | fails | fails | fails | fails | `Error::NoBlock` |
| six hyphens around BEGIN and END | fails | fails | fails | fails | `Error::NoBlock` |
| no space after BEGIN | fails | fails | fails | fails | `Error::NoBlock` |
| space before END | fails | fails | fails | fails | `Error::MissingEnd` |
| text after END on its line | fails | fails | fails | fails | `Error::MissingEnd` |
| four hyphens after END | fails | fails | fails | fails | `Error::MissingEnd` |
| END on the last base64 line | fails | fails | fails | fails | `Error::MissingEnd` |
| no END line | fails | fails | fails | fails | `Error::MissingEnd` |
| second BEGIN inside the block | fails | fails | fails | fails | `Error::MissingEnd` |
| END label differs | fails | fails | fails | fails | `Error::LabelMismatch` |
| END label longer than BEGIN | fails | fails | fails | fails | `Error::LabelMismatch` |
| END label shorter than BEGIN | fails | fails | fails | fails | `Error::LabelMismatch` |
| END label in lowercase | fails | fails | fails | fails | `Error::LabelMismatch` |
| both labels in lowercase | PKCS#8 key | fails | PKCS#8 key | fails | `private key`, PKCS#8 key |
| empty label | PKCS#8 key | fails | PKCS#8 key | fails | empty label, PKCS#8 key |
| two spaces inside the label | PKCS#8 key | fails | PKCS#8 key | fails | `PRIVATE  KEY`, PKCS#8 key |
| tab inside the label | PKCS#8 key | fails | PKCS#8 key | fails | `Error::NoBlock` |
| BEGIN line with a tab in the label, then the block | fails | fails | fails | fails | `PRIVATE KEY`, PKCS#8 key |
| Proc-Type and DEK-Info headers | PKCS#8 key | fails | PKCS#8 key | fails | `Error::Headers` |
| Comment header | PKCS#8 key | fails | PKCS#8 key | fails | `Error::Headers` |
| header with a continuation line | PKCS#8 key | fails | PKCS#8 key | fails | `Error::Headers` |
| header without the blank line after it | fails | fails | fails | fails | `Error::Headers` |
| colon inside the first base64 line | fails | fails | fails | fails | `Error::Headers` |
| character outside the alphabet | fails | fails | fails | fails | `Error::InvalidBase64` |
| empty body | fails | fails | fails | fails | `PRIVATE KEY`, no bytes |
| first block has another label | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padding as written | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padding missing | fails | fails | fails | fails | `Error::InvalidBase64` |
| one of two padding symbols | fails | fails | fails | fails | `Error::InvalidBase64` |
| three padding symbols | fails | fails | fails | fails | `Error::InvalidBase64` |
| base64 after the padding | fails | fails | fails | fails | `Error::InvalidBase64` |
| one padding symbol as written | Ed25519 public key | loads | Ed25519 public key | loads | `PUBLIC KEY`, Ed25519 public key |
| one padding symbol missing | fails | fails | fails | fails | `Error::InvalidBase64` |
| two padding symbols after three | fails | fails | fails | fails | `Error::InvalidBase64` |
| space before the padding | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padding bits set | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padded group inside the body | fails | fails | fails | fails | `Error::InvalidBase64` |

## Reading the first block with a label

All three readers walk the text block by block on one rule. A block runs from its BEGIN line to the next line that starts with five hyphens. When that line is an END line, the block ends there, and a different END label makes it a `LabelMismatch`. When it is not, the block is broken (`MissingEnd`) and the walk goes on from that line, so a BEGIN line inside a broken block starts the next block. `decode` returns the first block, `decode_all` every block, failing on the first that fails, and `decode_labeled` the first block with the label that decodes: it skips blocks with other labels without decoding their bodies, and skips blocks with the label that fail to decode. With no block of that label it returns `NoBlock`, and when every block of that label fails, the first one's error.

pkey reads a key file the same way: it loads the first key it can and passes over everything before it, a broken block of any label, an encrypted block with `Proc-Type` headers, an unterminated BEGIN, a block closed by another END label, and an `ENCRYPTED PRIVATE KEY` it was given no password for. With two good keys it loads the first. `decode_labeled` agrees with it in every case below but five, of two kinds:

- **A bare BEGIN line right before the key.** pkey fails on a BEGIN line followed straight away, or after one blank line, by the key's own BEGIN line, and loads the key when any other line comes between them. `decode_labeled` reads the key in all of these, since the stray BEGIN line ends at the next BEGIN line like any unterminated block. The bytes it returns are those of the well-formed block that follows, the ones pkey loads when one more line comes between the two.
- **A block with the label whose DER is not a key.** pkey tries to load a `PRIVATE KEY` or `PUBLIC KEY` block, and when its DER is not a key it goes on to the next block. `decode_labeled` returns that first block, and the key reader then fails on its DER. The PEM layer decides by the BEGIN and END lines and the base64 alone, never by trying to parse what a block holds, so a file whose first well-formed key block is not a key is refused rather than read as a later key.

| Case | 4.1.1 pkey | 3.5.10 pkey | `decode_labeled` |
| --- | --- | --- | --- |
| bad base64 CERTIFICATE, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| encrypted RSA PRIVATE KEY, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| unterminated CERTIFICATE, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| bad base64 PRIVATE KEY, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| encrypted PRIVATE KEY with headers, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| unterminated PRIVATE KEY, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| PRIVATE KEY holding other DER, then the key | Ed25519 key | Ed25519 key | the block with other DER |
| CERTIFICATE closed by END X509 CRL, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| CERTIFICATE with a blank line and short lines, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| ENCRYPTED PRIVATE KEY, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| X25519 key, then the Ed25519 key | X25519 key | X25519 key | X25519 key |
| the key, then a bad base64 PRIVATE KEY | Ed25519 key | Ed25519 key | Ed25519 key |
| the key, then an unterminated CERTIFICATE | Ed25519 key | Ed25519 key | Ed25519 key |
| certificate, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN PRIVATE KEY line, then the key | fails | fails | Ed25519 key |
| BEGIN CERTIFICATE line, then the key | fails | fails | Ed25519 key |
| BEGIN CERTIFICATE line and a blank line, then the key | fails | fails | Ed25519 key |
| BEGIN CERTIFICATE and one base64 line, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE and two base64 lines, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE and a header line, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE, a header line and a blank line, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE, one line, END X509 CRL, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE then END X509 CRL, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE, one line, a line of hyphens, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| the key inside a CERTIFICATE block | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN PRIVATE KEY and one line of the key, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| BEGIN CERTIFICATE, one line, a blank line, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| text before a BEGIN line, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| empty CERTIFICATE block, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| CERTIFICATE whose END line has text after it, then the key | Ed25519 key | Ed25519 key | Ed25519 key |
| the key's END line runs into a BEGIN line | fails | fails | `Error::LabelMismatch` |
| private key and a bad base64 CERTIFICATE, then the public key | Ed25519 key | Ed25519 key | Ed25519 key |
| bad base64 PUBLIC KEY, then the public key | Ed25519 key | Ed25519 key | Ed25519 key |
| encrypted RSA PRIVATE KEY, then the public key | Ed25519 key | Ed25519 key | Ed25519 key |
| unterminated CERTIFICATE, then the public key | Ed25519 key | Ed25519 key | Ed25519 key |
| PUBLIC KEY holding other DER, then the public key | Ed25519 key | Ed25519 key | the block with other DER |
| private key, then the public key | Ed25519 key | Ed25519 key | Ed25519 key |
