# PEM leniency: OpenSSL 4.1.1 and 3.5.10 against `oxi_ssl::pem::decode`

RFC 7468 leaves a PEM parser room to be lenient, and OpenSSL uses it. This note records what the two oracle releases accept, case by case, and what `oxi_ssl::pem::decode` returns for the same text. `decode` matches the leniency that cannot change which bytes come out, and refuses the rest on purpose. Each row below is a test in `crates/oxi-ssl-conformance/tests/pem_leniency.rs`.

## How the table was made

- Every case starts from `crates/oxi-ssl-conformance/vectors/oracle-der/ec-p256.pkcs8.der` (138 bytes, so its base64 needs no padding) or `ec-p256.spki.der` (91 bytes, so its base64 ends in `==`), written as PEM and then edited the way the case name says.
- The asn1parse column runs `openssl asn1parse -noout -in CASE.pem -out CASE.der` and compares the DER it wrote with the fixture. asn1parse takes any label, so it shows what OpenSSL's PEM reader alone accepts.
- The pkey column runs `openssl pkey -noout -passin pass: -in CASE.pem`, with `-pubin` for the public-key cases and stdin closed, so no case can stop at a passphrase prompt. pkey only loads labels it knows as keys, so it shows what an application reading a key gets.
- The `decode` column is what `oxi_ssl::pem::decode` returns: the label and which DER came out, or the error.
- To reproduce, run `OXI_SSL_ORACLES=/home/linuxbrew/.linuxbrew/Cellar/openssl@4/4.1.1/bin/openssl:/home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.10/bin/openssl cargo test -p oxi-ssl-conformance --test pem_leniency -- --nocapture`. It prints the table and fails if either oracle departs from it. The `decode` column is checked on every run, with or without an oracle.

## What the oracles do

The two releases agree on all 56 cases. The one difference this work found between them is outside the PEM reader: `openssl pkey -outform DER` on an EC PKCS#8 key writes PKCS#8 in 4.1.1 and a SEC1 `ECPrivateKey` in 3.5.10. Their PEM output is byte-identical for all 17 fixtures in `vectors/oracle-der/`.

Both releases accept, and so does `decode`:

- text before the block, a NUL byte included, which RFC 7468 section 2 permits, and text after it;
- LF, CRLF, or a mix of them;
- base64 lines of any length, a single line included;
- spaces and tabs anywhere in the base64, including before the padding;
- one blank or whitespace-only line right after BEGIN;
- spaces and tabs after the BEGIN and END lines, and no newline after END;
- padding whose discarded bits are not zero.

Both releases refuse, and so does `decode`:

- CR-only line endings, which hide the BEGIN line (`NoBlock`);
- anything before BEGIN on its line, anything after `-----BEGIN LABEL-----` on its line, six hyphens, or no space after BEGIN (`NoBlock`);
- an END line that is indented, has text after it, has four hyphens, shares a line with base64, is missing, or comes after a second BEGIN (`MissingEnd`);
- an END label that differs from the BEGIN label, case included (`LabelMismatch`); RFC 7468 lets a parser ignore the END label, and OpenSSL does not, so neither does `decode`;
- a vertical tab in the base64, a symbol outside the alphabet, two blank lines after BEGIN, a blank line before END, and every wrong padding: missing, short, extra, followed by more base64, or in the middle of the text (`InvalidBase64`); the lax grammar in RFC 7468 section 3 counts VT and FF as whitespace, but OpenSSL does not, and `decode` follows OpenSSL;
- a header line with no blank line after it, or a colon in the first base64 line (`Headers`).

## Where `decode` differs on purpose

- **Headers.** asn1parse skips RFC 1421 headers (`Proc-Type`, `DEK-Info`, `Comment`, continuation lines) when a blank line follows them, and decodes what comes after. pkey fails on all of them. `decode` returns `Error::Headers`: RFC 7468 section 2 says textual encoding does not permit headers, and what OpenSSL uses them for, legacy encrypted keys, is out of scope.
- **A blank line inside the base64.** asn1parse treats the lines before it as headers and decodes only the lines after it, so it returns different bytes from the ones written. pkey fails. `decode` returns `Error::InvalidBase64`, as pkey does, because returning other bytes is worse than failing.
- **An empty body.** Both oracles fail, but a CLI cannot show whether PEM or the zero bytes of DER failed. RFC 7468's lax grammar allows an empty body, so `decode` returns the label with no contents and leaves the refusal to the DER reader, which rejects empty input.
- **Labels pkey does not know.** asn1parse reads a lowercase label, an empty label, or a label with two spaces in it. pkey fails on all three, because it only loads key labels. `decode` returns the label as written, as asn1parse does, and the caller compares it with the label it expects, so an odd label cannot pass for a known one. The empty label fits RFC 7468's label grammar; the double space does not.
- **The first block has another label.** asn1parse decodes the first block; pkey skips a `PUBLIC KEY` block to find the `PRIVATE KEY` one. `decode` returns the first block whatever its label, as asn1parse does. A caller that wants a given label takes it from `decode_all`.

## The cases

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
| blank line inside the base64 | other bytes | fails | other bytes | fails | `Error::InvalidBase64` |
| whitespace-only line inside the base64 | other bytes | fails | other bytes | fails | `Error::InvalidBase64` |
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
| END label in lowercase | fails | fails | fails | fails | `Error::LabelMismatch` |
| both labels in lowercase | PKCS#8 key | fails | PKCS#8 key | fails | `private key`, PKCS#8 key |
| empty label | PKCS#8 key | fails | PKCS#8 key | fails | empty label, PKCS#8 key |
| two spaces inside the label | PKCS#8 key | fails | PKCS#8 key | fails | `PRIVATE  KEY`, PKCS#8 key |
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
| space before the padding | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padding bits set | public key | loads | public key | loads | `PUBLIC KEY`, public key |
| padded group inside the body | fails | fails | fails | fails | `Error::InvalidBase64` |
