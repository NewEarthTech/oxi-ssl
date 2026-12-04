# 0005: Parity target is the newest OpenSSL release line

Status: accepted (2026-12-04)

## Context

`docs/PARITY.md` names OpenSSL 3.5 LTS as the parity target. On 2026-12-04 the newest release is OpenSSL 4.1.1 (1 Dec 2026), and the newest 3.5 release is 3.5.10. The project's definition of done asks for an up-to-date port.

The 4.x line differs from 3.5 in ways a port can observe.

- 4.0 removed SSLv3, the SSLv2 ClientHello, and engines, and turned off deprecated TLS curves and explicit EC curves by default. A 4.x port has less legacy behavior to copy.
- 4.0 changed CLI text output. It dropped the leading `00:` from hex dumps of key data and fixed the dump width at 16 bytes, or 24 bytes for signatures. Byte-for-byte CLI parity therefore holds against one line only.
- 4.0 added ECH, cSHAKE, the `ML-DSA-MU` digest, the `curveSM2MLKEM768` group, and FFDHE in TLS 1.2. 4.1 added DTLS 1.3, GREASE, and the IKEv2 KDF.
- The post-quantum algorithms, their key encodings, and the TLS 1.3 hybrid groups exist in both lines.

## Decision

The parity target is the newest OpenSSL release line, which is 4.1 today. The differential suite runs against every oracle in `OXI_SSL_ORACLES`, so the 3.5 LTS oracle keeps running beside the target and shows where the lines differ. When OpenSSL ships a new release line, a new ADR moves the target and records what changed.

## Consequences

- CLI text output follows 4.x. Where 3.5 prints differently, the difference is recorded, not copied.
- Wire formats and file formats are shared between the lines for everything in tiers 1 and 2, so files and handshakes interoperate with 3.5 peers too.
- Keeping up becomes a recurring task: a new OpenSSL release line means rerunning the recorded CLI cases and the differential suite against it.
- 3.5 LTS behavior is not a goal for now. If users need it later, a conformance layer for the LTS line can reproduce 3.5's output where it differs, and the recorded differences are its starting list.
