# ASN.1 / DER Lens & TLV Diff (`asn1-lens`)

A zero-dependency Cloudflare Worker for decoding, inspecting, and structurally diffing ASN.1 DER, PEM, X.509, and SPKI payloads.

## Features
- **Multi-format Input**: Auto-detects PEM blocks, Hex strings (with optional `0x`, `:`, or spaces), Base64, and Base64URL.
- **Full TLV Parser**: Decodes Universal, Application, Context-Specific, and Private tags with strict DER length validation.
- **OID Resolution**: Maps common cryptographic and X.509 OIDs (`rsaEncryption`, `ecPublicKey`, `prime256v1`, `id-Ed25519`, `commonName`, `subjectAltName`, etc.).
- **Structural TLV Diff**: Compare two keys or certificates side-by-side to spot added, removed, or changed fields.

## API Endpoints
- `GET /health` -> `{"ok":true}`
- `POST /api/decode` -> `{ "input": "..." }` returns parsed TLV tree and metadata.
- `POST /api/diff` -> `{ "left": "...", "right": "..." }` returns path-by-path structural diff.