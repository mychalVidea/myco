# MYCO Vault

> **Zero-dependency military-grade encrypted log vault, Brotli compressor, and real-time log manager.**

[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-blue.svg)](package.json)
[![Encryption](https://img.shields.io/badge/cipher-AES--256--GCM%20%2B%20ChaCha20--Poly1305-blueviolet.svg)](src/core/crypto.js)
[![Compression](https://img.shields.io/badge/compression-Brotli%20COL4-orange.svg)](src/core/compressor.js)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

MYCO Vault is a lightweight, ultra-secure, and highly optimized log archiving and monitoring system. It continuously collects logs from application files, wildcards, directories, and UDP syslog streams, packs them into a high-density columnar binary format (**COL4**), compresses them with **Brotli**, and encrypts them with a **Dual-Layer AEAD cryptographic shield** (`AES-256-GCM` + `ChaCha20-Poly1305`).

---

## Features

- **Dual-Layer AEAD Encryption**:
  - Inner Layer: Hardware-accelerated `AES-256-GCM` (AES-NI).
  - Outer Layer: Constant-time `ChaCha20-Poly1305`.
  - Keys derived via `HKDF-SHA512` from your master secret + per-container random 16-byte salt.
  - Tamper-evident authentication tags and constant-time key verification.
- **COL4 Columnar Binary Format & Brotli**:
  - Inter-arrival delta timestamp encoding ($\Delta t_i = t_i - t_{i-1}$).
  - Sub-byte bit-packing (5-bit source ID + 3-bit log level in 1 byte).
  - Dynamic source dictionary per chunk + LEB128 varints.
  - Achieves **80% to 99.5% space savings** on structured production logs (COL4 + Brotli Q11).
- **Zero External Runtime Dependencies**:
  - Built 100% on Node.js native primitives (`crypto`, `zlib`, `fs`, `http`, `dgram`).
- **Embedded Web Viewer UI**:
  - Real-time Server-Sent Events (SSE) live log tailing, search, level filtering, container inspection, and `.log` export.
- **Agent-Ready & Scriptable CLI**:
  - One-command non-interactive setup (`myco init`), readiness diagnostics (`myco doctor --json`), zero-crypto inspection (`myco status --json`), stdin piping (`myco pack -`), and clean `--json` output across every command.

---

## Quick Start

### 1. Clone
```bash
git clone https://github.com/mychalVidea/myco.git
cd myco
```

### 2. One-Command Setup
```bash
node bin/myco.js init --source ./app.log
```
This generates a cryptographically secure 256-bit key, writes `myco.config.json` with restrictive permissions (`0600`), and creates `./vault`.

### 3. Verify Readiness
```bash
node bin/myco.js doctor
```

### 4. Start Collector & Web UI
```bash
# Start daemon (Collector + Web UI on http://127.0.0.1:8080)
node bin/myco.js daemon

# Or run just the standalone Web Viewer
node bin/myco.js ui --port 8080
```

---

## AI Agent & Automation Guide

MYCO Vault is designed so humans, CI pipelines, and AI coding agents can set it up and operate it reliably without interactive prompts.

### Non-Interactive Setup Flow
```bash
# 1. Initialize config + 256-bit secret + vault directory (secret is NOT printed unless --show-secret)
node bin/myco.js init --source ./server/logs/latest.log --vault ./vault --json

# 2. Verify environment, config, secret, vault writability, and sources (exit 0 = ready, 1 = blocked)
node bin/myco.js doctor --json

# 3. Inspect encrypted vault footprint & compression ratios (no secret required)
node bin/myco.js status ./vault --json

# 4. Pack a file or piped stdin directly into the vault
node bin/myco.js pack ./app.log --source app --json
echo "[ERROR] database timeout" | node bin/myco.js pack - --source api --out ./vault --json

# 5. Query or tail decrypted records as JSON (-s is always --secret)
node bin/myco.js query ./vault --level ERROR --query "timeout" --since "2026-09-01T00:00:00Z" --json
node bin/myco.js tail ./vault --limit 25 --json

# 6. Export decrypted archive back to plain text
node bin/myco.js unpack ./vault/vault-2026-09-22.myco --out ./restored.log --json
```

### Automation Contract
- **`--json` mode**: Emits strictly valid JSON on `stdout` (no ANSI colors, banners, or progress logs). On failure, prints `{ "ok": false, "error": "..." }` and exits with code `1` (or `2` for unknown commands).
- **Clean `stdout` for `unpack` & `keygen --raw`**: `myco unpack <file.myco>` without `--out` writes only decrypted log lines to `stdout`; `myco keygen --raw` writes only the 64-character hex key.
- **Secret safety**: `myco init --json` omits `vaultSecret` from output by default so secrets are not leaked into agent logs or CI transcripts (pass `--show-secret` only if you explicitly need it printed).
- **`.env` auto-loading**: Values in `./.env` are loaded automatically without overriding already-exported shell environment variables. `VAULT_SECRET` overrides placeholder or missing secrets in config files.
- **No accidental example fallback**: The CLI never auto-loads `myco.config.example.json`.

---

## Real-World Production Benchmarks

MYCO Vault is battle-tested in 24/7 production workloads (Minecraft SMP servers, Discord bots, Nginx proxies, and authentication gateways).

### Production Storage Footprint (6.47 Million Logs)

| Metric | Raw Plain-Text Logs | MYCO Encrypted Vault | Impact / Efficiency |
| :--- | :--- | :--- | :--- |
| **Total Log Volume** | **815.43 MB** | **3.84 MB** | **99.5% Disk Space Saved** |
| **Overall Compression** | `1.00x` | **`212.4x`** | **212x denser storage** |
| **Total Indexed Records** | 6,475,883 lines | 6,475,883 lines | 100% zero-loss fidelity |
| **Security Standard** | Plaintext (Unsafe) | Dual AEAD (`AES` + `ChaCha20`) | Tamper-proof |

### Real Container Examples from Production

| Daily Container Archive | Log Records | Raw Size (Est.) | Vault Size on Disk | Ratio | Space Saved |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault-2026-09-21.myco` | **306,283 logs** | ~47.9 MB | **80.6 KB** | **594.37x** | **99% saved** |
| `vault-2026-09-16.myco` | **289,820 logs** | ~29.5 MB | **101.4 KB** | **290.87x** | **99% saved** |
| `vault-2026-09-15.myco` | **190,894 logs** | ~21.9 MB | **122.8 KB** | **178.28x** | **99% saved** |
| `vault-2026-09-20.myco` | **66,597 logs** | ~7.3 MB | **197.8 KB** | **37.16x** | **97% saved** |
| `vault-2026-09-22.myco` *(Live)* | **21,178 logs** | ~2.7 MB | **633.8 KB** | **4.38x** | **77% saved** |

> [!NOTE]
> The **99.5% storage reduction (~212x to ~594x)** reflects real-world structured server logs (repetitive thread prefixes, recurring levels, clustered timestamps, dictionary strings). On arbitrary unstructured data, compression reflects standard Brotli ratios.

---

## Configuration Guide

MYCO Vault looks for configuration in:
1. File passed via `--config <path>`
2. Path in `MYCO_CONFIG` environment variable
3. `./myco.config.json` in the working directory
4. `./config.json`

### Example `myco.config.json`

```json
{
  "vaultSecret": "your-256-bit-hex-secret-or-passphrase",
  "vaultDir": "./vault",
  "rotation": "daily",
  "compression": {
    "liveQuality": 7,
    "batchQuality": 11
  },
  "flush": {
    "maxRecords": 500,
    "maxBytes": 65536,
    "intervalMs": 5000
  },
  "sources": [
    {
      "id": "app-logs",
      "name": "Application Logs",
      "path": "./logs/app.log",
      "enabled": true
    },
    {
      "id": "pm2-apps",
      "name": "PM2 Process Logs",
      "path": "~/.pm2/logs/*.log",
      "enabled": true
    },
    {
      "id": "syslog-listener",
      "name": "UDP Syslog Listener",
      "type": "udp",
      "port": 5140,
      "host": "127.0.0.1",
      "enabled": false
    }
  ],
  "filters": {
    "stripAnsi": true,
    "collapseDuplicates": true,
    "ignoreRegex": [
      "^\\s*$",
      "\\[DEBUG\\] KeepAlive",
      "GET /healthz 200"
    ]
  },
  "ui": {
    "enabled": true,
    "port": 8080,
    "host": "127.0.0.1",
    "corsOrigins": []
  }
}
```

### Configuration Options Reference

| Section | Property | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Root** | `vaultSecret` | `string` | *(Required)* | Master encryption key or passphrase. Overridden by `VAULT_SECRET` env when missing or placeholder. |
| | `vaultDir` | `string` | `"./vault"` | Directory where encrypted `.myco` containers are saved. |
| | `rotation` | `string` | `"daily"` | `"daily"` (`vault-YYYY-MM-DD.myco`) or `"hourly"` (`vault-YYYY-MM-DD-HH.myco`). |
| **`compression`** | `liveQuality` | `number` | `7` | Brotli quality (0–11) for streaming logs. |
| | `batchQuality` | `number` | `11` | Brotli quality for batch pack operations. |
| **`flush`** | `maxRecords` | `number` | `500` | Flush chunk once buffer reaches this record count. |
| | `maxBytes` | `number` | `65536` | Flush chunk once buffer exceeds this raw byte size (64 KB). |
| | `intervalMs` | `number` | `5000` | Maximum time (ms) to hold records in RAM before writing. |
| **`sources[]`** | `name` / `id` | `string` | `"source"` | Identifier tagged to every log entry from this source. |
| | `path` | `string` | — | File, directory, or wildcard glob (supports `~` expansion). |
| | `type` | `string` | `"file"` | `"file"` or `"udp"` / `"syslog"`. (File sources with `"preset": "syslog"` are correctly watched as files.) |
| | `port` / `host` | `number`/`string` | `5140` / `"127.0.0.1"` | UDP port & host for Syslog listener. |
| | `enabled` | `boolean` | `true` | Disable source without deleting it. |
| | `tail` | `boolean` | `true` | Capture only new lines while running (`false` reads from start). |
| **`filters`** | `stripAnsi` | `boolean` | `true` | Strip terminal ANSI color codes. |
| | `collapseDuplicates` | `boolean` | `true` | Collapse rapid duplicate lines with `[Repeated N times]`. |
| | `ignoreRegex` | `string[]` | `[]` | Regex patterns dropped before storage. |
| **`ui`** | `enabled` | `boolean` | `true` | Launch embedded Web Viewer alongside daemon. |
| | `port` | `number` | `8080` | Web server port. |
| | `host` | `string` | `"127.0.0.1"` | Web server bind address. |
| | `corsOrigins` | `string[]` | `[]` | Optional extra allowed CORS origins (`localhost` / `127.0.0.1` are allowed by default). |

---

## Environment Variables

| Variable | Description | Example |
| :--- | :--- | :--- |
| `VAULT_SECRET` | Master encryption key (fallback: `MYCO_SECRET`) | `your-64-char-hex-key` |
| `VAULT_DIR` | Directory containing `.myco` containers | `/var/log/vault` |
| `PORT` | Web UI HTTP port (default: `8080`) | `8080` |
| `MYCO_CONFIG` | Path to custom configuration JSON file | `/etc/myco/config.json` |
| `NO_COLOR` | Disable ANSI colors in terminal output | `1` |

---

## CLI Commands Reference

| Command | Usage & Key Flags | Purpose |
| :--- | :--- | :--- |
| `init` | `myco init [--out file] [--vault dir] [--source path]... [--force] [--show-secret] [--json]` | Non-interactive setup (writes config `0600`, generates key, creates vault dir) |
| `doctor` | `myco doctor [--config file] [--vault dir] [--json]` | Checks Node.js, config, secret strength, vault writability & sources |
| `status` | `myco status [vaultDir] [--json]` | Fast header-only inspection of containers & compression ratios (no secret needed) |
| `keygen` | `myco keygen [--raw] [--json]` | Generate a random 256-bit encryption key |
| `daemon` | `myco daemon [--config file] [--vault dir] [--port n] [--host addr]` | Run collector daemon + embedded Web Viewer |
| `ui` | `myco ui [--port n] [--host addr] [--vault dir] [-s key]` | Run standalone Web Viewer |
| `pack` | `myco pack <file\|dir\|-> [--out dest] [--source name] [--mode fast\|balanced\|max] [--json]` | Encrypt & compress logs or piped stdin into `.myco` |
| `unpack` | `myco unpack <container.myco> [--out file\|dir] [-s key] [--json]` | Decrypt `.myco` to a file or clean stdout |
| `query` | `myco query [vaultDir] [-s key] [-q text] [-l levels] [--source csv] [--since ts] [--until ts] [--limit n] [--json]` | Search decrypted records across containers |
| `tail` | `myco tail [vaultDir] [-s key] [--limit n] [-l levels] [--source csv] [--json]` | Print latest decrypted records |

> Note: `-s` is exclusively `--secret`. Always use `--source` to filter or label log sources.

---

## Embedded Web Viewer

The zero-dependency embedded web interface (`http://127.0.0.1:8080`) provides:
- **Log Explorer & Search**: Filter by level (`ERROR`, `WARN`, `INFO`, `DEBUG`), target container, live debounced search, and `.txt` export.
- **Live Stream**: Real-time Server-Sent Events (SSE) feed from collector to browser.
- **Containers Archive**: Daily/hourly archive list with exact disk footprint, compression ratio, inspection, and plain-text download.
- **Packer & Standalone Decryptor**: Encrypt pasted/dropped logs or decrypt `.myco` archives in the browser.

---

## Binary Format (COL4)

Each `.myco` file contains a 37-byte container header followed by independent binary chunk blocks (`CBLK`):

```text
Container File Layout:
+-------------------------------------------------------------------------+
| MAGIC (4B 'MYCO') | VER (1B) | SALT (16B) | CHECK_TAG (16B HMAC-SHA256) |
+-------------------------------------------------------------------------+
| CHUNK 1 [MAGIC (4B 'CBLK') | RAW_LEN (4B) | CMP_LEN (4B) | DUAL_AEAD]   |
+-------------------------------------------------------------------------+
| CHUNK 2 [MAGIC (4B 'CBLK') | RAW_LEN (4B) | CMP_LEN (4B) | DUAL_AEAD]   |
+-------------------------------------------------------------------------+
```

1. **Inner Layer**: `AES-256-GCM` with random 12-byte IV per chunk + 16-byte authentication tag.
2. **Outer Layer**: `ChaCha20-Poly1305` with random 12-byte IV per chunk + 16-byte authentication tag.
3. Decryption fails in constant-time if the file has been modified, corrupted, or if an incorrect secret is supplied.

---

## Testing

```bash
npm test
```

Verifies Dual AEAD encryption/decryption, header tamper/wrong-key rejection, Brotli roundtrip, COL4 columnar encoding, `VaultWriter`/`VaultReader` queries, `packFiles`/`unpackVault`, end-to-end CLI automation (`init`, `doctor --json`, `keygen --raw`, `pack` file & stdin, `status --json`, `query --json`, `unpack --json`), and collector source classification.

---

## Ecosystem, Extensions & Contributing

The **COL4 binary specification** and **Dual-Layer AEAD container architecture** are open, unpatented, and designed for interoperability (middleware sinks, Docker/Kubernetes sidecars, ports in Rust/Go/Python, IDE extensions, and metrics exporters).

### Author's Note

> I learned programming primarily in **Java** and **JavaScript**, which is why MYCO Vault is implemented natively in zero-dependency Node.js JavaScript. I would love to see the community expand this concept into other languages and environments — feel free to fork, expand, and build on top of it!

---

## License

[MIT](LICENSE) © [mychalVidea](https://github.com/mychalVidea)
