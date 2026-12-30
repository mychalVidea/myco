#!/usr/bin/env node

/**
 * MYCO Vault - Zero-Dependency Encrypted Log Container & Manager CLI
 */

const fs = require('fs');
const path = require('path');
const {
    VaultWriter,
    VaultReader,
    Collector,
    ViewerServer,
    packFiles,
    unpackVault,
    queryVault,
    generateKey,
    format: mycoFormat
} = require('../src/index');

const pkg = require('../package.json');

const PLACEHOLDER_SECRETS = new Set([
    'change-this-to-your-strong-secret-key',
    'change-this-to-a-strong-256-bit-key',
    'my-super-secret-vault-key-change-me',
    'your-super-secret-password-or-leave-in-env',
    'your-256-bit-hex-secret-or-passphrase'
]);

const BOOLEAN_FLAGS = new Set([
    'help',
    'version',
    'json',
    'raw',
    'force',
    'show-secret',
    'ui'
]);

// ANSI Colors (disabled automatically when stdout is not a TTY or --json is used)
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const colors = {
    reset: useColor ? '\x1b[0m' : '',
    bold: useColor ? '\x1b[1m' : '',
    dim: useColor ? '\x1b[2m' : '',
    blue: useColor ? '\x1b[38;2;10;103;229m' : '',
    cyan: useColor ? '\x1b[36m' : '',
    green: useColor ? '\x1b[38;2;33;222;0m' : '',
    red: useColor ? '\x1b[38;2;245;21;21m' : '',
    yellow: useColor ? '\x1b[33m' : '',
    magenta: useColor ? '\x1b[35m' : '',
    gray: useColor ? '\x1b[90m' : ''
};

let jsonMode = false;

function printBanner() {
    console.log(`${colors.blue}${colors.bold}MYCO Vault${colors.reset} ${colors.gray}v${pkg.version}${colors.reset} - ${colors.dim}Encrypted Brotli Log Container${colors.reset}`);
}

function printJson(obj) {
    process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
}

function fail(message, exitCode = 1) {
    if (jsonMode) {
        printJson({ ok: false, error: message });
    } else {
        console.error(`${colors.red}Error:${colors.reset} ${message}`);
    }
    process.exit(exitCode);
}

function printHelp() {
    printBanner();
    console.log(`
${colors.bold}USAGE:${colors.reset}
  myco <command> [options]

${colors.bold}COMMANDS:${colors.reset}
  ${colors.blue}init${colors.reset}      Create config file, generate 256-bit key, and prepare vault directory
  ${colors.blue}doctor${colors.reset}    Check Node.js, config, secret, vault directory, and source paths
  ${colors.blue}status${colors.reset}    Inspect vault containers and compression ratios (no secret needed)
  ${colors.blue}daemon${colors.reset}    Start log collection daemon & embedded web UI
  ${colors.blue}ui${colors.reset}        Launch standalone embedded web viewer
  ${colors.blue}pack${colors.reset}      Encrypt and compress a log file, directory, or stdin (-) into .myco
  ${colors.blue}unpack${colors.reset}    Decrypt and extract a .myco container to a file or stdout
  ${colors.blue}query${colors.reset}     Search decrypted records across vault containers
  ${colors.blue}tail${colors.reset}      Display latest decrypted log records
  ${colors.blue}keygen${colors.reset}    Generate a cryptographically secure 256-bit encryption key
  ${colors.blue}help${colors.reset}      Show help and usage guide

${colors.bold}GLOBAL OPTIONS:${colors.reset}
  -c, --config <file>     Path to configuration JSON (default: myco.config.json)
  -s, --secret <key>      Master encryption key (or set VAULT_SECRET env / .env)
  -v, --vault <dir>       Path to vault directory (default: ./vault)
      --json              Emit machine-readable JSON on stdout (no banners/colors)
  -h, --help              Show help information
      --version           Show version number

${colors.bold}COMMAND OPTIONS:${colors.reset}
  init:   --out <file> --vault <dir> --source <path> (repeatable/csv) --force --show-secret
  doctor: --config <file> --vault <dir>
  status: [vaultDir]
  pack:   <file.log|dir|-> [--out <vaultDir|.myco>] [--source <name>] [--mode fast|balanced|max]
  unpack: <container.myco> [--out <file.log|dir>]
  query:  [vaultDir] [--query|-q <text>] [--level|-l <csv>] [--source <csv>]
          [--since <ISO|ms>] [--until <ISO|ms>] [--limit <n>]
  tail:   [vaultDir] [--limit <n>] [--level|-l <csv>] [--source <csv>]
  keygen: [--raw] [--json]
  ui:     [--port <n>] [--host <addr>]

${colors.bold}EXAMPLES:${colors.reset}
  ${colors.dim}# Non-interactive setup for humans and AI agents${colors.reset}
  myco init --source ./app.log --json
  myco doctor --json

  ${colors.dim}# Generate a bare 256-bit secret key${colors.reset}
  export VAULT_SECRET="$(myco keygen --raw)"

  ${colors.dim}# Encrypt a log file or piped stdin into configured vaultDir${colors.reset}
  myco pack ./server.log --source server --json
  echo "[ERROR] boom" | myco pack - --source stdin-app --out ./vault --json

  ${colors.dim}# Check container health & compression without decrypting${colors.reset}
  myco status ./vault --json

  ${colors.dim}# Query errors in JSON format (-s is always --secret)${colors.reset}
  myco query ./vault -s "$VAULT_SECRET" --level ERROR --query "timeout" --json
`);
}

/**
 * Zero-dependency .env loader (does not overwrite existing process.env entries)
 */
function loadDotEnv(filePath = '.env') {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) return;
    try {
        const content = fs.readFileSync(resolved, 'utf8');
        for (const rawLine of content.split(/\r?\n/)) {
            const line = rawLine.trim();
            if (!line || line.startsWith('#')) continue;
            const eqIdx = line.indexOf('=');
            if (eqIdx <= 0) continue;
            const key = line.slice(0, eqIdx).trim();
            if (!key || Object.prototype.hasOwnProperty.call(process.env, key)) continue;
            let val = line.slice(eqIdx + 1).trim();
            if (
                (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
                (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
            ) {
                val = val.slice(1, -1);
            }
            process.env[key] = val;
        }
    } catch {
        // Ignore unreadable .env silently
    }
}

/**
 * Lightweight CLI argument parser supporting repeatable flags (e.g. --source)
 */
function parseArgs(args) {
    const parsed = {
        command: args[0] || 'help',
        flags: {},
        multiFlags: {},
        positionals: []
    };

    const setFlag = (key, val) => {
        parsed.flags[key] = val;
        if (!parsed.multiFlags[key]) parsed.multiFlags[key] = [];
        parsed.multiFlags[key].push(val);
    };

    for (let i = 1; i < args.length; i++) {
        const arg = args[i];
        if (arg === '-') {
            parsed.positionals.push('-');
            continue;
        }
        if (arg.startsWith('--')) {
            const eqIdx = arg.indexOf('=');
            if (eqIdx !== -1) {
                setFlag(arg.slice(2, eqIdx), arg.slice(eqIdx + 1));
            } else {
                const key = arg.slice(2);
                const next = args[i + 1];
                if (!BOOLEAN_FLAGS.has(key) && next !== undefined && (next === '-' || !next.startsWith('-'))) {
                    setFlag(key, next);
                    i++;
                } else {
                    setFlag(key, true);
                }
            }
        } else if (arg.startsWith('-') && arg.length > 1) {
            const key = arg.slice(1);
            const next = args[i + 1];
            if (key === 'h') {
                setFlag('help', true);
            } else if (next !== undefined && (next === '-' || !next.startsWith('-'))) {
                setFlag(key, next);
                i++;
            } else {
                setFlag(key, true);
            }
        } else {
            parsed.positionals.push(arg);
        }
    }

    return parsed;
}

function isPlaceholderSecret(val) {
    return typeof val === 'string' && PLACEHOLDER_SECRETS.has(val.trim());
}

/**
 * Load configuration from explicit file, MYCO_CONFIG, ./myco.config.json, or ./config.json.
 * Never auto-loads myco.config.example.json.
 */
function loadConfig(explicitFile = null) {
    const candidates = [];
    if (explicitFile) candidates.push(path.resolve(explicitFile));
    if (process.env.MYCO_CONFIG) candidates.push(path.resolve(process.env.MYCO_CONFIG));
    candidates.push(path.resolve('myco.config.json'));
    candidates.push(path.resolve('config.json'));

    let loaded = null;
    let configPath = null;
    let parseError = null;

    for (const cand of candidates) {
        if (fs.existsSync(cand)) {
            configPath = cand;
            try {
                loaded = JSON.parse(fs.readFileSync(cand, 'utf8'));
            } catch (e) {
                parseError = `Failed to parse ${cand}: ${e.message}`;
                if (!jsonMode) {
                    console.warn(`${colors.yellow}Warning: ${parseError}${colors.reset}`);
                }
            }
            break;
        }
    }

    const config = loaded && typeof loaded === 'object' ? loaded : {};
    const envSecret = process.env.VAULT_SECRET || process.env.MYCO_SECRET || null;
    const fileSecret = config.vaultSecret || config.secret || null;

    // Prefer env secret when file secret is missing or still a placeholder
    config.vaultSecret = (!fileSecret || isPlaceholderSecret(fileSecret)) && envSecret
        ? envSecret
        : (fileSecret || envSecret || null);
    config.vaultDir = config.vaultDir || process.env.VAULT_DIR || './vault';
    config.rotation = config.rotation || 'daily';
    config.configPath = configPath;
    config.parseError = parseError;

    return config;
}

function parseCsvFlag(raw) {
    if (typeof raw !== 'string') return undefined;
    const parts = raw.split(',').map(s => s.trim()).filter(Boolean);
    return parts.length > 0 ? parts : undefined;
}

function parseTimestamp(raw, flagName) {
    if (raw === undefined || raw === true) return undefined;
    const str = String(raw).trim();
    if (!str) return undefined;
    if (/^\d+$/.test(str)) return Number(str);
    const ms = Date.parse(str);
    if (Number.isNaN(ms)) {
        throw new Error(`Invalid timestamp for ${flagName}: "${str}" (expected ISO date or epoch ms).`);
    }
    return ms;
}

function collectVaultStatus(targetDir) {
    const resolvedDir = path.resolve(targetDir);
    const exists = fs.existsSync(resolvedDir);
    let files = [];
    let totalSizeBytes = 0;
    let totalRawBytes = 0;
    const todayName = mycoFormat.formatVaultFilename(new Date(), 'daily');

    if (exists) {
        files = fs.readdirSync(resolvedDir)
            .filter(f => f.endsWith('.myco'))
            .map(f => {
                const filePath = path.join(resolvedDir, f);
                const stat = fs.statSync(filePath);
                const info = VaultReader.fastInspect(filePath);
                totalSizeBytes += stat.size;
                totalRawBytes += info.rawBytes;
                const d = mycoFormat.parseVaultDate(f);
                return {
                    name: f,
                    sizeBytes: stat.size,
                    rawBytes: info.rawBytes,
                    chunkCount: info.chunkCount,
                    compressionRatio: info.compressionRatio,
                    savedPercent: info.savedPercent,
                    isToday: f === todayName,
                    modified: new Date(stat.mtimeMs).toISOString(),
                    date: d ? new Date(d).toISOString() : null
                };
            })
            .sort((a, b) => (a.modified < b.modified ? 1 : -1));
    }

    const totalSavedBytes = Math.max(0, totalRawBytes - totalSizeBytes);
    const overallRatio = totalSizeBytes > 0 && totalRawBytes > 0
        ? (totalRawBytes / totalSizeBytes).toFixed(2)
        : '1.00';
    const overallSavedPercent = totalRawBytes > 0
        ? Math.min(99, Math.round((totalSavedBytes / totalRawBytes) * 100))
        : 0;

    return {
        ok: true,
        vaultDir: resolvedDir,
        exists,
        fileCount: files.length,
        totalSizeBytes,
        totalRawBytes,
        totalSavedBytes,
        overallRatio,
        overallSavedPercent,
        files
    };
}

function readStdinUtf8() {
    return new Promise((resolve, reject) => {
        const chunks = [];
        process.stdin.on('data', chunk => chunks.push(chunk));
        process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        process.stdin.on('error', reject);
    });
}

async function packRawText(rawText, outVaultPath, secret, options = {}) {
    const sourceName = options.source || 'stdin';
    const hasMycoExt = path.extname(outVaultPath).toLowerCase() === '.myco';
    const isDirOut = !hasMycoExt || (fs.existsSync(outVaultPath) && fs.statSync(outVaultPath).isDirectory());
    const vaultDir = isDirOut ? path.resolve(outVaultPath) : path.dirname(path.resolve(outVaultPath));
    const targetFileName = isDirOut
        ? mycoFormat.formatVaultFilename(new Date(), 'daily')
        : path.basename(outVaultPath);

    if (!fs.existsSync(vaultDir)) {
        fs.mkdirSync(vaultDir, { recursive: true });
    }

    const finalVaultPath = path.join(vaultDir, targetFileName);
    const lines = rawText.split(/\r?\n/);
    let recordsPacked = 0;

    const writer = new VaultWriter({
        vaultDir,
        secret,
        rotation: 'daily',
        fileName: targetFileName,
        flushIntervalMs: 100,
        compressMode: options.compressMode || 'balanced'
    });

    for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        writer.write({
            timestamp: Date.now(),
            source: sourceName,
            message: trimmed
        });
        recordsPacked++;
    }

    writer.close();
    const stat = fs.existsSync(finalVaultPath) ? fs.statSync(finalVaultPath) : { size: 0 };

    return {
        vaultPath: finalVaultPath,
        recordsPacked,
        rawBytes: writer.stats.rawBytes,
        storedBytes: stat.size
    };
}

function expandSourceFlagValues(multiFlags) {
    const raw = multiFlags.source || [];
    const items = [];
    for (const entry of raw) {
        if (typeof entry !== 'string') continue;
        for (const part of entry.split(',')) {
            const trimmed = part.trim();
            if (trimmed) items.push(trimmed);
        }
    }
    return items;
}

async function main() {
    loadDotEnv();

    const args = process.argv.slice(2);
    if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
        printHelp();
        process.exit(0);
    }

    if (args.includes('--version')) {
        console.log(`v${pkg.version}`);
        process.exit(0);
    }

    const { command, flags, multiFlags, positionals } = parseArgs(args);
    jsonMode = Boolean(flags.json);

    if (flags.help || command.toLowerCase() === 'help') {
        printHelp();
        process.exit(0);
    }

    if (flags.version || (args.length === 1 && args[0] === '-v')) {
        console.log(`v${pkg.version}`);
        process.exit(0);
    }

    const explicitConfig = typeof flags.config === 'string'
        ? flags.config
        : (typeof flags.c === 'string' ? flags.c : null);
    const config = loadConfig(explicitConfig);

    // -s is exclusively --secret (never collides with --source)
    const secretFlag = typeof flags.secret === 'string'
        ? flags.secret
        : (typeof flags.s === 'string' ? flags.s : null);
    const secret = secretFlag || config.vaultSecret;

    // Never bleed positionals[0] into vaultDir globally
    const vaultFlag = typeof flags.vault === 'string'
        ? flags.vault
        : (typeof flags.v === 'string' ? flags.v : null);
    const vaultDir = vaultFlag || config.vaultDir || './vault';

    switch (command.toLowerCase()) {
        case 'keygen': {
            const key = generateKey();
            if (flags.raw) {
                process.stdout.write(`${key}\n`);
            } else if (jsonMode) {
                printJson({ ok: true, key });
            } else {
                console.log(`\n${colors.green}Generated High-Entropy 256-bit Encryption Key:${colors.reset}`);
                console.log(`\n  ${colors.bold}${key}${colors.reset}\n`);
                console.log(`${colors.gray}Add this to your .env or myco.config.json:${colors.reset}`);
                console.log(`  VAULT_SECRET="${key}"\n`);
            }
            break;
        }

        case 'init': {
            const outFile = path.resolve(typeof flags.out === 'string' ? flags.out : (explicitConfig || 'myco.config.json'));
            const targetVaultDir = path.resolve(vaultFlag || config.vaultDir || './vault');
            const force = Boolean(flags.force);
            const showSecret = Boolean(flags['show-secret']);

            if (fs.existsSync(outFile) && !force) {
                fail(`Config file already exists at ${outFile}. Pass --force to overwrite.`);
            }

            const key = secretFlag || generateKey();
            const sourcePaths = expandSourceFlagValues(multiFlags);
            const sources = sourcePaths.map((p, idx) => {
                const base = path.basename(p.replace(/[*?]/g, '') || `source-${idx + 1}`, path.extname(p));
                const id = (base || `source-${idx + 1}`).toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
                return {
                    id,
                    name: id,
                    path: p,
                    enabled: true,
                    tail: true
                };
            });

            const newConfig = {
                vaultSecret: key,
                vaultDir: path.relative(process.cwd(), targetVaultDir) || './vault',
                rotation: 'daily',
                compression: {
                    liveQuality: 7,
                    batchQuality: 11
                },
                flush: {
                    maxRecords: 500,
                    maxBytes: 65536,
                    intervalMs: 5000
                },
                sources,
                filters: {
                    stripAnsi: true,
                    collapseDuplicates: true,
                    ignoreRegex: ['^\\s*$']
                },
                ui: {
                    enabled: true,
                    port: Number(flags.port || process.env.PORT || 8080),
                    host: typeof flags.host === 'string' ? flags.host : '127.0.0.1'
                }
            };

            const outDir = path.dirname(outFile);
            if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
            fs.writeFileSync(outFile, `${JSON.stringify(newConfig, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
            try {
                fs.chmodSync(outFile, 0o600);
            } catch {
                // Ignore on non-POSIX filesystems
            }

            if (!fs.existsSync(targetVaultDir)) {
                fs.mkdirSync(targetVaultDir, { recursive: true });
            }

            if (jsonMode) {
                const payload = {
                    ok: true,
                    configPath: outFile,
                    vaultDir: targetVaultDir,
                    sources: sources.map(s => ({ id: s.id, path: s.path, enabled: s.enabled })),
                    secretGenerated: !secretFlag
                };
                if (showSecret) payload.vaultSecret = key;
                printJson(payload);
            } else {
                console.log(`${colors.green}Initialized MYCO Vault successfully!${colors.reset}`);
                console.log(`  Config file : ${outFile} (mode 0600)`);
                console.log(`  Vault dir   : ${targetVaultDir}`);
                console.log(`  Sources     : ${sources.length}`);
                if (showSecret) {
                    console.log(`  Secret      : ${key}`);
                } else {
                    console.log(`  Secret      : ${secretFlag ? 'provided via --secret' : 'generated 256-bit key stored in config (hidden)'}`);
                }
                console.log(`\nNext steps:\n  node bin/myco.js doctor\n  node bin/myco.js daemon`);
            }
            break;
        }

        case 'status': {
            const targetDir = positionals[0] || vaultDir;
            const info = collectVaultStatus(targetDir);
            if (jsonMode) {
                printJson(info);
            } else {
                printBanner();
                console.log(`  Vault dir     : ${info.vaultDir} (${info.exists ? 'exists' : 'missing'})`);
                console.log(`  Containers    : ${info.fileCount}`);
                console.log(`  Stored size   : ${(info.totalSizeBytes / 1024).toFixed(1)} KB`);
                console.log(`  Raw log size  : ${(info.totalRawBytes / 1024).toFixed(1)} KB`);
                console.log(`  Compression   : ${info.overallRatio}x (${info.overallSavedPercent}% saved)`);
                if (info.files.length > 0) {
                    console.log('\nContainers:');
                    for (const f of info.files) {
                        const tag = f.isToday ? ` ${colors.green}(today)${colors.reset}` : '';
                        console.log(`  - ${f.name}${tag}: ${(f.sizeBytes / 1024).toFixed(1)} KB (${f.compressionRatio}x, ${f.chunkCount} chunks)`);
                    }
                }
            }
            break;
        }

        case 'doctor': {
            const checks = [];
            const errors = [];
            const warnings = [];

            const nodeMajor = Number(process.versions.node.split('.')[0]);
            const nodeOk = nodeMajor >= 18;
            checks.push({ name: 'node_version', ok: nodeOk, detail: process.version });
            if (!nodeOk) errors.push(`Node.js >= 18 required (found ${process.version}).`);

            const cfgExists = Boolean(config.configPath && fs.existsSync(config.configPath));
            const cfgValid = cfgExists && !config.parseError;
            checks.push({
                name: 'config_file',
                ok: cfgValid,
                detail: config.parseError || config.configPath || 'not found (run `myco init`)'
            });
            if (config.parseError) errors.push(config.parseError);
            else if (!cfgExists) warnings.push('No config file found. Run `myco init` or provide --config / VAULT_SECRET.');

            const hasSecret = Boolean(secret);
            const placeholder = hasSecret && isPlaceholderSecret(secret);
            const secretOk = hasSecret && !placeholder;
            checks.push({
                name: 'vault_secret',
                ok: secretOk,
                detail: !hasSecret ? 'missing' : (placeholder ? 'example placeholder secret detected' : 'configured')
            });
            if (!hasSecret) errors.push('VAULT_SECRET is not set and config has no vaultSecret.');
            else if (placeholder) warnings.push('vaultSecret is still an example placeholder. Generate a real key with `myco keygen --raw`.');

            const resolvedVault = path.resolve(vaultDir);
            let vaultWritable = false;
            const vaultExists = fs.existsSync(resolvedVault);
            if (vaultExists) {
                try {
                    fs.accessSync(resolvedVault, fs.constants.R_OK | fs.constants.W_OK);
                    vaultWritable = true;
                } catch {
                    vaultWritable = false;
                }
            } else {
                const parent = path.dirname(resolvedVault);
                try {
                    fs.accessSync(parent, fs.constants.W_OK);
                    vaultWritable = true;
                } catch {
                    vaultWritable = false;
                }
            }
            checks.push({
                name: 'vault_dir',
                ok: vaultWritable,
                detail: `${resolvedVault} (${vaultExists ? (vaultWritable ? 'writable' : 'not writable') : (vaultWritable ? 'will be created on write' : 'parent not writable')})`
            });
            if (!vaultWritable) errors.push(`Vault directory is not writable: ${resolvedVault}`);

            const sources = Array.isArray(config.sources) ? config.sources : [];
            const sourceChecks = sources.map(src => {
                const name = src.name || src.id || 'source';
                if (src.enabled === false) {
                    return { name, enabled: false, type: src.type || 'file', ok: true, detail: 'disabled' };
                }
                const isUdp = src.type === 'udp' || src.type === 'syslog' || (!src.path && Boolean(src.port));
                if (isUdp) {
                    return { name, enabled: true, type: 'udp', ok: true, detail: `udp://${src.host || '127.0.0.1'}:${src.port || 5140}` };
                }
                if (!src.path) {
                    return { name, enabled: true, type: 'file', ok: false, detail: 'missing path' };
                }
                const expanded = src.path.startsWith('~/') && process.env.HOME
                    ? path.join(process.env.HOME, src.path.slice(2))
                    : src.path;
                const baseDir = expanded.includes('*') || expanded.includes('?')
                    ? path.dirname(path.resolve(expanded))
                    : path.resolve(expanded);
                const exists = fs.existsSync(baseDir);
                if (!exists) warnings.push(`Source "${name}" target does not exist yet: ${baseDir}`);
                return { name, enabled: true, type: 'file', ok: exists, detail: baseDir };
            });

            const ready = errors.length === 0;
            const report = {
                ok: ready,
                nodeVersion: process.version,
                configPath: config.configPath || null,
                vaultDir: resolvedVault,
                checks,
                sources: sourceChecks,
                warnings,
                errors
            };

            if (jsonMode) {
                printJson(report);
            } else {
                printBanner();
                console.log('\nChecks:');
                for (const c of checks) {
                    const mark = c.ok ? `${colors.green}OK${colors.reset}` : `${colors.red}FAIL${colors.reset}`;
                    console.log(`  [${mark}] ${c.name}: ${c.detail}`);
                }
                if (sourceChecks.length > 0) {
                    console.log('\nSources:');
                    for (const s of sourceChecks) {
                        const mark = !s.enabled
                            ? `${colors.gray}OFF${colors.reset}`
                            : (s.ok ? `${colors.green}OK${colors.reset}` : `${colors.yellow}WAIT${colors.reset}`);
                        console.log(`  [${mark}] ${s.name} (${s.type}): ${s.detail}`);
                    }
                }
                if (warnings.length > 0) {
                    console.log('\nWarnings:');
                    for (const w of warnings) console.log(`  ${colors.yellow}-${colors.reset} ${w}`);
                }
                if (errors.length > 0) {
                    console.log('\nErrors:');
                    for (const e of errors) console.log(`  ${colors.red}-${colors.reset} ${e}`);
                }
                console.log(`\nResult: ${ready ? `${colors.green}READY${colors.reset}` : `${colors.red}NOT READY${colors.reset}`}`);
            }

            if (!ready) process.exit(1);
            break;
        }

        case 'daemon': {
            printBanner();
            if (!secret) {
                fail('Master secret key is required to start collector daemon. Set VAULT_SECRET or run `myco init`.');
            }

            console.log(`${colors.blue}Initializing MYCO Collector Daemon...${colors.reset}`);
            console.log(`${colors.gray}Vault Directory: ${path.resolve(vaultDir)}${colors.reset}`);
            if (config.configPath) {
                console.log(`${colors.gray}Config Source:   ${config.configPath}${colors.reset}`);
            }

            const collector = new Collector({
                vaultDir,
                secret,
                rotation: config.rotation || 'daily',
                flushIntervalMs: config.flush?.intervalMs || config.flushIntervalMs || 5000,
                maxBatchRecords: config.flush?.maxRecords || 500,
                maxBatchBytes: config.flush?.maxBytes || 65536,
                compressMode: config.compression?.liveQuality ? (config.compression.liveQuality >= 9 ? 'max' : 'fast') : 'fast',
                sources: config.sources || [],
                filters: config.filters || {}
            });

            collector.start();

            let uiServer = null;
            if (config.ui?.enabled !== false && (flags.ui || config.ui)) {
                const uiPort = Number(flags.port || process.env.PORT || config.ui?.port || 8080);
                const uiHost = typeof flags.host === 'string' ? flags.host : (config.ui?.host || '127.0.0.1');
                uiServer = new ViewerServer({
                    port: uiPort,
                    host: uiHost,
                    vaultDir,
                    defaultSecret: secret,
                    corsOrigins: config.ui?.corsOrigins
                });

                collector.onRecordBroadcast = (record) => {
                    uiServer.broadcastRecord(record);
                };

                await uiServer.start();
                console.log(`${colors.green}Web Viewer UI: http://${uiHost}:${uiPort}${colors.reset}`);
            }

            console.log(`\n${colors.green}MYCO Daemon running. Press Ctrl+C to stop safely.${colors.reset}\n`);

            const shutdown = () => {
                console.log(`\n${colors.yellow}Shutting down MYCO Vault...${colors.reset}`);
                collector.stop();
                if (uiServer) uiServer.stop();
                process.exit(0);
            };

            process.on('SIGINT', shutdown);
            process.on('SIGTERM', shutdown);
            break;
        }

        case 'ui': {
            printBanner();
            const uiPort = Number(flags.port || process.env.PORT || config.ui?.port || 8080);
            const uiHost = typeof flags.host === 'string' ? flags.host : (config.ui?.host || '127.0.0.1');
            const server = new ViewerServer({
                port: uiPort,
                host: uiHost,
                vaultDir,
                defaultSecret: secret || '',
                corsOrigins: config.ui?.corsOrigins
            });

            await server.start();
            console.log(`${colors.green}Web Viewer active at:${colors.reset} ${colors.bold}http://${uiHost}:${uiPort}${colors.reset}`);
            console.log(`${colors.gray}Target vault: ${path.resolve(vaultDir)}${colors.reset}\n`);

            process.on('SIGINT', () => {
                console.log('\nStopping Web Viewer...');
                server.stop();
                process.exit(0);
            });
            break;
        }

        case 'pack': {
            const input = positionals[0];
            if (!input) {
                fail('Please specify input file, directory, or `-` for stdin.');
            }
            if (!secret) {
                fail('Secret key is required to encrypt container.');
            }

            const outPath = typeof flags.out === 'string'
                ? flags.out
                : (typeof flags.o === 'string' ? flags.o : vaultDir);
            const compressMode = typeof flags.mode === 'string' ? flags.mode : 'balanced';
            const sourceName = typeof flags.source === 'string'
                ? flags.source
                : (input === '-' ? 'stdin' : path.basename(input, path.extname(input)));

            if (!jsonMode) {
                console.log(`${colors.blue}Packing and encrypting:${colors.reset} ${input === '-' ? 'stdin' : input} -> ${outPath}`);
            }

            const result = input === '-'
                ? await packRawText(await readStdinUtf8(), outPath, secret, { source: sourceName, compressMode })
                : await packFiles(input, outPath, secret, { source: sourceName, compressMode });

            const savedPercent = result.rawBytes > 0
                ? Number(((1 - (result.storedBytes / result.rawBytes)) * 100).toFixed(1))
                : 0;

            if (jsonMode) {
                printJson({
                    ok: true,
                    vaultPath: result.vaultPath,
                    source: sourceName,
                    recordsPacked: result.recordsPacked,
                    rawBytes: result.rawBytes,
                    storedBytes: result.storedBytes,
                    savedPercent
                });
            } else {
                console.log(`\n${colors.green}Pack completed successfully!${colors.reset}`);
                console.log(`  Target Container: ${result.vaultPath}`);
                console.log(`  Records Packed:   ${result.recordsPacked.toLocaleString()}`);
                console.log(`  Raw Text Size:    ${(result.rawBytes / 1024).toFixed(1)} KB`);
                console.log(`  Encrypted Size:   ${(result.storedBytes / 1024).toFixed(1)} KB`);
                if (result.rawBytes > 0) {
                    console.log(`  Compression:      ${savedPercent}% space saved`);
                }
            }
            break;
        }

        case 'unpack': {
            const targetVault = positionals[0];
            if (!targetVault) {
                fail('Please specify .myco container to unpack.');
            }
            if (!secret) {
                fail('Secret key is required to decrypt container.');
            }

            const outDest = typeof flags.out === 'string'
                ? flags.out
                : (typeof flags.o === 'string' ? flags.o : null);

            if (!jsonMode && outDest) {
                console.log(`${colors.blue}Decrypting container:${colors.reset} ${targetVault}`);
            }

            const result = await unpackVault(targetVault, outDest, secret);

            if (jsonMode) {
                const payload = {
                    ok: true,
                    vaultPath: path.resolve(targetVault),
                    outputPath: result.outputPath,
                    extractedLines: result.extractedLines
                };
                if (!result.outputPath) {
                    payload.records = result.records;
                }
                printJson(payload);
            } else if (result.outputPath) {
                console.log(`\n${colors.green}Extracted ${result.extractedLines.toLocaleString()} records to:${colors.reset}`);
                console.log(`  ${result.outputPath}`);
            } else {
                // Clean stdout when piping records
                for (const r of result.records) {
                    const iso = new Date(r.timestamp).toISOString();
                    process.stdout.write(`[${iso}] [${r.source}] [${r.level}] ${r.message}\n`);
                }
            }
            break;
        }

        case 'query': {
            const targetDir = positionals[0] || vaultDir;
            if (!secret) {
                fail('Secret key is required to decrypt and query containers.');
            }

            const filter = {
                query: typeof flags.query === 'string' ? flags.query : (typeof flags.q === 'string' ? flags.q : undefined),
                levels: parseCsvFlag(typeof flags.level === 'string' ? flags.level : flags.l),
                sources: parseCsvFlag(flags.source),
                since: parseTimestamp(flags.since, '--since'),
                until: parseTimestamp(flags.until, '--until'),
                limit: flags.limit ? Number(flags.limit) : 100
            };

            const records = await queryVault(targetDir, secret, filter);

            if (jsonMode) {
                printJson({
                    ok: true,
                    vaultDir: path.resolve(targetDir),
                    count: records.length,
                    records
                });
            } else {
                console.log(`${colors.blue}Querying vault:${colors.reset} ${path.resolve(targetDir)}`);
                console.log(`\n${colors.dim}Found ${records.length} matching records:${colors.reset}\n`);
                for (const r of records) {
                    const time = new Date(r.timestamp).toISOString().replace('T', ' ').substring(0, 19);
                    let lvlColor = colors.cyan;
                    if (r.level === 'WARN') lvlColor = colors.yellow;
                    if (r.level === 'ERROR' || r.level === 'FATAL') lvlColor = colors.red;
                    if (r.level === 'DEBUG') lvlColor = colors.magenta;
                    console.log(`${colors.gray}${time}${colors.reset} ${colors.blue}[${r.source}]${colors.reset} ${lvlColor}${r.level.padEnd(5)}${colors.reset} ${r.message}`);
                }
            }
            break;
        }

        case 'tail': {
            const target = positionals[0] || vaultDir;
            if (!secret) {
                fail('Secret key is required to tail vault logs.');
            }

            const limit = flags.limit ? Number(flags.limit) : 50;
            const filter = {
                levels: parseCsvFlag(typeof flags.level === 'string' ? flags.level : flags.l),
                sources: parseCsvFlag(flags.source),
                limit
            };
            const records = (await queryVault(target, secret, filter)).slice(-limit);

            if (jsonMode) {
                printJson({
                    ok: true,
                    vaultDir: path.resolve(target),
                    count: records.length,
                    records
                });
            } else {
                for (const r of records) {
                    const time = new Date(r.timestamp).toISOString().replace('T', ' ').substring(0, 19);
                    let lvlColor = colors.cyan;
                    if (r.level === 'WARN') lvlColor = colors.yellow;
                    if (r.level === 'ERROR' || r.level === 'FATAL') lvlColor = colors.red;
                    if (r.level === 'DEBUG') lvlColor = colors.magenta;
                    console.log(`${colors.gray}${time}${colors.reset} ${colors.blue}[${r.source}]${colors.reset} ${lvlColor}${r.level.padEnd(5)}${colors.reset} ${r.message}`);
                }
            }
            break;
        }

        default:
            fail(`Unknown command "${command}". Run \`myco --help\` for usage.`, 2);
    }
}

main().catch(err => {
    fail(err.message || String(err), 1);
});
