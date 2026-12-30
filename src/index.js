const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
};

const OID_MAP = {
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.2.840.10045.3.1.7': 'prime256v1 (P-256)',
  '1.3.132.0.34': 'secp384r1 (P-384)',
  '1.3.132.0.35': 'secp521r1 (P-521)',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.3.101.110': 'id-X25519',
  '1.3.101.112': 'id-Ed25519',
  '1.3.101.113': 'id-Ed448',
  '2.5.4.3': 'commonName (CN)',
  '2.5.4.6': 'countryName (C)',
  '2.5.4.7': 'localityName (L)',
  '2.5.4.8': 'stateOrProvinceName (ST)',
  '2.5.4.10': 'organizationName (O)',
  '2.5.4.11': 'organizationalUnitName (OU)',
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage',
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512'
};

const UNIVERSAL_TAGS = {
  1: 'BOOLEAN',
  2: 'INTEGER',
  3: 'BIT STRING',
  4: 'OCTET STRING',
  5: 'NULL',
  6: 'OBJECT IDENTIFIER',
  10: 'ENUMERATED',
  12: 'UTF8String',
  16: 'SEQUENCE',
  17: 'SET',
  19: 'PrintableString',
  20: 'TeletexString',
  22: 'IA5String',
  23: 'UTCTime',
  24: 'GeneralizedTime',
  26: 'VisibleString',
  28: 'UniversalString',
  30: 'BMPString'
};

const TAG_CLASSES = ['UNIVERSAL', 'APPLICATION', 'CONTEXT', 'PRIVATE'];

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function toHex(bytes, maxLen = 64) {
  const slice = bytes.length > maxLen ? bytes.subarray(0, maxLen) : bytes;
  let out = '';
  for (let i = 0; i < slice.length; i++) {
    out += slice[i].toString(16).padStart(2, '0');
  }
  return bytes.length > maxLen ? out + '... (' + bytes.length + 'B)' : out;
}

function decodeInputToBytes(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('Input is empty. Provide PEM, Base64, Base64URL, or Hex.');
  }
  const trimmed = raw.trim();
  let format = 'base64';
  let pemLabel = null;
  let payload = trimmed;

  const pemMatch = trimmed.match(/-----BEGIN ([A-Z0-9 -]+)-----([\s\S]*?)-----END \1-----/);
  if (pemMatch) {
    format = 'pem';
    pemLabel = pemMatch[1];
    payload = pemMatch[2].replace(/\s+/g, '');
  } else {
    const strippedHex = trimmed.replace(/0x/gi, '').replace(/[\s:,-]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(strippedHex) && strippedHex.length >= 4 && strippedHex.length % 2 === 0) {
      format = 'hex';
      const len = strippedHex.length / 2;
      if (len > 65536) throw new Error('Payload exceeds 64KB limit.');
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        bytes[i] = parseInt(strippedHex.slice(i * 2, i * 2 + 2), 16);
      }
      return { bytes, format, pemLabel };
    }
    payload = trimmed.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (payload.length % 4 !== 0) {
      payload += '='.repeat((4 - (payload.length % 4)) % 4);
    }
  }

  let bin;
  try {
    bin = atob(payload);
  } catch {
    throw new Error('Invalid Base64/PEM/Hex encoding.');
  }
  if (bin.length > 65536) throw new Error('Payload exceeds 64KB limit.');
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return { bytes, format, pemLabel };
}

function decodeOid(bytes) {
  if (bytes.length === 0) return '';
  const parts = [];
  const first = bytes[0];
  if (first < 40) {
    parts.push(0, first);
  } else if (first < 80) {
    parts.push(1, first - 40);
  } else {
    parts.push(2, first - 80);
  }
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    val = val * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function decodeTime(str, isGeneralized) {
  const m = isGeneralized
    ? str.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/)
    : str.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
  if (!m) return str;
  const year = isGeneralized ? m[1] : (parseInt(m[1], 10) >= 50 ? '19' + m[1] : '20' + m[1]);
  return year + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + m[6] + 'Z';
}

function parseDerNode(bytes, offset, end, depth, stats) {
  if (depth > 32) throw new Error('Maximum ASN.1 nesting depth (32) exceeded.');
  if (offset >= end) throw new Error('Unexpected end of ASN.1 data at offset ' + offset);

  const start = offset;
  const firstTag = bytes[offset++];
  const tagClass = TAG_CLASSES[(firstTag >> 6) & 0x03];
  const constructed = Boolean(firstTag & 0x20);
  let tagNumber = firstTag & 0x1f;

  if (tagNumber === 31) {
    tagNumber = 0;
    let b;
    do {
      if (offset >= end) throw new Error('Truncated high-tag-number at offset ' + start);
      b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
    } while (b & 0x80);
  }

  if (offset >= end) throw new Error('Missing length byte at offset ' + offset);
  const lenByte = bytes[offset++];
  let length = 0;
  if (lenByte === 0x80) {
    throw new Error('Indefinite length encoding is not valid DER (offset ' + (offset - 1) + ').');
  } else if (lenByte < 0x80) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets > 4) throw new Error('Length field too large (>4 octets) at offset ' + (offset - 1));
    if (offset + numOctets > end) throw new Error('Truncated length field at offset ' + offset);
    for (let i = 0; i < numOctets; i++) {
      length = (length * 256) + bytes[offset++];
    }
  }

  const headerLen = offset - start;
  const valueEnd = offset + length;
  if (valueEnd > end) {
    throw new Error('Length ' + length + ' at offset ' + start + ' exceeds bounds (' + (end - offset) + ' bytes left).');
  }

  const valueBytes = bytes.subarray(offset, valueEnd);
  const tagName = tagClass === 'UNIVERSAL'
    ? (UNIVERSAL_TAGS[tagNumber] || ('UNIVERSAL[' + tagNumber + ']'))
    : ('[' + tagNumber + '] (' + tagClass + ')');

  stats.nodes++;
  if (depth > stats.maxDepth) stats.maxDepth = depth;

  const node = {
    offset: start,
    headerLen,
    length,
    tagClass,
    tagNumber,
    tagName,
    constructed,
    value: null,
    children: []
  };

  if (constructed) {
    let cursor = offset;
    while (cursor < valueEnd) {
      const child = parseDerNode(bytes, cursor, valueEnd, depth + 1, stats);
      node.children.push(child);
      cursor = child.offset + child.headerLen + child.length;
    }
  } else if (tagClass === 'UNIVERSAL') {
    if (tagNumber === 1) {
      node.value = valueBytes.length === 1 ? (valueBytes[0] !== 0 ? 'TRUE' : 'FALSE') : toHex(valueBytes);
    } else if (tagNumber === 2 || tagNumber === 10) {
      const bitLen = valueBytes.length * 8;
      if (valueBytes.length <= 6) {
        let num = 0;
        for (let i = 0; i < valueBytes.length; i++) num = num * 256 + valueBytes[i];
        node.value = num + ' (0x' + toHex(valueBytes) + ', ' + bitLen + 'b)';
      } else {
        node.value = '0x' + toHex(valueBytes, 32) + ' (' + bitLen + ' bits)';
      }
    } else if (tagNumber === 3) {
      const unused = valueBytes.length > 0 ? valueBytes[0] : 0;
      const payload = valueBytes.subarray(1);
      node.value = 'unused=' + unused + ', ' + (payload.length * 8 - unused) + ' bits: 0x' + toHex(payload, 32);
    } else if (tagNumber === 4) {
      node.value = '0x' + toHex(valueBytes, 32);
    } else if (tagNumber === 5) {
      node.value = 'NULL';
    } else if (tagNumber === 6) {
      const oid = decodeOid(valueBytes);
      const name = OID_MAP[oid];
      node.value = name ? (oid + ' (' + name + ')') : oid;
      stats.oids.push({ oid, name: name || 'unknown' });
    } else if (tagNumber === 12 || tagNumber === 19 || tagNumber === 20 || tagNumber === 22 || tagNumber === 26) {
      node.value = new TextDecoder().decode(valueBytes);
    } else if (tagNumber === 23 || tagNumber === 24) {
      const rawStr = new TextDecoder().decode(valueBytes);
      node.value = decodeTime(rawStr, tagNumber === 24);
    } else {
      node.value = '0x' + toHex(valueBytes, 32);
    }
  } else {
    node.value = '0x' + toHex(valueBytes, 32);
  }

  return node;
}

function parseDerBuffer(rawInput) {
  const { bytes, format, pemLabel } = decodeInputToBytes(rawInput);
  const stats = { nodes: 0, maxDepth: 0, oids: [], totalBytes: bytes.length, format, pemLabel };
  const roots = [];
  let cursor = 0;
  while (cursor < bytes.length) {
    const root = parseDerNode(bytes, cursor, bytes.length, 0, stats);
    roots.push(root);
    cursor = root.offset + root.headerLen + root.length;
  }
  return { roots, stats };
}

function flattenNodes(nodes, prefix = '', out = new Map()) {
  nodes.forEach((n, idx) => {
    const path = prefix ? (prefix + '.' + idx + ':' + n.tagName) : (idx + ':' + n.tagName);
    out.set(path, {
      tagName: n.tagName,
      length: n.length,
      constructed: n.constructed,
      value: n.value
    });
    if (n.children && n.children.length > 0) {
      flattenNodes(n.children, path, out);
    }
  });
  return out;
}

function diffTrees(leftRoots, rightRoots) {
  const leftMap = flattenNodes(leftRoots);
  const rightMap = flattenNodes(rightRoots);
  const allPaths = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()]));
  const rows = [];
  let changed = 0;
  let added = 0;
  let removed = 0;

  for (const path of allPaths) {
    const l = leftMap.get(path);
    const r = rightMap.get(path);
    if (l && !r) {
      removed++;
      rows.push({ status: 'removed', path, left: l.value ?? ('(' + l.length + 'B)'), right: null });
    } else if (!l && r) {
      added++;
      rows.push({ status: 'added', path, left: null, right: r.value ?? ('(' + r.length + 'B)') });
    } else if (l.value !== r.value || l.length !== r.length) {
      changed++;
      rows.push({ status: 'changed', path, left: l.value ?? ('(' + l.length + 'B)'), right: r.value ?? ('(' + r.length + 'B)') });
    } else {
      rows.push({ status: 'same', path, left: l.value ?? ('(' + l.length + 'B)'), right: r.value ?? ('(' + r.length + 'B)') });
    }
  }
  return { summary: { total: rows.length, changed, added, removed, identical: changed === 0 && added === 0 && removed === 0 }, rows };
}

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ASN.1 / DER Lens & TLV Diff</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #1a2234;
      --border: #273248;
      --text: #e6edf7;
      --muted: #93a4be;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef3f9;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #059669;
      --warn: #d97706;
      --err: #dc2626;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      width: 100%;
      max-width: 1080px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 16px;
    }
    h1 { font-size: 1.25rem; margin: 0; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.875rem; margin: 2px 0 0; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    button {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.85rem;
      cursor: pointer;
      font-weight: 600;
      transition: border-color 0.15s, background 0.15s;
    }
    button:hover { border-color: var(--accent); }
    button.primary {
      background: var(--accent);
      color: #04131d;
      border-color: var(--accent);
    }
    button.tab.active {
      background: var(--accent-2);
      color: #ffffff;
      border-color: var(--accent-2);
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      margin-bottom: 16px;
      max-width: 100%;
    }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
    textarea {
      width: 100%;
      min-height: 120px;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 0.8rem;
      resize: vertical;
      word-break: break-all;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 12px;
    }
    @media (min-width: 720px) {
      .grid-2 { grid-template-columns: 1fr 1fr; }
    }
    .stats {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }
    .pill {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 4px 10px;
      font-size: 0.75rem;
      font-family: var(--mono);
    }
    .tree {
      font-family: var(--mono);
      font-size: 0.8rem;
      overflow-x: auto;
    }
    .node {
      border-left: 2px solid var(--border);
      padding-left: 10px;
      margin: 6px 0;
    }
    .node-head {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: baseline;
      word-break: break-word;
    }
    .tag { color: var(--accent); font-weight: 700; }
    .meta { color: var(--muted); font-size: 0.72rem; }
    .val { color: var(--ok); word-break: break-all; }
    .err-box {
      background: rgba(248, 113, 113, 0.12);
      border: 1px solid var(--err);
      color: var(--err);
      padding: 10px 12px;
      border-radius: 8px;
      font-family: var(--mono);
      font-size: 0.82rem;
      word-break: break-word;
    }
    .diff-row {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      margin-bottom: 8px;
      font-family: var(--mono);
      font-size: 0.78rem;
      word-break: break-all;
    }
    .diff-row.changed { border-color: var(--warn); background: rgba(251, 191, 36, 0.08); }
    .diff-row.added { border-color: var(--ok); background: rgba(52, 211, 153, 0.08); }
    .diff-row.removed { border-color: var(--err); background: rgba(248, 113, 113, 0.08); }
    .badge {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.7rem;
      font-weight: 700;
      text-transform: uppercase;
      margin-right: 6px;
    }
    .badge.changed { background: var(--warn); color: #111; }
    .badge.added { background: var(--ok); color: #111; }
    .badge.removed { background: var(--err); color: #111; }
    .badge.same { background: var(--surface-2); color: var(--muted); }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>ASN.1 / DER Lens &amp; TLV Diff</h1>
        <p class="sub">Inspect PEM, Base64, Base64URL, or Hex DER structures &amp; diff TLV trees.</p>
      </div>
      <div class="btn-row">
        <button id="tabInspect" class="tab active" type="button">Inspect</button>
        <button id="tabDiff" class="tab" type="button">TLV Diff</button>
        <button id="themeBtn" type="button">Light Mode</button>
      </div>
    </header>

    <section id="inspectPane">
      <div class="card">
        <label for="derInput">ASN.1 / DER Input (PEM, Base64, Base64URL, or Hex)</label>
        <textarea id="derInput" spellcheck="false" placeholder="Paste PEM, Base64, or Hex..."></textarea>
        <div class="btn-row" style="margin-top:10px;">
          <button id="parseBtn" class="primary" type="button">Parse DER</button>
          <button id="sampleEcBtn" type="button">Sample: P-256 SPKI</button>
          <button id="sampleSeqBtn" type="button">Sample: X.509 RDN</button>
          <button id="clearBtn" type="button">Clear</button>
        </div>
      </div>
      <div id="inspectResult" class="card hidden"></div>
    </section>

    <section id="diffPane" class="hidden">
      <div class="card">
        <div class="grid-2">
          <div>
            <label for="diffLeft">Left DER (Base)</label>
            <textarea id="diffLeft" spellcheck="false" placeholder="Paste base DER..."></textarea>
          </div>
          <div>
            <label for="diffRight">Right DER (Target)</label>
            <textarea id="diffRight" spellcheck="false" placeholder="Paste target DER..."></textarea>
          </div>
        </div>
        <div class="btn-row" style="margin-top:10px;">
          <button id="diffBtn" class="primary" type="button">Compare TLV Trees</button>
          <button id="sampleDiffBtn" type="button">Load Sample Diff</button>
        </div>
      </div>
      <div id="diffResult" class="card hidden"></div>
    </section>
  </div>

  <script>
    (function () {
      var SAMPLE_EC = '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEp1x2y3z4a5b6c7d8e9f0g1h2i3j4k5l6m7n8o9p0q1r2s3t4u5v6w7x8y9z0A1B2C3D4E5F6G7H8I9J0==\n-----END PUBLIC KEY-----';
      var SAMPLE_RDN = '30 2b 31 0b 30 09 06 03 55 04 06 13 02 55 53 31 1c 30 1a 06 03 55 04 03 0c 13 61 70 69 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d';
      var SAMPLE_RDN_2 = '30 2d 31 0b 30 09 06 03 55 04 06 13 02 44 45 31 1e 30 1c 06 03 55 04 03 0c 15 61 70 69 32 2e 65 78 61 6d 70 6c 65 2e 6f 72 67';

      var derInput = document.getElementById('derInput');
      var inspectResult = document.getElementById('inspectResult');
      var diffLeft = document.getElementById('diffLeft');
      var diffRight = document.getElementById('diffRight');
      var diffResult = document.getElementById('diffResult');
      var inspectPane = document.getElementById('inspectPane');
      var diffPane = document.getElementById('diffPane');
      var tabInspect = document.getElementById('tabInspect');
      var tabDiff = document.getElementById('tabDiff');
      var themeBtn = document.getElementById('themeBtn');

      function esc(s) {
        return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }

      function renderNodes(nodes) {
        var html = '';
        for (var i = 0; i < nodes.length; i++) {
          var n = nodes[i];
          var meta = '@' + n.offset + ' (' + n.headerLen + '+' + n.length + 'B)';
          html += '<div class="node">';
          html += '<div class="node-head">';
          html += '<span class="tag">' + esc(n.tagName) + '</span>';
          html += '<span class="meta">' + esc(meta) + '</span>';
          if (n.value !== null && n.value !== undefined) {
            html += '<span class="val">' + esc(n.value) + '</span>';
          }
          html += '</div>';
          if (n.children && n.children.length > 0) {
            html += renderNodes(n.children);
          }
          html += '</div>';
        }
        return html;
      }

      async function runParse() {
        inspectResult.classList.remove('hidden');
        inspectResult.innerHTML = '<div class="meta">Parsing...</div>';
        try {
          var res = await fetch('/api/parse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ input: derInput.value })
          });
          var data = await res.json();
          if (!res.ok) {
            inspectResult.innerHTML = '<div class="err-box">' + esc(data.error || 'Parse failed') + '</div>';
            return;
          }
          var st = data.stats;
          var pills = '<div class="stats">' +
            '<span class="pill">format: ' + esc(st.format) + '</span>' +
            '<span class="pill">bytes: ' + esc(st.totalBytes) + '</span>' +
            '<span class="pill">nodes: ' + esc(st.nodes) + '</span>' +
            '<span class="pill">depth: ' + esc(st.maxDepth) + '</span>' +
            (st.pemLabel ? '<span class="pill">pem: ' + esc(st.pemLabel) + '</span>' : '') +
            '</div>';
          inspectResult.innerHTML = pills + '<div class="tree">' + renderNodes(data.roots) + '</div>';
        } catch (err) {
          inspectResult.innerHTML = '<div class="err-box">' + esc(err.message || err) + '</div>';
        }
      }

      async function runDiff() {
        diffResult.classList.remove('hidden');
        diffResult.innerHTML = '<div class="meta">Comparing...</div>';
        try {
          var res = await fetch('/api/diff', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ left: diffLeft.value, right: diffRight.value })
          });
          var data = await res.json();
          if (!res.ok) {
            diffResult.innerHTML = '<div class="err-box">' + esc(data.error || 'Diff failed') + '</div>';
            return;
          }
          var s = data.summary;
          var html = '<div class="stats">' +
            '<span class="pill">nodes: ' + esc(s.total) + '</span>' +
            '<span class="pill">changed: ' + esc(s.changed) + '</span>' +
            '<span class="pill">added: ' + esc(s.added) + '</span>' +
            '<span class="pill">removed: ' + esc(s.removed) + '</span>' +
            '</div>';
          for (var i = 0; i < data.rows.length; i++) {
            var r = data.rows[i];
            html += '<div class="diff-row ' + esc(r.status) + '">';
            html += '<div><span class="badge ' + esc(r.status) + '">' + esc(r.status) + '</span><strong>' + esc(r.path) + '</strong></div>';
            if (r.status === 'changed') {
              html += '<div class="meta">L: ' + esc(r.left) + '</div>';
              html += '<div class="val">R: ' + esc(r.right) + '</div>';
            } else if (r.status === 'removed') {
              html += '<div class="meta">L: ' + esc(r.left) + '</div>';
            } else if (r.status === 'added') {
              html += '<div class="val">R: ' + esc(r.right) + '</div>';
            } else {
              html += '<div class="meta">' + esc(r.left) + '</div>';
            }
            html += '</div>';
          }
          diffResult.innerHTML = html;
        } catch (err) {
          diffResult.innerHTML = '<div class="err-box">' + esc(err.message || err) + '</div>';
        }
      }

      tabInspect.addEventListener('click', function () {
        tabInspect.classList.add('active');
        tabDiff.classList.remove('active');
        inspectPane.classList.remove('hidden');
        diffPane.classList.add('hidden');
      });

      tabDiff.addEventListener('click', function () {
        tabDiff.classList.add('active');
        tabInspect.classList.remove('active');
        diffPane.classList.remove('hidden');
        inspectPane.classList.add('hidden');
      });

      themeBtn.addEventListener('click', function () {
        var isLight = document.documentElement.getAttribute('data-theme') === 'light';
        document.documentElement.setAttribute('data-theme', isLight ? 'dark' : 'light');
        themeBtn.textContent = isLight ? 'Light Mode' : 'Dark Mode';
      });

      document.getElementById('parseBtn').addEventListener('click', runParse);
      document.getElementById('sampleEcBtn').addEventListener('click', function () {
        derInput.value = SAMPLE_EC;
        runParse();
      });
      document.getElementById('sampleSeqBtn').addEventListener('click', function () {
        derInput.value = SAMPLE_RDN;
        runParse();
      });
      document.getElementById('clearBtn').addEventListener('click', function () {
        derInput.value = '';
        inspectResult.classList.add('hidden');
      });
      document.getElementById('diffBtn').addEventListener('click', runDiff);
      document.getElementById('sampleDiffBtn').addEventListener('click', function () {
        diffLeft.value = SAMPLE_RDN;
        diffRight.value = SAMPLE_RDN_2;
        runDiff();
      });

      derInput.value = SAMPLE_RDN;
      runParse();
    })();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'GET' && pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    if (request.method === 'GET' && pathname === '/health') {
      return jsonResponse({ ok: true }, 200);
    }

    if (request.method === 'POST' && pathname === '/api/parse') {
      try {
        const body = await request.json();
        const result = parseDerBuffer(body && body.input);
        return jsonResponse(result, 200);
      } catch (err) {
        return jsonResponse({ error: err.message || 'Invalid ASN.1/DER input' }, 400);
      }
    }

    if (request.method === 'POST' && pathname === '/api/diff') {
      try {
        const body = await request.json();
        const left = parseDerBuffer(body && body.left);
        const right = parseDerBuffer(body && body.right);
        const diff = diffTrees(left.roots, right.roots);
        return jsonResponse(diff, 200);
      } catch (err) {
        return jsonResponse({ error: err.message || 'Invalid ASN.1/DER diff input' }, 400);
      }
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};