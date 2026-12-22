// Encode and Decode from Beamstream, written in JavaScript for Automation so it needs nothing else and
// prints its results with JSON.stringify.
//
// Whatever is typed, decoded when it can be (a JWT, Base64, URL encoding, HTML entities), then
// encoded (Base64, URL encoding, HTML entities) and hashed (SHA-256, SHA-1, MD5). A row only shows
// when its value differs from what was typed. ↩ copies a row, ⌘↩ pastes it.
//
// Nothing leaves the Mac: the hashes come from macOS's own `shasum` and `md5`.

ObjC.import("Foundation");

/** Longer values are shortened on screen; the full value is still what gets copied. */
const MAX_TITLE = 100;
const app = Application.currentApplication();
app.includeStandardAdditions = true;

function run(argv) {
    const query = argv[0] || "";
    const hashes = query.trim() ? readHashes(query) : null;
    return results(rows(query, hashes, Date.now()));
}

// ---------- encodings ----------

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** The UTF-8 bytes of `text`, read from encodeURIComponent's %XX escapes. */
function utf8Bytes(text) {
    const bytes = [];
    for (const part of encodeURIComponent(text).match(/%[0-9A-F]{2}|[^%]/g) || []) {
        bytes.push(part.length === 3 ? parseInt(part.slice(1), 16) : part.charCodeAt(0));
    }
    return bytes;
}

/** The text these bytes spell in UTF-8, or null when they aren't valid UTF-8. */
function utf8Text(bytes) {
    try {
        return decodeURIComponent(bytes.map((b) => `%${(b < 16 ? "0" : "") + b.toString(16)}`).join(""));
    } catch (e) {
        return null;
    }
}

/** `text` in Base64, from its UTF-8 bytes. */
function base64Encode(text) {
    const bytes = utf8Bytes(text);
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
        out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63];
        out += i + 1 < bytes.length ? ALPHABET[(n >> 6) & 63] : "=";
        out += i + 2 < bytes.length ? ALPHABET[n & 63] : "=";
    }
    return out;
}

/**
 * The text that Base64 (standard or URL-safe, padded or not) stands for, or null when it isn't
 * Base64 or doesn't decode to readable text: most words are valid Base64 of random bytes.
 */
function base64Decode(text) {
    const clean = text.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (clean.length < 2 || clean.length % 4 === 1 || !/^[A-Za-z0-9+/]+$/.test(clean)) {
        return null;
    }
    const bytes = [];
    for (let i = 0; i < clean.length; i += 4) {
        const chunk = clean.slice(i, i + 4);
        let n = 0;
        for (let j = 0; j < 4; j++) {
            n = (n << 6) | (j < chunk.length ? ALPHABET.indexOf(chunk[j]) : 0);
        }
        bytes.push((n >> 16) & 255);
        if (chunk.length > 2) bytes.push((n >> 8) & 255);
        if (chunk.length > 3) bytes.push(n & 255);
    }
    const decoded = utf8Text(bytes);
    // Control characters other than tabs and line breaks mean binary data, not text.
    return decoded === null || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(decoded) ? null : decoded;
}

function urlEncode(text) {
    return encodeURIComponent(text);
}

/** URL decoding, or null when an escape is broken. */
function urlDecode(text) {
    try {
        return decodeURIComponent(text);
    } catch (e) {
        return null;
    }
}

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };

function htmlEscape(text) {
    return text.replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

/** Named and numeric entities replaced by their characters; unknown ones are left as they are. */
function htmlUnescape(text) {
    return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (whole, name) => {
        if (name[0] === "#") {
            const code = name[1] === "x" || name[1] === "X" ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
            return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
        }
        return NAMED.hasOwnProperty(name) ? NAMED[name] : whole;
    });
}

/** A JWT's header and payload, or null when `text` isn't one. The signature isn't checked. */
function decodeJwt(text) {
    const parts = text.trim().split(".");
    if (parts.length !== 3) {
        return null;
    }
    try {
        const header = JSON.parse(base64Decode(parts[0]));
        const payload = JSON.parse(base64Decode(parts[1]));
        const isObject = (v) => v !== null && typeof v === "object";
        return isObject(header) && isObject(payload) && header.alg ? { header, payload } : null;
    } catch (e) {
        return null;
    }
}

// ---------- hashes ----------

/** One shell command printing the SHA-256, SHA-1 and MD5 of `text`, which stays a single argument. */
function hashCommand(text) {
    return `t=${quote(text)}; printf %s "$t" | /usr/bin/shasum -a 256; ` +
        `printf %s "$t" | /usr/bin/shasum -a 1; printf %s "$t" | /sbin/md5`;
}

/** The three hashes from hashCommand's output, or null when it isn't what was expected. */
function parseHashes(output) {
    const [sha256, sha1, md5] = output.trim().split("\n").map((line) => line.trim().split(/\s+/)[0]);
    const hex = (value, length) => new RegExp(`^[0-9a-f]{${length}}$`).test(value || "");
    return hex(sha256, 64) && hex(sha1, 40) && hex(md5, 32) ? { sha256, sha1, md5 } : null;
}

function readHashes(text) {
    try {
        return parseHashes(app.doShellScript(hashCommand(text), { alteringLineEndings: false }));
    } catch (e) {
        return null;
    }
}

// ---------- rows ----------

/** A row showing `value`, copied by ↩ and pasted by ⌘↩. */
function row(value, accessory, subtitle, shown) {
    const flat = (shown || value).replace(/\s*\n\s*/g, " ");
    const r = { title: flat.length > MAX_TITLE ? `${flat.slice(0, MAX_TITLE - 1)}…` : flat };
    if (subtitle) {
        r.subtitle = subtitle;
    }
    r.accessory = accessory;
    r.action = { type: "copy", text: value, label: "Copy" };
    r.alt = { type: "paste", text: value, label: "Paste" };
    return r;
}

/** An expiry date as "2026-01-01 00:00 UTC". */
function utc(seconds) {
    return `${new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/**
 * The rows for `query`: what it decodes to first, since pasting an encoded value usually means
 * wanting to read it, then its encodings, then `hashes` when they could be computed.
 */
function rows(query, hashes, now) {
    if (!query.trim()) {
        return [{ title: "Type text to encode, decode or hash", subtitle: "Base64, URL, HTML, JWT, SHA-256, SHA-1, MD5" }];
    }
    const out = [];
    const differs = (value) => value !== null && value !== "" && value !== query;
    const jwt = decodeJwt(query);
    if (jwt) {
        out.push(row(JSON.stringify(jwt.header, null, 2), "JWT Header", null, JSON.stringify(jwt.header)));
        out.push(row(JSON.stringify(jwt.payload, null, 2), "JWT Payload", null, JSON.stringify(jwt.payload)));
        if (typeof jwt.payload.exp === "number") {
            out.push(row(utc(jwt.payload.exp), "JWT Expiry", jwt.payload.exp * 1000 < now ? "Expired" : "Valid"));
        }
    }
    const decodings = [[base64Decode(query), "Base64 Decoded"], [urlDecode(query), "URL Decoded"],
        [htmlUnescape(query), "HTML Decoded"]];
    for (const [value, label] of decodings) {
        if (differs(value)) {
            out.push(row(value, label));
        }
    }
    const encodings = [[base64Encode(query), "Base64"], [urlEncode(query), "URL Encoded"],
        [htmlEscape(query), "HTML Escaped"]];
    for (const [value, label] of encodings) {
        if (differs(value)) {
            out.push(row(value, label));
        }
    }
    if (hashes) {
        out.push(row(hashes.sha256, "SHA-256"), row(hashes.sha1, "SHA-1"), row(hashes.md5, "MD5"));
    }
    return out;
}

/** Single-quoted for the shell, so any text stays one argument. */
function quote(text) {
    return `'${String(text).replace(/'/g, "'\\''")}'`;
}

function results(items) {
    return JSON.stringify({ items });
}
