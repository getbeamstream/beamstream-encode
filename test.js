// Tests for encode.js, run with `osascript -l JavaScript test.js`. They load the functions that don't
// call the shell from the script's source, so they need neither Beamstream nor the hash commands.
//
// Prints "N passed", or fails (exit status 1) with the failing tests and what they got.

ObjC.import("Foundation");

/** The names encode.js defines that the tests use. */
const EXPORTS = [
    "base64Encode", "base64Decode", "urlEncode", "urlDecode", "htmlEscape", "htmlUnescape",
    "decodeJwt", "hashCommand", "parseHashes", "rows",
];

/** encode.js's functions, without running it: its own `run` stays inside the wrapper. */
function load() {
    const path = `${folder()}/encode.js`;
    const source = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
    if (source.isNil()) {
        throw new Error(`Cannot read ${path}`);
    }
    return new Function(`${source.js}\nreturn { ${EXPORTS.join(", ")} };`)();
}

/** The folder this test file is in, so the tests run from anywhere. */
function folder() {
    const args = $.NSProcessInfo.processInfo.arguments.js.map((a) => a.js);
    const script = args.find((a) => a.endsWith("test.js")) || "test.js";
    return script.includes("/") ? script.replace(/\/[^/]*$/, "") : ".";
}

let failures = [];

/** Records a failure when the two values differ once written as JSON. */
function equal(actual, expected, name) {
    const a = JSON.stringify(actual);
    const e = JSON.stringify(expected);
    if (a !== e) {
        failures.push(`${name || "value"}: expected ${e}, got ${a}`);
    }
}

// ---------- the tests ----------

/** A JWT whose header is {"alg":"HS256","typ":"JWT"} and payload {"sub":"42","name":"Léa","exp":1767225600}. */
const JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
    "eyJzdWIiOiI0MiIsIm5hbWUiOiJMw6lhIiwiZXhwIjoxNzY3MjI1NjAwfQ." +
    "c2lnbmF0dXJl";
/** 2026-12-22 12:00 UTC, after the JWT's expiry. */
const NOW = Date.UTC(2026, 11, 22, 12, 0, 0);
const HASHES = { sha256: "a".repeat(64), sha1: "b".repeat(40), md5: "c".repeat(32) };

function test_base64_encodes_utf8(m) {
    equal(m.base64Encode("hello"), "aGVsbG8=", "ascii");
    equal(m.base64Encode("héllo ✓"), "aMOpbGxvIOKckw==", "utf-8");
    equal(m.base64Encode(""), "", "empty");
}

function test_base64_decodes_standard_and_url_safe(m) {
    equal(m.base64Decode("aGVsbG8="), "hello", "padded");
    equal(m.base64Decode("aGVsbG8"), "hello", "unpadded");
    equal(m.base64Decode("aMOpbGxvIOKckw=="), "héllo ✓", "utf-8");
    equal(m.base64Decode("PD94bWw-Pz8_"), "<?xml>???", "base64url");
}

function test_base64_decode_refuses_what_is_not_text(m) {
    equal(m.base64Decode("hello world"), null, "space inside");
    equal(m.base64Decode("abc"), null, "too short for its length");
    equal(m.base64Decode("/w=="), null, "invalid UTF-8 byte");
    equal(m.base64Decode("AAEC"), null, "control characters");
    equal(m.base64Decode("a"), null, "one character");
}

function test_url_encoding(m) {
    equal(m.urlEncode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9", "encode");
    equal(m.urlDecode("a%20b%26c%3Dd%2F%C3%A9"), "a b&c=d/é", "decode");
    equal(m.urlDecode("100%"), null, "broken escape");
}

function test_html_entities(m) {
    equal(m.htmlEscape(`<a href="x">Tom & 'Jerry'</a>`), "&lt;a href=&quot;x&quot;&gt;Tom &amp; &#39;Jerry&#39;&lt;/a&gt;", "escape");
    equal(m.htmlUnescape("&lt;b&gt; &amp;amp; &#233; &#x2713; &nbsp;&quot;"), "<b> &amp; é ✓ \u00a0\"", "unescape");
    equal(m.htmlUnescape("&unknown; 5 & 6"), "&unknown; 5 & 6", "left alone");
}

function test_decodes_jwt(m) {
    const jwt = m.decodeJwt(JWT);
    equal(jwt.header, { alg: "HS256", typ: "JWT" }, "header");
    equal(jwt.payload.name, "Léa", "payload");
    equal(m.decodeJwt("aGVsbG8=.aGVsbG8=.x"), null, "not JSON");
    equal(m.decodeJwt("hello"), null, "one part");
}

function test_hash_command_keeps_text_as_one_argument(m) {
    const command = m.hashCommand("it's $(rm -rf ~)");
    equal(command.includes("'it'\\''s $(rm -rf ~)'"), true, "single-quoted");
    equal(m.parseHashes(`${HASHES.sha256}  -\n${HASHES.sha1}  -\n${HASHES.md5}\n`), HASHES, "parsed");
    equal(m.parseHashes("oops"), null, "unexpected output");
}

function test_empty_query_explains(m) {
    const r = m.rows("", null, NOW);
    equal(r.length, 1, "one row");
    equal(r[0].title, "Type text to encode, decode or hash", "title");
    equal(r[0].action, undefined, "no action");
}

function test_plain_text_rows(m) {
    const r = m.rows("a b", HASHES, NOW);
    equal(r.map((x) => x.accessory), ["Base64", "URL Encoded", "SHA-256", "SHA-1", "MD5"], "rows");
    equal(r[0].title, "YSBi", "base64");
    equal(r[0].action, { type: "copy", text: "YSBi", label: "Copy" }, "copies");
    equal(r[0].alt, { type: "paste", text: "YSBi", label: "Paste" }, "pastes");
    equal(r[2].title, HASHES.sha256, "hash");
}

function test_decodings_come_first(m) {
    equal(m.rows("aGVsbG8=", HASHES, NOW).map((x) => x.accessory),
        ["Base64 Decoded", "Base64", "URL Encoded", "SHA-256", "SHA-1", "MD5"], "base64");
    equal(m.rows("&lt;b&gt;", HASHES, NOW).map((x) => x.accessory),
        ["HTML Decoded", "Base64", "URL Encoded", "HTML Escaped", "SHA-256", "SHA-1", "MD5"], "html");
    equal(m.rows("a%20b", HASHES, NOW)[0], {
        title: "a b", accessory: "URL Decoded",
        action: { type: "copy", text: "a b", label: "Copy" }, alt: { type: "paste", text: "a b", label: "Paste" },
    }, "url");
}

function test_jwt_rows(m) {
    const r = m.rows(JWT, HASHES, NOW);
    equal(r.slice(0, 3).map((x) => x.accessory), ["JWT Header", "JWT Payload", "JWT Expiry"], "first rows");
    equal(r[0].title, '{"alg":"HS256","typ":"JWT"}', "header on one line");
    equal(r[0].action.text, '{\n  "alg": "HS256",\n  "typ": "JWT"\n}', "header copied as indented JSON");
    equal(r[2].title, "2026-01-01 00:00 UTC", "expiry");
    equal(r[2].subtitle, "Expired", "expired");
}

function test_long_values_are_shortened_on_screen_only(m) {
    const long = "x".repeat(300);
    const row = m.rows(long, HASHES, NOW)[0];
    equal(row.title.length <= 120, true, "short title");
    equal(row.action.text, m.base64Encode(long), "full value copied");
}

function test_rows_without_hashes(m) {
    equal(m.rows("a", null, NOW).map((x) => x.accessory), ["Base64"], "hashes left out");
}

const TESTS = [
    test_base64_encodes_utf8, test_base64_decodes_standard_and_url_safe, test_base64_decode_refuses_what_is_not_text,
    test_url_encoding, test_html_entities, test_decodes_jwt, test_hash_command_keeps_text_as_one_argument,
    test_empty_query_explains, test_plain_text_rows, test_decodings_come_first, test_jwt_rows,
    test_long_values_are_shortened_on_screen_only, test_rows_without_hashes,
];

function run() {
    const m = load();
    const failed = [];
    for (const test of TESTS) {
        failures = [];
        try {
            test(m);
        } catch (e) {
            failures.push(`threw ${e}`);
        }
        if (failures.length > 0) {
            failed.push(`${test.name}:\n  ${failures.join("\n  ")}`);
        }
    }
    if (failed.length > 0) {
        throw new Error(`${failed.length} of ${TESTS.length} failed\n${failed.join("\n")}`);
    }
    return `${TESTS.length} passed`;
}
