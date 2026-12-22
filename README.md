# Encode and Decode for Beamstream

An extension for [Beamstream](https://github.com/getbeamstream/beamstream), the keyboard launcher
for macOS: whatever you type, decoded and encoded (Base64, URL, HTML entities, JWT) and hashed
(SHA-256, SHA-1, MD5). ↩ copies a row, ⌘↩ pastes it.

## Install

In Beamstream, type `store`, select **Encode and Decode** and press ↩. Or by hand:

```sh
git clone https://github.com/getbeamstream/beamstream-encode \
  "$HOME/Library/Application Support/Beamstream/extensions/encode"
```

## Use

- `enc hello` shows `aGVsbG8=` (Base64), then the SHA-256, SHA-1 and MD5 of `hello`.
- `enc aGVsbG8=` shows **Base64 Decoded** `hello` first, since pasting an encoded value usually
  means wanting to read it, then its encodings and hashes.
- `enc a%20b` decodes URL encoding, `enc &lt;b&gt;` HTML entities.
- `enc eyJhbGciOi…` (a JWT) shows its header and payload as JSON, and when it expires. ↩ copies the
  JSON indented. The signature is not checked.

A row only appears when its value differs from what you typed, and Base64 is only decoded when it
gives readable text, since most words are also valid Base64 of random bytes. Long values are
shortened on screen; ↩ and ⌘↩ use the whole value.

## How it works

`encode.js` is written in JavaScript for Automation, run by `osascript`. Encoding and decoding are
plain JavaScript; the hashes come from macOS's `shasum` and `md5`, with what you type passed as one
quoted argument, never run.

It connects nowhere: everything stays on your Mac.

```sh
osascript -l JavaScript encode.js "hello" | python3 -m json.tool
osascript -l JavaScript test.js        # the tests
```

## Requirements

macOS 13 or later and Beamstream. Nothing else to install.

## License

MIT.
