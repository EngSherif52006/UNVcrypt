/* UniCrypt end-to-end crypto (WebCrypto). Runs in the browser; the server never sees keys.
 *
 * Key workflow (educational prototype):
 *  1. Each user generates an ECDH P-256 key pair in the browser.
 *  2. The private key is encrypted (AES-GCM) with a key derived from the user's
 *     "secure chat passphrase" (PBKDF2-SHA256) and uploaded with the public key.
 *  3. For a chat, both sides compute the same ECDH shared secret, then HKDF-SHA256 turns it
 *     into a 256-bit AES-GCM key. Every message uses a fresh random 96-bit nonce.
 *  4. Users should compare key fingerprints out-of-band (the server distributes public
 *     keys, so a malicious server could swap them - see Security Information page).
 */
(function (root) {
  const C = root.crypto;
  const subtle = C.subtle;
  const te = new TextEncoder();
  const td = new TextDecoder();
  const ECDH = { name: "ECDH", namedCurve: "P-256" };

  const rand = (n) => C.getRandomValues(new Uint8Array(n));
  function toB64(buf) {
    const b = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

  async function generateIdentity() {
    const pair = await subtle.generateKey(ECDH, true, ["deriveBits"]);
    const pub = await subtle.exportKey("jwk", pair.publicKey);
    const privateJwk = await subtle.exportKey("jwk", pair.privateKey);
    return { publicJwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }, privateJwk };
  }

  async function fingerprint(jwk) {
    const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    const h = new Uint8Array(await subtle.digest("SHA-256", te.encode(canonical)));
    return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  const formatFingerprint = (hex) => hex.toUpperCase().match(/.{1,4}/g).join(" ");

  async function kek(passphrase, salt, iterations) {
    const base = await subtle.importKey("raw", te.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base,
      { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  async function wrapPrivate(privateJwk, passphrase, iterations = 310000) {
    const salt = rand(16), nonce = rand(12);
    const key = await kek(passphrase, salt, iterations);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, te.encode(JSON.stringify(privateJwk)));
    return { encrypted_private_key: toB64(ct), kdf_salt: toB64(salt), kdf_iterations: iterations, wrap_nonce: toB64(nonce) };
  }

  async function unwrapPrivate(rec, passphrase) {
    let jwk;
    try {
      const key = await kek(passphrase, fromB64(rec.kdf_salt), rec.kdf_iterations);
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: fromB64(rec.wrap_nonce) }, key, fromB64(rec.encrypted_private_key));
      jwk = JSON.parse(td.decode(pt));
    } catch (e) {
      throw new Error("wrong-passphrase");
    }
    return subtle.importKey("jwk", jwk, ECDH, false, ["deriveBits"]);
  }

  async function deriveConversationKey(privateKey, peerPublicJwk, myId, peerId) {
    const peer = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: peerPublicJwk.x, y: peerPublicJwk.y }, ECDH, false, []);
    const bits = await subtle.deriveBits({ name: "ECDH", public: peer }, privateKey, 256);
    const hk = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    const [lo, hi] = [myId, peerId].sort((a, b) => a - b);
    return subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: te.encode("unicrypt-e2e-salt-v1"), info: te.encode(`conv-key:${lo}:${hi}`) },
      hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  async function encryptBytes(key, bytes, aad) {
    const nonce = rand(12);
    const out = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: te.encode(aad), tagLength: 128 }, key, bytes));
    return { ciphertext: out.slice(0, -16), tag: out.slice(-16), nonce };
  }
  async function decryptBytes(key, ciphertext, tag, nonce, aad) {
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: te.encode(aad), tagLength: 128 }, key, concat(ciphertext, tag)));
    } catch (e) {
      throw new Error("integrity-check-failed");
    }
  }

  async function encryptText(key, text, aad) {
    const r = await encryptBytes(key, te.encode(text), aad);
    return { ciphertext: toB64(r.ciphertext), nonce: toB64(r.nonce), tag: toB64(r.tag) };
  }
  async function decryptText(key, m, aad) {
    return td.decode(await decryptBytes(key, fromB64(m.ciphertext), fromB64(m.tag), fromB64(m.nonce), aad));
  }

  const api = {
    toB64, fromB64, concat, generateIdentity, fingerprint, formatFingerprint, wrapPrivate, unwrapPrivate,
    deriveConversationKey, encryptBytes, decryptBytes, encryptText, decryptText,
    textAad: (cid, senderId) => `msg:e2e:${cid}:${senderId}`,
    voiceAad: (cid, senderId) => `voice:e2e:${cid}:${senderId}`,
  };
  root.E2E = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
