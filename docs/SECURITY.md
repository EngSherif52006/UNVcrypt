# UniCrypt security documentation

## Honest summary
UniCrypt offers two message modes and labels them clearly in the UI:

| | Server-encrypted (`AES-256-GCM-SERVER`) | End-to-end (`AES-256-GCM-E2E`) |
|---|---|---|
| Encrypted by | the server, key derived (HKDF) from `MESSAGE_MASTER_KEY` | the sender's browser |
| Server can read | **yes** | **no** (stores ciphertext + nonce + tag) |
| Integrity | server verifies the GCM tag on read | recipient's browser verifies the GCM tag |

Only messages and voice sent in E2E mode are end-to-end encrypted. The project does not claim more.

## Key workflow (E2E)
1. Browser generates an ECDH P-256 key pair (WebCrypto).
2. Private key JWK is encrypted with AES-GCM using a key from PBKDF2-SHA256 (310,000 iterations) over the user's *secure-chat passphrase*; only
   this encrypted blob, its salt, iteration count and nonce are uploaded (`encryption_keys` table). The passphrase never leaves the browser.
   The login password is deliberately *not* used, because the server sees it at login.
3. Two users compute the ECDH shared secret, then HKDF-SHA256 (info = `conv-key:<lowId>:<highId>`) gives a non-extractable AES-256-GCM key.
4. Each message uses a random 96-bit nonce. Additional authenticated data = `msg:e2e:<conversation>:<sender>`, so ciphertext cannot be replayed into another conversation or attributed to another sender.
5. The server rejects uploads of anything containing a private key component (`d`) and validates Base64/length of nonce (12 bytes) and tag (16 bytes). It cannot verify the tag itself (it has no key).

## Known limitations
* **Key substitution:** the server distributes public keys, so a malicious server could swap one (man in the middle). Users must compare fingerprints out of band (shown in the chat). There is no key transparency or signed key directory.
* **Lost passphrase = lost E2E history.** There is no recovery.
* **Metadata** (participants, timestamps, sizes, online status) is visible to the server in both modes.
* No forward secrecy or ratcheting: one static key per pair of users. A compromised passphrase exposes past E2E messages.
* Web-delivered JavaScript: whoever controls the server could ship altered JavaScript. XSS would also break E2E. Mitigations: strict CSP, output escaping (`textContent`), no inline scripts. Bootstrap/Chart.js come from jsDelivr without SRI hashes (add SRI to pin them).
* Classical ciphers (Caesar, Hill, Vigenere, Playfair, Rail Fence) fall to frequency analysis / known-plaintext attacks; DES has a 56-bit key and is obsolete. They exist for teaching only.
* In-memory login rate limit and WebSocket state: single process only.

## Controls implemented
* Passwords: Argon2id (argon2-cffi), never stored in plaintext; constant-ish time for unknown users; 5 failed logins / 5 min per user and IP.
* Sessions: signed cookie, `HttpOnly`, `SameSite=Lax`, `Secure` in production, 8 h lifetime, session reset on login.
* Authorization: every conversation/voice/message route checks participation (403); role checks (`professor` only for voice profile); professors only search students.
* Secrets only in environment variables (`SECRET_KEY`, `MESSAGE_MASTER_KEY`); production refuses to start without them. Encryption keys are never in the database or code.
* Voice: AES-GCM at rest; per-file random nonce; AAD binds file to conversation and sender; size limit; audio magic-byte check in server mode; random file names.
* Professor voice: stored only after an explicit consent flag; can be deleted; recordings are labelled `real_recording` (no voice cloning, no AI generation).
* Transport/headers: HTTPS redirect via `X-Forwarded-Proto`, HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`; WebSocket `Origin` check; message-rate limit; payload size limits.
* Uploads: avatar type verified by magic bytes; filenames never taken from the user.
