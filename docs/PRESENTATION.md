# University presentation workflow (about 15 minutes)

**Setup:** deploy (or run locally), register `dr_ahmed` as professor and 2 students in separate browsers (one normal, one private window or a phone).

1. **Problem (1 min):** chat apps can read your messages; encryption algorithms are abstract. UniCrypt lets you see both.
2. **Accounts & roles (1 min):** register a student and a professor; show professor-only features and password hashing (`$argon2id$...` in the DB).
3. **Encryption Lab (3 min):** Caesar `HELLO` -> shift 3; show the same text in Vigenere, Playfair, Hill, Rail Fence. Encrypt with DES and AES, compare execution times. Break Caesar by trying all 25 keys on the board. Flip one character of the AES ciphertext -> "Authentication failed".
4. **Comparison page (2 min):** run the benchmark, explain the charts: classical ciphers are fast but trivially breakable; DES is obsolete; AES-256-GCM is the standard (its time includes scrypt key derivation).
5. **Live chat (2 min):** two browsers, real-time delivery, ticks (sent / delivered / read), online status, notification toast.
6. **Server mode vs E2E (3 min):** send in server mode, open the Security Inspector: plaintext, ciphertext, nonce, tag. Switch to E2E: create the passphrase, exchange messages, show the stored ciphertext in the inspector and compare key fingerprints. In the database (`SELECT encrypted_content ...`) neither mode shows plaintext, but only E2E is unreadable by the server. Edit one byte of a stored message in the DB -> the app shows "Integrity check failed".
7. **Voice (1 min):** record, preview, send, play on the other side; show the encrypted file on disk. Professor saves a reusable reply with the consent checkbox.
8. **Limitations (2 min):** key substitution by a malicious server, metadata, no forward secrecy, lost passphrase (see docs/SECURITY.md).
