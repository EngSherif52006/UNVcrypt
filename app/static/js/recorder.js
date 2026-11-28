/* Browser voice recording (MediaRecorder), encrypted upload and playback helpers. */
class VoiceRecorder {
  static supported() { return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder); }
  constructor() { this.chunks = []; this.rec = null; this.stream = null; this.blob = null; }
  async start() {
    this.stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mime = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4"].find((m) => MediaRecorder.isTypeSupported(m));
    this.rec = new MediaRecorder(this.stream, mime ? { mimeType: mime } : undefined);
    this.chunks = [];
    this.rec.ondataavailable = (e) => { if (e.data && e.data.size) this.chunks.push(e.data); };
    this.rec.start();
  }
  stop() {
    return new Promise((resolve) => {
      this.rec.onstop = () => {
        this.stream.getTracks().forEach((tr) => tr.stop());
        this.blob = new Blob(this.chunks, { type: this.rec.mimeType || "audio/webm" });
        resolve(this.blob);
      };
      this.rec.stop();
    });
  }
  cancel() { try { if (this.rec && this.rec.state !== "inactive") this.rec.stop(); } catch (e) { /* ignore */ } if (this.stream) this.stream.getTracks().forEach((tr) => tr.stop()); this.blob = null; }
}

const Voice = {
  /** Upload a recorded blob. convKey (CryptoKey) is given for E2E mode; otherwise the server encrypts. */
  async upload(blob, conversationId, myId, convKey) {
    const fd = new FormData();
    fd.append("conversation_id", conversationId);
    fd.append("mime_type", blob.type || "audio/webm");
    if (convKey) {
      const bytes = new Uint8Array(await blob.arrayBuffer());
      const r = await E2E.encryptBytes(convKey, bytes, E2E.voiceAad(conversationId, myId));
      fd.append("mode", "e2e");
      fd.append("nonce", E2E.toB64(r.nonce));
      fd.append("file", new Blob([E2E.concat(r.ciphertext, r.tag)], { type: "application/octet-stream" }), "voice.enc");
    } else {
      fd.append("mode", "server");
      fd.append("file", blob, "voice.webm");
    }
    return App.api("/api/voice/upload", { method: "POST", body: fd });
  },
  /** Download and (for E2E) decrypt a voice message; returns an object URL for <audio>. */
  async load(item, getKey) {
    const r = await fetch(item.url, { credentials: "same-origin" });
    if (!r.ok) throw new Error("download-failed");
    if (r.headers.get("X-Voice-Mode") === "e2e") {
      const key = await getKey();
      if (!key) throw new Error("locked");
      const buf = new Uint8Array(await r.arrayBuffer());
      const plain = await E2E.decryptBytes(key, buf.slice(0, -16), buf.slice(-16), E2E.fromB64(r.headers.get("X-Voice-Nonce")),
        E2E.voiceAad(item.conversation_id, item.sender_id));
      return URL.createObjectURL(new Blob([plain], { type: r.headers.get("X-Voice-Mime") || "audio/webm" }));
    }
    return URL.createObjectURL(await r.blob());
  },
};
