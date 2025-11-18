"use client";

import { useEffect, useRef, useState } from "react";
import styles from "./page.module.css";
import { encryptText } from "@/lib/encrypt";
import { decryptText } from "@/lib/decrypt";

const MODE = "CBC";

export default function Home() {
  const [key, setKey] = useState("Sixteen byte key");
  const [iv] = useState("000102030405060708090a0b0c0d0e0f");
  const [plaintext, setPlaintext] = useState("");
  const [ciphertextHex, setCiphertextHex] = useState("");
  const [decryptHex, setDecryptHex] = useState("");
  const [decryptedText, setDecryptedText] = useState("");
  const [encryptError, setEncryptError] = useState("");
  const [decryptError, setDecryptError] = useState("");
  const [copyFeedback, setCopyFeedback] = useState("");
  const copyTimer = useRef(null);

  const handleEncrypt = () => {
    setEncryptError("");
    try {
      const { ciphertextHex: hex } = encryptText({
        message: plaintext,
        key,
        iv,
        mode: MODE,
      });
      setCiphertextHex(hex);
      setDecryptHex(hex);
    } catch (error) {
      setEncryptError(error.message);
    }
  };

  const handleDecrypt = () => {
    setDecryptError("");
    try {
      const { plaintext: text } = decryptText({
        ciphertextHex: decryptHex || ciphertextHex,
        key,
        iv,
        mode: MODE,
      });
      setDecryptedText(text);
    } catch (error) {
      setDecryptError(error.message);
    }
  };

  const handleCopy = (value, label) => {
    if (!value || typeof navigator === "undefined") return;
    navigator.clipboard
      .writeText(value)
      .then(() => setCopyFeedback(`${label} copied to clipboard`))
      .catch(() => setCopyFeedback("Clipboard unavailable"));
  };

  useEffect(() => {
    if (!copyFeedback) return;
    copyTimer.current = setTimeout(() => setCopyFeedback(""), 2000);
    return () => clearTimeout(copyTimer.current);
  }, [copyFeedback]);

  return (
    <div className={styles.page}>
      <main className={styles.main}>
        <header className={styles.hero}>
          <p className={styles.tag}>AES-128 </p>
          <h1>Bring AES encryption to life in your browser</h1>
          <p className={styles.lede}>
            Type plaintext, tweak the key, and inspect the resulting ciphertext.
            The sandbox keeps encryption and decryption flows side-by-side so
            you can experiment quickly.
          </p>
          <div className={styles.heroStats}>
            <div className={styles.statCard}>
              <span>Key length</span>
              <strong>{key.length} chars</strong>
            </div>
            <div className={styles.statCard}>
              <span>Plaintext length</span>
              <strong>{plaintext.length} chars</strong>
            </div>
            <div className={styles.statCard}>
              <span>Ciphertext length</span>
              <strong>{ciphertextHex.length || 0} hex</strong>
            </div>
          </div>
          {copyFeedback && (
            <p className={styles.copyFeedback}>{copyFeedback}</p>
          )}
        </header>

        <section className={styles.keyPanel}>
          <div className={styles.keyInputWrap}>
            <p className={styles.cardEyebrow}>Shared key</p>
            <p className={styles.cardSubtitle}>
              AES-128 expects exactly 16 characters (128 bits). Updating the key
              here keeps both panels in sync.
            </p>
            <label className={styles.label} htmlFor="shared-key">
              128-bit key
            </label>
            <input
              id="shared-key"
              className={styles.input}
              value={key}
              onChange={(event) => setKey(event.target.value)}
              maxLength={16}
            />
            <p className={styles.hint}>
              Current length: <strong>{key.length}</strong> characters
            </p>
          </div>
        </section>

        <div className={styles.workspace}>
          <section className={styles.panel}>
            <div className={styles.cardHeader}>
              <div>
                <p className={styles.cardEyebrow}>Encrypt</p>
                <h2>Convert plaintext to ciphertext</h2>
              </div>
              <p className={styles.cardSubtitle}>
                Provide a 16-character key and any UTF-8 message.
              </p>
            </div>

            <div className={styles.fieldGroup}>
              <label className={styles.label}>Plaintext</label>
              <textarea
                className={styles.textarea}
                rows={6}
                placeholder="Paste or type any UTF-8 text…"
                value={plaintext}
                onChange={(event) => setPlaintext(event.target.value)}
              />
            </div>

            <div className={styles.badgeRow}>
              <span className={styles.badge}>
                <strong>{key.length}</strong> key chars
              </span>
              <span className={styles.badge}>
                <strong>{plaintext.length}</strong> plaintext chars
              </span>
            </div>

            <div className={styles.actionRow}>
              <button className={styles.button} onClick={handleEncrypt}>
                Encrypt message
              </button>
            </div>

            {encryptError ? (
              <p className={styles.error}>{encryptError}</p>
            ) : ciphertextHex ? (
              <div className={styles.output}>
                <div className={styles.resultHeader}>
                  <span className={styles.label}>Ciphertext (hex)</span>
                  <button
                    className={styles.copyButton}
                    onClick={() => handleCopy(ciphertextHex, "Ciphertext")}
                  >
                    Copy
                  </button>
                </div>
                <code className={styles.code}>{ciphertextHex}</code>
              </div>
            ) : (
              <p className={styles.emptyState}>Ciphertext will appear here.</p>
            )}
          </section>

          <section className={styles.panel}>
            <div className={styles.cardHeader}>
              <div>
                <p className={styles.cardEyebrow}>Decrypt</p>
                <h2>Bring ciphertext back to text</h2>
              </div>
              <p className={styles.cardSubtitle}>
                Reuse the same key and IV. Paste hex from the encryption card.
              </p>
            </div>

            <div className={styles.fieldGroup}>
              <label className={styles.label}>Ciphertext hex</label>
              <textarea
                className={styles.textarea}
                rows={6}
                placeholder="Paste hex output from the encryption card…"
                value={decryptHex}
                onChange={(event) => setDecryptHex(event.target.value)}
              />
            </div>

            <div className={styles.badgeRow}>
              <span className={styles.badge}>
                <strong>{decryptHex.length}</strong> hex chars
              </span>
              <span className={styles.badge}>
                <strong>{Math.ceil(decryptHex.length / 32) || 0}</strong> blocks
              </span>
            </div>

            <div className={styles.actionRow}>
              <button
                className={styles.buttonSecondary}
                onClick={handleDecrypt}
              >
                Decrypt ciphertext
              </button>
              <p className={styles.infoNote}>
                Expect hex length divisible by 32 (16-byte blocks).
              </p>
            </div>

            {decryptError ? (
              <p className={styles.error}>{decryptError}</p>
            ) : decryptedText ? (
              <div className={styles.output}>
                <div className={styles.resultHeader}>
                  <span className={styles.label}>Recovered plaintext</span>
                  <button
                    className={styles.copyButton}
                    onClick={() => handleCopy(decryptedText, "Plaintext")}
                  >
                    Copy
                  </button>
                </div>
                <pre className={styles.plain}>{decryptedText}</pre>
              </div>
            ) : (
              <p className={styles.emptyState}>
                Recovered text will show up here.
              </p>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
