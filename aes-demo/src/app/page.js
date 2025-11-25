"use client";

import { useEffect, useRef, useState } from "react";
import styles from "./page.module.css";
import { encryptText } from "@/lib/encrypt";
import { decryptText } from "@/lib/decrypt";

export default function Home() {
  const [key, setKey] = useState("A3F19C77D2B54E00A1B2C3D4E5F60718");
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
          <h1>AES encryption demo</h1>

          {copyFeedback && (
            <p className={styles.copyFeedback}>{copyFeedback}</p>
          )}
        </header>

        <section className={styles.keyPanel}>
          <div className={styles.keyInputWrap}>
            <p className={styles.cardEyebrow}>Shared key</p>
            <p className={styles.cardSubtitle}>
              AES-128 expects exactly 32 hexadecimal characters (16 bytes).
            </p>
            <label className={styles.label} htmlFor="shared-key">
              128-bit hex key
            </label>
            <input
              id="shared-key"
              className={styles.input}
              value={key}
              onChange={(event) => {
                const hexOnly = event.target.value.replace(/[^0-9a-fA-F]/g, "");
                setKey(hexOnly.slice(0, 32));
              }}
              maxLength={32}
            />
            <p className={styles.hint}>
              Current length: <strong>{key.length}</strong> hex characters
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
                <strong>{key.length}</strong> key hex chars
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
