import {
  decryptCBC,
  decryptECB,
  utf8ToBytes,
  bytesToUtf8,
  hexToBytes,
} from "./aes-core";

const ensureKeyBytes = (key) => {
  if (key.length !== 16) {
    throw new Error("Key must be exactly 16 characters for AES-128.");
  }
  return utf8ToBytes(key);
};

const ensureIvBytes = (iv) => {
  const bytes = hexToBytes(iv);
  if (bytes.length !== 16) {
    throw new Error("IV must be 16 bytes (32 hex characters).");
  }
  return bytes;
};

export const decryptText = ({ ciphertextHex, key, iv, mode }) => {
  if (!ciphertextHex) {
    throw new Error("Provide ciphertext (hex) to decrypt.");
  }

  const keyBytes = ensureKeyBytes(key);
  const ciphertextBytes = hexToBytes(ciphertextHex);

  const plaintextBytes =
    mode === "CBC"
      ? decryptCBC(ciphertextBytes, keyBytes, ensureIvBytes(iv))
      : decryptECB(ciphertextBytes, keyBytes);

  return {
    plaintextBytes,
    plaintext: bytesToUtf8(plaintextBytes),
  };
};
