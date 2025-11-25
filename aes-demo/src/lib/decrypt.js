import { decryptECB, bytesToUtf8, hexToBytes } from "./aes-core";

const ensureKeyBytes = (key) => {
  if (!key) {
    throw new Error("Provide a hexadecimal key to decrypt.");
  }
  const normalized = key.startsWith("0x") ? key.slice(2) : key;
  if (normalized.length !== 32 || !/^[0-9a-fA-F]+$/.test(normalized)) {
    throw new Error("Hex key must be exactly 32 characters (16 bytes).");
  }
  return hexToBytes(normalized);
};

export const decryptText = ({ ciphertextHex, key }) => {
  if (!ciphertextHex) {
    throw new Error("Provide ciphertext (hex) to decrypt.");
  }

  const keyBytes = ensureKeyBytes(key);
  const ciphertextBytes = hexToBytes(ciphertextHex);

  const plaintextBytes = decryptECB(ciphertextBytes, keyBytes);

  return {
    plaintextBytes,
    plaintext: bytesToUtf8(plaintextBytes),
  };
};
