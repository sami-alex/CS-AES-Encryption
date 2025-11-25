import { encryptECB, hexToBytes, bytesToHex } from "./aes-core";

const ensureKeyBytes = (key) => {
  if (!key) {
    throw new Error("Provide a hexadecimal key to encrypt.");
  }
  const normalized = key.startsWith("0x") ? key.slice(2) : key;
  if (normalized.length !== 32 || !/^[0-9a-fA-F]+$/.test(normalized)) {
    throw new Error("Hex key must be exactly 32 characters (16 bytes).");
  }
  return hexToBytes(normalized);
};

export const encryptText = ({ message, key }) => {
  if (!message) {
    throw new Error("Provide a message to encrypt.");
  }

  const keyBytes = ensureKeyBytes(key);

  const ciphertext = encryptECB(message, keyBytes);

  return {
    ciphertext,
    ciphertextHex: bytesToHex(ciphertext),
  };
};
