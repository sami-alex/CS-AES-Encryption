import { encryptCBC, utf8ToBytes, hexToBytes, bytesToHex } from "./aes-core";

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

export const encryptText = ({ message, key, iv }) => {
  if (!message) {
    throw new Error("Provide a message to encrypt.");
  }

  const keyBytes = ensureKeyBytes(key);

  const ciphertext = encryptCBC(message, keyBytes, ensureIvBytes(iv));

  return {
    ciphertext,
    ciphertextHex: bytesToHex(ciphertext),
  };
};
