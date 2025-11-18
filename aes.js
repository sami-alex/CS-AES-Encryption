/**
 * AES-128 implementation with ECB/CBC modes, PKCS#7 padding, and helpers.
 * Pure JavaScript, no external dependencies.
 */

const Nb = 4; // number of columns comprising the state (always 4 for AES)
const Nk = 4; // key length in 32-bit words for AES-128
const Nr = 10; // number of rounds for AES-128

const sBox = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe,
  0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4,
  0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7,
  0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3,
  0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09,
  0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3,
  0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe,
  0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
  0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92,
  0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c,
  0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19,
  0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
  0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2,
  0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
  0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
  0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86,
  0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e,
  0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
  0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const invSBox = [
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81,
  0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e,
  0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23,
  0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66,
  0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72,
  0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65,
  0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46,
  0x57, 0xa7, 0x8d, 0x9d, 0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
  0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca,
  0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91,
  0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6,
  0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8,
  0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f,
  0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2,
  0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4, 0x1f, 0xdd, 0xa8,
  0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93,
  0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb,
  0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6,
  0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const rCon = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const toUint8Array = (input) => {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (Array.isArray(input)) {
    return Uint8Array.from(input);
  }
  if (typeof input === "string") {
    return textEncoder.encode(input);
  }
  throw new TypeError("Unsupported input type for byte conversion");
};

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

const hexToBytes = (hex) => {
  if (hex.length % 2 !== 0) {
    throw new Error("Hex string must have an even length");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
};

const utf8ToBytes = (str) => textEncoder.encode(str);
const bytesToUtf8 = (bytes) => textDecoder.decode(bytes);

const pkcs7Pad = (data, blockSize = 16) => {
  const padding = blockSize - (data.length % blockSize || blockSize);
  const padded = new Uint8Array(data.length + padding);
  padded.set(data);
  padded.fill(padding, data.length);
  return padded;
};

const pkcs7Unpad = (data, blockSize = 16) => {
  if (data.length === 0 || data.length % blockSize !== 0) {
    throw new Error("Invalid PKCS#7 padding");
  }
  const padding = data[data.length - 1];
  if (padding === 0 || padding > blockSize) {
    throw new Error("Invalid PKCS#7 padding value");
  }
  for (let i = data.length - padding; i < data.length; i++) {
    if (data[i] !== padding) {
      throw new Error("Invalid PKCS#7 padding bytes");
    }
  }
  return data.slice(0, data.length - padding);
};

const rotWord = (word) => word.slice(1).concat(word[0]);

const subWord = (word) => word.map((b) => sBox[b]);

const xorWords = (a, b) => a.map((v, idx) => v ^ b[idx]);

const keyExpansion = (keyBytes) => {
  const key = toUint8Array(keyBytes);
  if (key.length !== 16) {
    throw new Error("AES-128 key must be 16 bytes");
  }
  const w = Array.from({ length: Nb * (Nr + 1) }, () => [0, 0, 0, 0]);
  for (let i = 0; i < Nk; i++) {
    w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
  }
  for (let i = Nk; i < Nb * (Nr + 1); i++) {
    let temp = w[i - 1].slice();
    if (i % Nk === 0) {
      temp = subWord(rotWord(temp));
      temp[0] ^= rCon[i / Nk];
    }
    w[i] = xorWords(w[i - Nk], temp);
  }
  return w;
};

const bytesToState = (bytes) => {
  const state = Array.from({ length: 4 }, () => Array(4).fill(0));
  for (let i = 0; i < 16; i++) {
    state[i % 4][Math.floor(i / 4)] = bytes[i];
  }
  return state;
};

const stateToBytes = (state) => {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = state[i % 4][Math.floor(i / 4)];
  }
  return bytes;
};

const addRoundKey = (state, roundKey) => {
  for (let c = 0; c < Nb; c++) {
    for (let r = 0; r < 4; r++) {
      state[r][c] ^= roundKey[c][r];
    }
  }
};

const subBytes = (state) => {
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < Nb; c++) {
      state[r][c] = sBox[state[r][c]];
    }
  }
};

const invSubBytes = (state) => {
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < Nb; c++) {
      state[r][c] = invSBox[state[r][c]];
    }
  }
};

const shiftRows = (state) => {
  state[1].push(state[1].shift());
  state[2].push(state[2].shift());
  state[2].push(state[2].shift());
  state[3].unshift(state[3].pop());
};

const invShiftRows = (state) => {
  state[1].unshift(state[1].pop());
  state[2].unshift(state[2].pop());
  state[2].unshift(state[2].pop());
  state[3].push(state[3].shift());
};

const xtime = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;

const mul = (a, b) => {
  let res = 0;
  while (b) {
    if (b & 1) res ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return res;
};

const mixColumns = (state) => {
  for (let c = 0; c < Nb; c++) {
    const col = state.map((row) => row[c]);
    state[0][c] = mul(0x02, col[0]) ^ mul(0x03, col[1]) ^ col[2] ^ col[3];
    state[1][c] = col[0] ^ mul(0x02, col[1]) ^ mul(0x03, col[2]) ^ col[3];
    state[2][c] = col[0] ^ col[1] ^ mul(0x02, col[2]) ^ mul(0x03, col[3]);
    state[3][c] = mul(0x03, col[0]) ^ col[1] ^ col[2] ^ mul(0x02, col[3]);
  }
};

const invMixColumns = (state) => {
  for (let c = 0; c < Nb; c++) {
    const col = state.map((row) => row[c]);
    state[0][c] =
      mul(0x0e, col[0]) ^
      mul(0x0b, col[1]) ^
      mul(0x0d, col[2]) ^
      mul(0x09, col[3]);
    state[1][c] =
      mul(0x09, col[0]) ^
      mul(0x0e, col[1]) ^
      mul(0x0b, col[2]) ^
      mul(0x0d, col[3]);
    state[2][c] =
      mul(0x0d, col[0]) ^
      mul(0x09, col[1]) ^
      mul(0x0e, col[2]) ^
      mul(0x0b, col[3]);
    state[3][c] =
      mul(0x0b, col[0]) ^
      mul(0x0d, col[1]) ^
      mul(0x09, col[2]) ^
      mul(0x0e, col[3]);
  }
};

const getRoundKey = (expandedKey, round) => {
  const roundKey = Array.from({ length: Nb }, () => [0, 0, 0, 0]);
  for (let c = 0; c < Nb; c++) {
    roundKey[c] = expandedKey[round * Nb + c];
  }
  return roundKey;
};

const cipherBlock = (blockBytes, expandedKey) => {
  const state = bytesToState(blockBytes);
  addRoundKey(state, getRoundKey(expandedKey, 0));
  for (let round = 1; round < Nr; round++) {
    subBytes(state);
    shiftRows(state);
    mixColumns(state);
    addRoundKey(state, getRoundKey(expandedKey, round));
  }
  subBytes(state);
  shiftRows(state);
  addRoundKey(state, getRoundKey(expandedKey, Nr));
  return stateToBytes(state);
};

const invCipherBlock = (blockBytes, expandedKey) => {
  const state = bytesToState(blockBytes);
  addRoundKey(state, getRoundKey(expandedKey, Nr));
  for (let round = Nr - 1; round > 0; round--) {
    invShiftRows(state);
    invSubBytes(state);
    addRoundKey(state, getRoundKey(expandedKey, round));
    invMixColumns(state);
  }
  invShiftRows(state);
  invSubBytes(state);
  addRoundKey(state, getRoundKey(expandedKey, 0));
  return stateToBytes(state);
};

const processBlocks = (data, keyBytes, handler) => {
  const expandedKey = keyExpansion(keyBytes);
  const result = new Uint8Array(data.length);
  for (let offset = 0; offset < data.length; offset += 16) {
    const block = data.slice(offset, offset + 16);
    result.set(handler(block, expandedKey), offset);
  }
  return result;
};

const aesEncryptBlock = (block, keyBytes) =>
  cipherBlock(toUint8Array(block), keyExpansion(keyBytes));

const aesDecryptBlock = (block, keyBytes) =>
  invCipherBlock(toUint8Array(block), keyExpansion(keyBytes));

const encryptECB = (plaintext, keyBytes) => {
  const padded = pkcs7Pad(toUint8Array(plaintext));
  return processBlocks(padded, keyBytes, cipherBlock);
};

const decryptECB = (ciphertext, keyBytes) => {
  const decrypted = processBlocks(
    toUint8Array(ciphertext),
    keyBytes,
    invCipherBlock
  );
  return pkcs7Unpad(decrypted);
};

const xorBytes = (a, b) => {
  const res = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    res[i] = a[i] ^ b[i];
  }
  return res;
};

const encryptCBC = (plaintext, keyBytes, iv) => {
  const padded = pkcs7Pad(toUint8Array(plaintext));
  const expandedKey = keyExpansion(keyBytes);
  const result = new Uint8Array(padded.length);
  let prev = toUint8Array(iv);
  if (prev.length !== 16) {
    throw new Error("CBC IV must be 16 bytes");
  }
  for (let offset = 0; offset < padded.length; offset += 16) {
    const block = padded.slice(offset, offset + 16);
    const xored = xorBytes(block, prev);
    const enc = cipherBlock(xored, expandedKey);
    result.set(enc, offset);
    prev = enc;
  }
  return result;
};

const decryptCBC = (ciphertext, keyBytes, iv) => {
  const data = toUint8Array(ciphertext);
  if (data.length % 16 !== 0) {
    throw new Error("CBC ciphertext must be multiple of 16 bytes");
  }
  const expandedKey = keyExpansion(keyBytes);
  const result = new Uint8Array(data.length);
  let prev = toUint8Array(iv);
  if (prev.length !== 16) {
    throw new Error("CBC IV must be 16 bytes");
  }
  for (let offset = 0; offset < data.length; offset += 16) {
    const block = data.slice(offset, offset + 16);
    const dec = invCipherBlock(block, expandedKey);
    const plainBlock = xorBytes(dec, prev);
    result.set(plainBlock, offset);
    prev = block;
  }
  return pkcs7Unpad(result);
};

module.exports = {
  keyExpansion,
  cipherBlock,
  invCipherBlock,
  aesEncryptBlock,
  aesDecryptBlock,
  encryptECB,
  decryptECB,
  encryptCBC,
  decryptCBC,
  pkcs7Pad,
  pkcs7Unpad,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  bytesToUtf8,
};

if (require.main === module) {
  const key = utf8ToBytes("Sixteen byte key");
  const iv = hexToBytes("000102030405060708090a0b0c0d0e0f");
  const message = "AES-128 demo message";

  const ecbCipher = encryptECB(message, key);
  const ecbPlain = bytesToUtf8(decryptECB(ecbCipher, key));

  const cbcCipher = encryptCBC(message, key, iv);
  const cbcPlain = bytesToUtf8(decryptCBC(cbcCipher, key, iv));

  console.log("Key (hex):", bytesToHex(key));
  console.log("IV  (hex):", bytesToHex(iv));
  console.log("ECB cipher:", bytesToHex(ecbCipher));
  console.log("ECB plain :", ecbPlain);
  console.log("CBC cipher:", bytesToHex(cbcCipher));
  console.log("CBC plain :", cbcPlain);
}
