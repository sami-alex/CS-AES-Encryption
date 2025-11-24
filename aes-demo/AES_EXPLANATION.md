# AES Encryption/Decryption - Detailed Function Explanation

This document explains each function in the AES implementation, what it does, and why it's necessary.

## Table of Contents

1. [Constants and Lookup Tables](#constants-and-lookup-tables)
2. [Data Conversion Functions](#data-conversion-functions)
3. [Padding Functions](#padding-functions)
4. [Key Expansion](#key-expansion)
5. [State Matrix Operations](#state-matrix-operations)
6. [AES Core Operations](#aes-core-operations)
7. [Block Cipher Operations](#block-cipher-operations)
8. [Mode-Specific Operations](#mode-specific-operations)
9. [Wrapper Functions](#wrapper-functions)

---

## Constants and Lookup Tables

### `Nb = 4`, `Nk = 4`, `Nr = 10`

- **What**: AES-128 configuration constants
- **Why**:
  - `Nb = 4`: Number of columns in the state matrix (always 4 for AES)
  - `Nk = 4`: Number of 32-bit words in the key (4 words × 4 bytes = 16 bytes = 128 bits)
  - `Nr = 10`: Number of rounds (10 rounds for AES-128)
- **Purpose**: These define the AES-128 variant. Different key sizes use different `Nk` and `Nr` values.

### `sBox` (Substitution Box)

- **What**: A 256-byte lookup table for byte substitution
- **Why**: Provides non-linearity to the cipher, making it resistant to linear and differential cryptanalysis
- **How it works**: Each byte in the state is replaced with a corresponding byte from the S-box
- **Security**: The S-box is designed to be non-linear and have no fixed points (no byte maps to itself)

### `invSBox` (Inverse Substitution Box)

- **What**: The inverse lookup table for decryption
- **Why**: Needed to reverse the SubBytes operation during decryption
- **How it works**: Maps each byte back to its original value before S-box substitution

### `rCon` (Round Constants)

- **What**: Array of round constants: `[0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]`
- **Why**: Used in key expansion to ensure each round key is different and unpredictable
- **How it works**: XORed with the first byte of words during key expansion when `i % Nk === 0`

---

## Data Conversion Functions

### `toUint8Array(input)`

- **What**: Converts various input types to `Uint8Array`
- **Why**: AES operates on bytes, so we need a consistent byte array format
- **Handles**:
  - `Uint8Array`: Returns as-is (already bytes)
  - `Array`: Converts to `Uint8Array`
  - `string`: Encodes to UTF-8 bytes
- **Why needed**: Different parts of the code may pass strings, arrays, or byte arrays, so this normalizes everything

### `bytesToHex(bytes)`

- **What**: Converts byte array to hexadecimal string
- **Why**:
  - Human-readable format for display
  - Easy to transmit/store as text
  - Standard format for cryptographic data exchange
- **Example**: `[0x41, 0x42]` → `"4142"`

### `hexToBytes(hex)`

- **What**: Converts hexadecimal string to byte array
- **Why**:
  - Reverse of `bytesToHex`
  - Needed when receiving hex-encoded ciphertext or IV
  - Validates hex string has even length (each byte = 2 hex chars)

### `utf8ToBytes(str)`

- **What**: Encodes UTF-8 string to bytes
- **Why**:
  - AES encrypts bytes, not strings
  - UTF-8 encoding handles international characters correctly
  - Standard encoding for text-to-bytes conversion

### `bytesToUtf8(bytes)`

- **What**: Decodes bytes back to UTF-8 string
- **Why**:
  - Reverse of `utf8ToBytes`
  - Converts decrypted bytes back to readable text
  - Handles multi-byte characters correctly

---

## Padding Functions

### `pkcs7Pad(data, blockSize = 16)`

- **What**: Adds PKCS#7 padding to data
- **Why**:
  - AES is a block cipher that works on 16-byte blocks
  - Data may not be a multiple of 16 bytes
  - Padding ensures all blocks are exactly 16 bytes
- **How it works**:
  1. Calculates padding needed: `padding = blockSize - (data.length % blockSize)`
  2. If data is already a multiple of blockSize, adds a full block of padding
  3. Fills padding bytes with the padding value (e.g., if 5 bytes needed, all 5 bytes = 0x05)
- **Example**:
  - Data: `[0x41, 0x42, 0x43]` (3 bytes)
  - Padded: `[0x41, 0x42, 0x43, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d]` (13 bytes of 0x0d)

### `pkcs7Unpad(data, blockSize = 16)`

- **What**: Removes PKCS#7 padding from data
- **Why**:
  - Reverse of `pkcs7Pad`
  - Restores original data length
  - Validates padding is correct (security check)
- **How it works**:
  1. Reads last byte to get padding value
  2. Validates padding value is valid (1-16)
  3. Checks all padding bytes match the padding value
  4. Returns data without padding
- **Security**: Validates padding to prevent padding oracle attacks

---

## Key Expansion

### `rotWord(word)`

- **What**: Rotates a 4-byte word left by 1 byte
- **Why**: Part of key expansion algorithm
- **Example**: `[0x01, 0x02, 0x03, 0x04]` → `[0x02, 0x03, 0x04, 0x01]`

### `subWord(word)`

- **What**: Applies S-box substitution to each byte in a word
- **Why**: Adds non-linearity to key expansion
- **How**: Maps each byte through the S-box lookup table

### `xorWords(a, b)`

- **What**: XORs two words byte-by-byte
- **Why**: Combines words during key expansion
- **Security**: XOR is used because it's reversible and provides good diffusion

### `keyExpansion(keyBytes)`

- **What**: Expands a 16-byte key into 44 words (11 round keys × 4 words each)
- **Why**:
  - AES needs different keys for each round
  - Each round uses a unique round key derived from the original key
  - Provides key schedule for all 10 rounds + initial round
- **How it works**:
  1. **Initial words**: First 4 words come directly from the key
  2. **Subsequent words**: For each word `w[i]`:
     - If `i % 4 === 0`: Apply `rotWord`, `subWord`, and XOR with `rCon`
     - Otherwise: Just XOR with previous word
     - Then XOR with `w[i-4]` (word from 4 positions back)
- **Result**: 44 words (176 bytes) used for 11 round keys

---

## State Matrix Operations

### `bytesToState(bytes)`

- **What**: Converts 16 bytes into a 4×4 state matrix
- **Why**: AES operations work on a 4×4 matrix, not a linear array
- **Layout**: Bytes are arranged column-wise:
  ```
  [b0,  b4,  b8,  b12]  ← Row 0
  [b1,  b5,  b9,  b13]  ← Row 1
  [b2,  b6,  b10, b14]  ← Row 2
  [b3,  b7,  b11, b15]  ← Row 3
  ```
- **Why column-wise**: Makes column operations (MixColumns) more efficient

### `stateToBytes(state)`

- **What**: Converts 4×4 state matrix back to 16 bytes
- **Why**: Reverse of `bytesToState`, needed to output encrypted/decrypted data
- **Layout**: Extracts bytes in the same column-wise order

---

## AES Core Operations

### `addRoundKey(state, roundKey)`

- **What**: XORs the state with the round key
- **Why**:
  - Introduces the key material into the encryption
  - Applied at the start, end, and between rounds
  - Provides key-dependent transformation
- **Security**: XOR is reversible (A XOR B XOR B = A), making decryption possible

### `subBytes(state)`

- **What**: Replaces each byte in the state with its S-box value
- **Why**:
  - Provides non-linearity (critical for security)
  - Breaks up patterns in the plaintext
  - Resistant to linear and differential cryptanalysis
- **How**: Each byte `state[r][c]` becomes `sBox[state[r][c]]`

### `invSubBytes(state)`

- **What**: Replaces each byte with its inverse S-box value
- **Why**: Reverse of `subBytes` for decryption
- **How**: Each byte `state[r][c]` becomes `invSBox[state[r][c]]`

### `shiftRows(state)`

- **What**: Shifts rows of the state matrix:
  - Row 0: No shift
  - Row 1: Shift left by 1
  - Row 2: Shift left by 2
  - Row 3: Shift left by 3
- **Why**:
  - Provides diffusion (spreads changes across columns)
  - Ensures bytes in different positions interact
  - Breaks up column structure
- **Security**: Without this, columns would be independent, weakening security

### `invShiftRows(state)`

- **What**: Shifts rows right (reverse of `shiftRows`)
- **Why**: Needed for decryption to reverse the row shifts
- **How**:
  - Row 1: Shift right by 1
  - Row 2: Shift right by 2
  - Row 3: Shift right by 3

### `xtime(a)`

- **What**: Multiplies a byte by 2 in Galois Field GF(2⁸)
- **Why**: Used for Galois field multiplication in MixColumns
- **How**:
  - Left shift by 1 bit
  - If high bit was set, XOR with 0x1b (reduction polynomial)
  - This is GF(2⁸) arithmetic, not regular multiplication

### `mul(a, b)`

- **What**: Multiplies two bytes in Galois Field GF(2⁸)
- **Why**: Needed for MixColumns operation
- **How**: Uses repeated `xtime` operations (binary multiplication)
- **Why GF(2⁸)**: Provides mathematical properties needed for invertibility

### `mixColumns(state)`

- **What**: Multiplies each column by a fixed matrix in GF(2⁸)
- **Why**:
  - Provides strong diffusion (changes spread across rows)
  - Ensures all bytes in a column affect all bytes in the next state
  - Critical for security - without this, AES would be much weaker
- **How**: Each column is transformed using matrix multiplication:
  ```
  [02 03 01 01]   [s0]
  [01 02 03 01] × [s1]
  [01 01 02 03]   [s2]
  [03 01 01 02]   [s3]
  ```
- **Security**: This is the most computationally expensive operation but essential

### `invMixColumns(state)`

- **What**: Multiplies each column by the inverse matrix
- **Why**: Reverse of `mixColumns` for decryption
- **How**: Uses different coefficients (0x0e, 0x0b, 0x0d, 0x09) to invert the transformation

### `getRoundKey(expandedKey, round)`

- **What**: Extracts the round key for a specific round
- **Why**: Each round needs a different 16-byte key
- **How**: Takes 4 consecutive words from the expanded key array

---

## Block Cipher Operations

### `cipherBlock(blockBytes, expandedKey)`

- **What**: Encrypts a single 16-byte block
- **Why**: Core encryption function - this is where AES actually encrypts
- **Steps**:
  1. Convert bytes to state matrix
  2. **Initial Round**: AddRoundKey (round 0)
  3. **Rounds 1-9**: SubBytes → ShiftRows → MixColumns → AddRoundKey
  4. **Final Round**: SubBytes → ShiftRows → AddRoundKey (no MixColumns)
- **Why no MixColumns in final round**: Not needed - AddRoundKey provides final key mixing
- **Security**: This 10-round structure provides strong security for AES-128

### `invCipherBlock(blockBytes, expandedKey)`

- **What**: Decrypts a single 16-byte block
- **Why**: Reverse of `cipherBlock`
- **Steps** (in reverse order):
  1. Convert bytes to state matrix
  2. **Initial Round**: AddRoundKey (round 10)
  3. **Rounds 9-1**: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
  4. **Final Round**: InvShiftRows → InvSubBytes → AddRoundKey (round 0)
- **Why reverse order**: Must undo operations in reverse sequence

### `processBlocks(data, keyBytes, handler)`

- **What**: Processes multiple 16-byte blocks
- **Why**:
  - Data is usually longer than 16 bytes
  - Splits data into blocks and processes each
  - Handles both encryption and decryption (via handler parameter)
- **How**:
  1. Expands key once (efficient)
  2. Splits data into 16-byte blocks
  3. Processes each block with the handler function
  4. Combines results

---

## Mode-Specific Operations

### `xorBytes(a, b)`

- **What**: XORs two byte arrays element-wise
- **Why**:
  - Used in CBC mode for chaining
  - Simple, fast, and reversible operation
- **Security**: XOR is used because it's its own inverse

### `encryptECB(plaintext, keyBytes)`

- **What**: Electronic Codebook mode encryption
- **Why**: Simplest mode - each block encrypted independently
- **How**:
  1. Pad plaintext to multiple of 16 bytes
  2. Process each block independently
- **Security Note**: **ECB is insecure for repeated patterns** - same plaintext blocks produce same ciphertext blocks. Use CBC for security.

### `decryptECB(ciphertext, keyBytes)`

- **What**: ECB mode decryption
- **Why**: Reverse of `encryptECB`
- **How**:
  1. Decrypt each block
  2. Remove padding

### `encryptCBC(plaintext, keyBytes, iv)`

- **What**: Cipher Block Chaining mode encryption
- **Why**:
  - More secure than ECB
  - Each block depends on previous block
  - Same plaintext blocks produce different ciphertext (due to chaining)
- **How**:
  1. Pad plaintext
  2. For each block:
     - XOR block with previous ciphertext (or IV for first block)
     - Encrypt the result
     - Use encrypted result as "previous" for next block
- **IV (Initialization Vector)**:
  - Must be random and unique for each encryption
  - Ensures same plaintext produces different ciphertext
  - Does not need to be secret (can be transmitted with ciphertext)

### `decryptCBC(ciphertext, keyBytes, iv)`

- **What**: CBC mode decryption
- **Why**: Reverse of `encryptCBC`
- **How**:
  1. For each block:
     - Decrypt the block
     - XOR with previous ciphertext (or IV for first block)
     - Use current ciphertext as "previous" for next block
  2. Remove padding
- **Note**: Must use the same IV used during encryption

---

## Wrapper Functions

### `encrypt.js` - Encryption Wrapper

#### `ensureKeyBytes(key)`

- **What**: Validates and converts key to bytes
- **Why**:
  - Ensures key is exactly 16 characters (AES-128 requirement)
  - Converts string to bytes for encryption
  - Provides clear error messages

#### `ensureIvBytes(iv)`

- **What**: Validates and converts IV from hex to bytes
- **Why**:
  - IV is typically provided as hex string
  - Ensures IV is exactly 16 bytes
  - Validates format before use

#### `encryptText({ message, key, iv, mode })`

- **What**: High-level encryption function
- **Why**:
  - User-friendly interface
  - Handles mode selection (ECB vs CBC)
  - Manages key/IV conversion
  - Returns both bytes and hex format
- **Flow**:
  1. Validate inputs
  2. Convert key to bytes
  3. Convert IV to bytes (if CBC)
  4. Call appropriate mode function
  5. Convert result to hex for display

### `decrypt.js` - Decryption Wrapper

#### `ensureKeyBytes(key)` and `ensureIvBytes(iv)`

- **What**: Same as encryption wrapper
- **Why**: Same validation needed for decryption

#### `decryptText({ ciphertextHex, key, iv, mode })`

- **What**: High-level decryption function
- **Why**:
  - User-friendly interface
  - Handles hex input (common format)
  - Manages mode selection
  - Returns both bytes and UTF-8 string
- **Flow**:
  1. Validate inputs
  2. Convert key to bytes
  3. Convert hex ciphertext to bytes
  4. Convert IV to bytes (if CBC)
  5. Call appropriate mode function
  6. Convert result to UTF-8 string

---

## Complete Encryption Flow (Example: CBC Mode)

1. **User Input**: Message string, 16-char key, hex IV, mode="CBC"
2. **encryptText()**: Validates and converts inputs
3. **encryptCBC()**:
   - Converts message to bytes
   - Pads to 16-byte blocks
   - Expands key (once)
4. **For each block**:
   - XOR with previous ciphertext/IV
   - **cipherBlock()**: Encrypt the block
     - Convert to state matrix
     - AddRoundKey (round 0)
     - For rounds 1-9: SubBytes → ShiftRows → MixColumns → AddRoundKey
     - Final round: SubBytes → ShiftRows → AddRoundKey
     - Convert back to bytes
   - Use result as "previous" for next block
5. **Return**: Encrypted bytes and hex string

## Complete Decryption Flow (Example: CBC Mode)

1. **User Input**: Hex ciphertext, 16-char key, hex IV, mode="CBC"
2. **decryptText()**: Validates and converts inputs
3. **decryptCBC()**:
   - Converts hex to bytes
   - Expands key (once)
4. **For each block**:
   - **invCipherBlock()**: Decrypt the block
     - Convert to state matrix
     - AddRoundKey (round 10)
     - For rounds 9-1: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
     - Final round: InvShiftRows → InvSubBytes → AddRoundKey (round 0)
     - Convert back to bytes
   - XOR with previous ciphertext/IV
   - Use current ciphertext as "previous" for next block
5. **Remove padding**: Restore original length
6. **Return**: Decrypted bytes and UTF-8 string

---

## Security Considerations

1. **Key Management**: Keys must be kept secret and never reused
2. **IV for CBC**: Must be random and unique for each encryption
3. **Padding Oracle**: PKCS#7 padding validation prevents some attacks
4. **ECB Weakness**: Never use ECB for multiple blocks - patterns are visible
5. **Key Size**: This implementation uses AES-128 (128-bit keys)

---

## Why Each Function Exists

- **Conversion functions**: Bridge between human-readable formats and byte operations
- **Padding**: Makes variable-length data work with fixed-size blocks
- **Key expansion**: Generates round keys from a single master key
- **State matrix**: Organizes data for efficient matrix operations
- **Core operations**: Provide confusion (SubBytes), diffusion (ShiftRows, MixColumns), and key mixing (AddRoundKey)
- **Block cipher**: Combines all operations into encryption/decryption
- **Modes**: Provide different security properties (ECB vs CBC)
- **Wrappers**: Provide user-friendly interfaces and input validation

Each function is essential - removing any would break the encryption or weaken security!
