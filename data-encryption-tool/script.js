const algorithmSelect = document.getElementById('algorithm');
const generateKeyButton = document.getElementById('generateKey');
const keyStatus = document.getElementById('keyStatus');
const encryptTextButton = document.getElementById('encryptText');
const decryptTextButton = document.getElementById('decryptText');
const encryptFileButton = document.getElementById('encryptFile');
const decryptFileButton = document.getElementById('decryptFile');
const inputText = document.getElementById('inputText');
const outputText = document.getElementById('outputText');
const fileInput = document.getElementById('fileInput');
const selectedAlgo = document.getElementById('selectedAlgo');
const lastOperation = document.getElementById('lastOperation');
const elapsedTime = document.getElementById('elapsedTime');
const securityNotes = document.getElementById('securityNotes');

let cryptoKey = null;
let rsaKeyPair = null;

function updateStatus(message) {
  keyStatus.textContent = message;
}

function updateMetrics(operation, timeMs) {
  selectedAlgo.textContent = algorithmSelect.value === 'aes' ? 'AES-GCM' : 'RSA-OAEP';
  lastOperation.textContent = operation;
  elapsedTime.textContent = `${timeMs.toFixed(2)} ms`;
}

function setSecurityNotes() {
  const notes = algorithmSelect.value === 'aes'
    ? [
        'AES provides fast symmetric encryption for bulk data.',
        'Use a secure key store to protect the secret key.',
        'GCM mode adds integrity protection for ciphertext.',
      ]
    : [
        'RSA is asymmetric and best suited for encrypting short secrets.',
        'Key pair protection is critical for maintaining confidentiality.',
        'RSA-OAEP is a secure padding scheme for modern use.',
      ];

  securityNotes.innerHTML = notes.map(n => `<li>${n}</li>`).join('');
}

async function generateKeys() {
  if (algorithmSelect.value === 'aes') {
    const key = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    cryptoKey = key;
    rsaKeyPair = null;
    updateStatus('AES-256 key generated.');
  } else {
    const pair = await window.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt']
    );
    rsaKeyPair = pair;
    cryptoKey = null;
    updateStatus('RSA key pair generated.');
  }
  setSecurityNotes();
}

async function encryptData(plain) {
  const start = performance.now();
  const encoder = new TextEncoder();

  if (algorithmSelect.value === 'aes') {
    if (!cryptoKey) throw new Error('AES key not generated.');

    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encoded = encoder.encode(plain);
    const cipher = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      encoded
    );

    const result = new Uint8Array(iv.byteLength + cipher.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(cipher), iv.byteLength);

    const output = arrayBufferToBase64(result.buffer);
    updateMetrics('Encrypt text', performance.now() - start);
    return `AES-GCM:${output}`;
  }

  if (!rsaKeyPair) throw new Error('RSA key pair not generated.');

  const encoded = encoder.encode(plain);
  const cipher = await crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    rsaKeyPair.publicKey,
    encoded
  );

  updateMetrics('Encrypt text', performance.now() - start);
  return `RSA-OAEP:${arrayBufferToBase64(cipher)}`;
}

function parseEncryptedText(input) {
  const trimmed = String(input || '').trim();
  const match = /^(AES-GCM|RSA-OAEP):([A-Za-z0-9+/=\s\r\n-]+)$/.exec(trimmed);
  if (!match) return null;
  return { algo: match[1], payloadBase64: match[2].replace(/\s+/g, '') };
}

async function decryptData(cipherText) {
  const start = performance.now();
  const parsed = parseEncryptedText(cipherText);

  // If user pasted with prefix, we auto-detect; otherwise we fall back to UI selection.
  const effectiveAlgo = parsed
    ? parsed.algo
    : (algorithmSelect.value === 'aes' ? 'AES-GCM' : 'RSA-OAEP');
  const payloadBase64 = parsed ? parsed.payloadBase64 : cipherText;

  if (effectiveAlgo === 'AES-GCM') {
    if (!cryptoKey) throw new Error('AES key not generated.');

    const encrypted = base64ToArrayBuffer(payloadBase64);
    const iv = encrypted.slice(0, 12);
    const cipher = encrypted.slice(12);

    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      cipher
    );

    updateMetrics('Decrypt text', performance.now() - start);
    return new TextDecoder().decode(plainBuffer);
  }

  if (!rsaKeyPair) throw new Error('RSA key pair not generated.');

  const cipher = base64ToArrayBuffer(payloadBase64);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    rsaKeyPair.privateKey,
    cipher
  );

  updateMetrics('Decrypt text', performance.now() - start);
  return new TextDecoder().decode(plainBuffer);
}

function packFileData(fileName, fileData) {
  const encoder = new TextEncoder();
  const fileNameBytes = encoder.encode(fileName);
  const fileNameLength = fileNameBytes.length;
  const header = new Uint8Array(4 + fileNameLength + fileData.byteLength);
  const view = new DataView(header.buffer);
  view.setUint32(0, fileNameLength, true);
  header.set(fileNameBytes, 4);
  header.set(new Uint8Array(fileData), 4 + fileNameLength);
  return header.buffer;
}

function unpackFileData(buffer) {
  const bytes = new Uint8Array(buffer);
  if (bytes.byteLength < 4) {
    throw new Error('Encrypted file data is invalid or truncated.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fileNameLength = view.getUint32(0, true);
  const start = 4;
  const end = start + fileNameLength;
  if (end > bytes.byteLength) {
    throw new Error('Encrypted file metadata is corrupted.');
  }
  const fileName = new TextDecoder().decode(bytes.slice(start, end));
  const fileData = bytes.slice(end);
  return { fileName, fileData: fileData.buffer };
}

function getRsaParams() {
  // RSA-OAEP with SHA-256 and 2048-bit key.
  const k = 2048 / 8; // 256 bytes ciphertext length
  const hLen = 32; // SHA-256
  const maxPlainBytes = k - 2 * hLen - 2; // 190 bytes max plaintext per RSA operation
  return { kBytes: k, maxPlainBytes, chunkCipherBytes: k };
}

async function encryptFile() {
  if (!fileInput.files.length) {
    alert('Choose a file first.');
    return;
  }
  if (algorithmSelect.value !== 'aes' && !rsaKeyPair) {
    alert('Generate a RSA key pair first.');
    return;
  }
  if (algorithmSelect.value === 'aes' && !cryptoKey) {
    alert('Generate an AES key first.');
    return;
  }

  const file = fileInput.files[0];
  const arrayBuffer = await file.arrayBuffer();
  const start = performance.now();
  let encrypted;

  if (algorithmSelect.value === 'aes') {
    const payload = packFileData(file.name, arrayBuffer);
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      payload
    );

    const result = new Uint8Array(iv.byteLength + cipher.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(cipher), iv.byteLength);
    encrypted = result.buffer;
  } else {
    const payload = packFileData(file.name, arrayBuffer);
    const bytes = new Uint8Array(payload);
    const { maxPlainBytes } = getRsaParams();

    const encryptedChunks = [];
    for (let i = 0; i < bytes.length; i += maxPlainBytes) {
      const chunk = bytes.slice(i, i + maxPlainBytes);
      const cipher = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        rsaKeyPair.publicKey,
        chunk
      );
      encryptedChunks.push(new Uint8Array(cipher));
    }

    const totalLength = encryptedChunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
    const encryptedBytes = new Uint8Array(totalLength);
    let offset = 0;
    encryptedChunks.forEach(chunk => {
      encryptedBytes.set(chunk, offset);
      offset += chunk.byteLength;
    });

    encrypted = encryptedBytes.buffer;
  }

  downloadBlob(new Blob([encrypted]), `${file.name}.${algorithmSelect.value}.enc`);
  updateMetrics('Encrypt file', performance.now() - start);
}

async function decryptFile() {
  if (!fileInput.files.length) {
    alert('Choose a file first.');
    return;
  }
  if (algorithmSelect.value !== 'aes' && !rsaKeyPair) {
    alert('Generate a RSA key pair first.');
    return;
  }
  if (algorithmSelect.value === 'aes' && !cryptoKey) {
    alert('Generate an AES key first.');
    return;
  }

  const file = fileInput.files[0];
  const encrypted = new Uint8Array(await file.arrayBuffer());
  const start = performance.now();
  let decryptedBuffer;

  if (algorithmSelect.value === 'aes') {
    if (encrypted.byteLength < 12) {
      throw new Error('Encrypted AES file is invalid or truncated.');
    }

    const iv = encrypted.slice(0, 12);
    const cipher = encrypted.slice(12);

    decryptedBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      cryptoKey,
      cipher
    );
  } else {
    const { chunkCipherBytes } = getRsaParams();
    if (encrypted.byteLength % chunkCipherBytes !== 0) {
      throw new Error('Encrypted RSA file is invalid/corrupted (unexpected ciphertext size).');
    }

    const decryptedChunks = [];
    for (let i = 0; i < encrypted.length; i += chunkCipherBytes) {
      const chunk = encrypted.slice(i, i + chunkCipherBytes);
      const plain = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        rsaKeyPair.privateKey,
        chunk
      );
      decryptedChunks.push(new Uint8Array(plain));
    }

    const totalLength = decryptedChunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
    const decryptedBytes = new Uint8Array(totalLength);
    let offset = 0;
    decryptedChunks.forEach(chunk => {
      decryptedBytes.set(chunk, offset);
      offset += chunk.byteLength;
    });
    decryptedBuffer = decryptedBytes.buffer;
  }

  const { fileName, fileData } = unpackFileData(decryptedBuffer);
  downloadBlob(new Blob([fileData]), fileName);
  updateMetrics('Decrypt file', performance.now() - start);
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return window.btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = window.atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function downloadBlob(blob, filename) {
  const anchor = document.createElement('a');
  anchor.href = URL.createObjectURL(blob);
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  setTimeout(() => {
    URL.revokeObjectURL(anchor.href);
    anchor.remove();
  }, 100);
}

async function handleEncryptText() {
  try {
    if (!cryptoKey && !rsaKeyPair) {
      alert('Generate a key first.');
      return;
    }
    outputText.value = await encryptData(inputText.value);
  } catch (error) {
    alert(error.message);
  }
}

async function handleDecryptText() {
  try {
    if (!cryptoKey && !rsaKeyPair) {
      alert('Generate a key first.');
      return;
    }
    outputText.value = await decryptData(inputText.value.trim());
  } catch (error) {
    alert('Decryption failed: ' + error.message);
  }
}

algorithmSelect.addEventListener('change', () => {
  updateStatus('Algorithm changed. Generate a new key for this mode.');
  setSecurityNotes();
  outputText.value = '';
});

generateKeyButton.addEventListener('click', generateKeys);
encryptTextButton.addEventListener('click', handleEncryptText);
decryptTextButton.addEventListener('click', handleDecryptText);
encryptFileButton.addEventListener('click', encryptFile);
decryptFileButton.addEventListener('click', decryptFile);

setSecurityNotes();

