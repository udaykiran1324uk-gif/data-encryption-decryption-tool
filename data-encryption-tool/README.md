# Data Encryption and Decryption Tool

A web-based tool for encrypting and decrypting messages and files using AES-GCM and RSA-OAEP.

## Features

- Generate AES-256 symmetric keys and RSA-2048 key pairs.
- Encrypt and decrypt text using the selected algorithm.
- Encrypt and decrypt files from the browser.
- Compare algorithm performance and security notes.

## Getting Started

1. Open `index.html` in a modern browser.
2. Choose either `AES-GCM` or `RSA-OAEP`.
3. Generate a key or key pair.
4. Enter text to encrypt/decrypt, or select a file.

## Notes

- AES is faster for large data and file encryption.
- RSA is better for encrypting short secrets or exchanging keys.
- Web Crypto API requires a secure context for some browsers (`https://` or `localhost`).

## Project Structure

- `index.html` - user interface.
- `styles.css` - styling for the tool.
- `script.js` - encryption and decryption logic.
