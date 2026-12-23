/*
 * SayWhatUWant end-to-end encryption (Web Crypto API).
 *
 *   passphrase --PBKDF2-SHA256--> KEK  --AES-GCM wrap--> wrapped_dek   (stored on server)
 *   recovery key (256 random bits) --AES-GCM wrap-->     recovery_wrapped_dek
 *   DEK (random AES-256) --AES-GCM--> each journal entry
 *
 * The server only ever sees wrapped keys and entry ciphertext. The passphrase, recovery key
 * and DEK never leave the browser.
 *
 * Entry blob: [version=1][12-byte IV][AES-GCM ciphertext + tag], base64-encoded for transport.
 */
(function (root) {
  'use strict';

  var cr = root.crypto || (typeof require !== 'undefined' ? require('crypto').webcrypto : null);
  var subtle = cr.subtle;
  var te = new TextEncoder();
  var td = new TextDecoder();

  var VERSION = 1;
  var IV_LEN = 12;
  var SALT_LEN = 16;
  var DEFAULT_ITERATIONS = 600000;
  var MIN_PASSPHRASE = 12;

  // ---- encoding helpers ----
  function toB64(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromB64(s) {
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function concat() {
    var len = 0, i;
    for (i = 0; i < arguments.length; i++) len += arguments[i].length;
    var out = new Uint8Array(len), off = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], off); off += arguments[i].length; }
    return out;
  }
  function randomBytes(n) { return cr.getRandomValues(new Uint8Array(n)); }

  // ---- key derivation / wrapping ----
  async function deriveKek(passphrase, salt, iterations) {
    var base = await subtle.importKey('raw', te.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  }

  function generateDek() {
    // Extractable only so it can be wrapped; the copy kept in the browser is non-extractable.
    return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }

  async function wrapDek(dek, kek) {
    var iv = randomBytes(IV_LEN);
    var ct = await subtle.wrapKey('raw', dek, kek, { name: 'AES-GCM', iv: iv });
    return concat(iv, new Uint8Array(ct));
  }

  function unwrapDek(blob, kek, extractable) {
    return subtle.unwrapKey('raw', blob.slice(IV_LEN), kek, { name: 'AES-GCM', iv: blob.slice(0, IV_LEN) },
      { name: 'AES-GCM', length: 256 }, !!extractable, ['encrypt', 'decrypt']);
  }

  // ---- recovery key ----
  function formatRecoveryKey(raw) {
    var hex = Array.prototype.map.call(raw, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
    return hex.match(/.{8}/g).join('-');
  }
  function parseRecoveryKey(text) {
    var hex = String(text).replace(/[^0-9a-fA-F]/g, '');
    if (hex.length !== 64) throw new Error('Recovery key must be 64 hex characters.');
    var out = new Uint8Array(32);
    for (var i = 0; i < 32; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function recoveryKek(raw) {
    return subtle.importKey('raw', raw, 'AES-GCM', false, ['wrapKey', 'unwrapKey']);
  }

  // ---- high-level flows ----
  function checkPassphrase(p) {
    if (typeof p !== 'string' || p.length < MIN_PASSPHRASE) {
      throw new Error('Passphrase must be at least ' + MIN_PASSPHRASE + ' characters.');
    }
  }

  /** First-time setup. Returns the payload for POST /api/keys, the recovery key text and the usable DEK. */
  async function setup(passphrase, iterations) {
    checkPassphrase(passphrase);
    iterations = iterations || DEFAULT_ITERATIONS;
    var dek = await generateDek();
    var salt = randomBytes(SALT_LEN);
    var kek = await deriveKek(passphrase, salt, iterations);
    var wrapped = await wrapDek(dek, kek);
    var rawRecovery = randomBytes(32);
    var recWrapped = await wrapDek(dek, await recoveryKek(rawRecovery));
    return {
      payload: {
        kdf_salt: toB64(salt), kdf_iterations: iterations,
        wrapped_dek: toB64(wrapped), recovery_wrapped_dek: toB64(recWrapped)
      },
      recoveryKey: formatRecoveryKey(rawRecovery),
      dek: await unwrapDek(wrapped, kek, false)
    };
  }

  /** Unlock with the passphrase. Throws if it is wrong. */
  async function unlock(keys, passphrase) {
    var kek = await deriveKek(passphrase, fromB64(keys.kdf_salt), keys.kdf_iterations);
    return unwrapDek(fromB64(keys.wrapped_dek), kek, false);
  }

  /** Use the recovery key to set a new passphrase. Returns the payload for POST /api/keys/rewrap. */
  async function recover(keys, recoveryText, newPassphrase, iterations) {
    checkPassphrase(newPassphrase);
    iterations = iterations || DEFAULT_ITERATIONS;
    var rk = await recoveryKek(parseRecoveryKey(recoveryText));
    var dek = await unwrapDek(fromB64(keys.recovery_wrapped_dek), rk, true);
    var salt = randomBytes(SALT_LEN);
    var kek = await deriveKek(newPassphrase, salt, iterations);
    var wrapped = await wrapDek(dek, kek);
    return {
      payload: { kdf_salt: toB64(salt), kdf_iterations: iterations, wrapped_dek: toB64(wrapped) },
      dek: await unwrapDek(wrapped, kek, false)
    };
  }

  // ---- entries ----
  async function encryptText(dek, text) {
    var iv = randomBytes(IV_LEN);
    var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, dek, te.encode(text));
    return toB64(concat(new Uint8Array([VERSION]), iv, new Uint8Array(ct)));
  }
  async function decryptText(dek, b64) {
    var bytes = fromB64(b64);
    if (bytes[0] !== VERSION) throw new Error('Unknown entry version');
    var pt = await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(1, 1 + IV_LEN) }, dek, bytes.slice(1 + IV_LEN));
    return td.decode(pt);
  }

  // ---- key storage: IndexedDB holds a NON-extractable CryptoKey, so page scripts can use the
  // key but cannot read its bytes. It is cleared on logout and when the login page is opened.
  function idb() {
    return new Promise(function (resolve, reject) {
      var r = indexedDB.open('swuw', 1);
      r.onupgradeneeded = function () { r.result.createObjectStore('keys'); };
      r.onsuccess = function () { resolve(r.result); };
      r.onerror = function () { reject(r.error); };
    });
  }
  async function idbDo(mode, fn) {
    var db = await idb();
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('keys', mode), req = fn(tx.objectStore('keys'));
      tx.oncomplete = function () { db.close(); resolve(req && req.result); };
      tx.onerror = tx.onabort = function () { db.close(); reject(tx.error); };
    });
  }
  function saveKey(uid, key) { return idbDo('readwrite', function (s) { return s.put({ uid: uid, key: key }, 'dek'); }); }
  async function loadKey(uid) {
    try {
      var rec = await idbDo('readonly', function (s) { return s.get('dek'); });
      return rec && rec.uid === uid ? rec.key : null;
    } catch (e) { return null; }
  }
  function clearKey() {
    return idbDo('readwrite', function (s) { return s.clear(); }).catch(function () {});
  }

  var api = {
    DEFAULT_ITERATIONS: DEFAULT_ITERATIONS, MIN_PASSPHRASE: MIN_PASSPHRASE,
    setup: setup, unlock: unlock, recover: recover,
    encryptText: encryptText, decryptText: decryptText,
    saveKey: saveKey, loadKey: loadKey, clearKey: clearKey,
    formatRecoveryKey: formatRecoveryKey, parseRecoveryKey: parseRecoveryKey
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SWUW = api;
})(typeof self !== 'undefined' ? self : globalThis);
