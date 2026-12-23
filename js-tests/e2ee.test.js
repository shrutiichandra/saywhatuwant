// Run with: node js-tests/e2ee.test.js
const assert = require('assert');
const S = require('../static/e2ee.js');

const ITER = 1000; // low only for test speed; the app uses 600000
const keys = (p) => ({ ...p.payload });
let passed = 0;
async function t(name, fn) {
  try { await fn(); passed++; console.log('ok   -', name); }
  catch (e) { console.error('FAIL -', name, '\n', e); process.exitCode = 1; }
}

(async () => {
  await t('setup -> unlock -> encrypt/decrypt roundtrip', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const dek = await S.unlock(keys(s), 'correct horse battery staple');
    const ct = await S.encryptText(dek, 'dear diary, héllo 🌍');
    assert.strictEqual(await S.decryptText(dek, ct), 'dear diary, héllo 🌍');
    // key created at setup decrypts the same data
    assert.strictEqual(await S.decryptText(s.dek, ct), 'dear diary, héllo 🌍');
  });

  await t('wrong passphrase is rejected', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    await assert.rejects(S.unlock(keys(s), 'wrong passphrase here'));
  });

  await t('short passphrase is rejected', async () => {
    await assert.rejects(S.setup('short', ITER), /at least 12/);
  });

  await t('ciphertext does not contain plaintext and is randomized', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const a = await S.encryptText(s.dek, 'same text');
    const b = await S.encryptText(s.dek, 'same text');
    assert.notStrictEqual(a, b);
    assert.ok(!Buffer.from(a, 'base64').toString('latin1').includes('same text'));
    assert.strictEqual(Buffer.from(a, 'base64')[0], 1); // version byte
  });

  await t('tampered ciphertext fails authentication', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const bytes = Buffer.from(await S.encryptText(s.dek, 'secret'), 'base64');
    bytes[bytes.length - 1] ^= 1;
    await assert.rejects(S.decryptText(s.dek, bytes.toString('base64')));
  });

  await t("another user's key cannot decrypt", async () => {
    const a = await S.setup('correct horse battery staple', ITER);
    const b = await S.setup('another long passphrase 123', ITER);
    const ct = await S.encryptText(a.dek, 'mine');
    await assert.rejects(S.decryptText(b.dek, ct));
  });

  await t('DEK is non-extractable after unlock', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const dek = await S.unlock(keys(s), 'correct horse battery staple');
    assert.strictEqual(dek.extractable, false);
    assert.strictEqual(s.dek.extractable, false);
  });

  await t('recovery key restores access with a new passphrase; old entries still decrypt', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const ct = await S.encryptText(s.dek, 'survives recovery');
    const r = await S.recover({ ...keys(s) }, s.recoveryKey, 'brand new passphrase 99', ITER);
    const merged = { ...keys(s), ...r.payload };
    const dek = await S.unlock(merged, 'brand new passphrase 99');
    assert.strictEqual(await S.decryptText(dek, ct), 'survives recovery');
    await assert.rejects(S.unlock(merged, 'correct horse battery staple')); // old passphrase no longer works
  });

  await t('wrong recovery key is rejected; malformed key is rejected', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    const other = await S.setup('correct horse battery staple', ITER);
    await assert.rejects(S.recover(keys(s), other.recoveryKey, 'brand new passphrase 99', ITER));
    await assert.rejects(S.recover(keys(s), 'nope', 'brand new passphrase 99', ITER), /64 hex/);
  });

  await t('recovery key format roundtrips and tolerates spacing/case', async () => {
    const raw = new Uint8Array(32).map((_, i) => i * 7);
    const text = S.formatRecoveryKey(raw);
    assert.match(text, /^([0-9a-f]{8}-){7}[0-9a-f]{8}$/);
    assert.deepStrictEqual(S.parseRecoveryKey(text.toUpperCase().replace(/-/g, ' ')), raw);
  });

  await t('wrapped key sizes match what the server validates (60 bytes, 16-byte salt)', async () => {
    const s = await S.setup('correct horse battery staple', ITER);
    assert.strictEqual(Buffer.from(s.payload.wrapped_dek, 'base64').length, 60);
    assert.strictEqual(Buffer.from(s.payload.recovery_wrapped_dek, 'base64').length, 60);
    assert.strictEqual(Buffer.from(s.payload.kdf_salt, 'base64').length, 16);
  });

  console.log(`\n${passed} passed`);
})();
