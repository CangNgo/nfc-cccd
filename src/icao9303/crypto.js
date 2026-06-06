import forge from 'node-forge';
import {
  binaryToBytes,
  bytesToBinary,
  concatBytes,
  padIso9797M2,
} from './bytes';

function sha1(bytes) {
  const md = forge.md.sha1.create();
  md.update(bytesToBinary(bytes), 'raw');
  return binaryToBytes(md.digest().getBytes());
}

function randomBytes(length) {
  return binaryToBytes(forge.random.getBytesSync(length));
}

function setOddParity(byte) {
  let value = byte & 0xfe;
  let ones = 0;
  for (let bit = 1; bit < 8; bit++) {
    if ((value >> bit) & 0x01) {
      ones++;
    }
  }
  if (ones % 2 === 0) {
    value |= 0x01;
  }
  return value;
}

function adjustDesParity(bytes) {
  return bytes.map(setOddParity);
}

function normalize3DesKey(key) {
  if (key.length === 24) {
    return key;
  }
  if (key.length === 16) {
    return concatBytes(key, key.slice(0, 8));
  }
  throw new Error(`Invalid 3DES key length: ${key.length}`);
}

function tripleDesCbcEncrypt(key, data, iv = new Array(8).fill(0)) {
  const cipher = forge.cipher.createCipher(
    '3DES-CBC',
    bytesToBinary(normalize3DesKey(key)),
  );
  cipher.start({iv: bytesToBinary(iv)});
  cipher.mode.pad = false;
  cipher.update(forge.util.createBuffer(bytesToBinary(data), 'raw'));
  cipher.finish();
  return binaryToBytes(cipher.output.getBytes());
}

function tripleDesCbcDecrypt(key, data, iv = new Array(8).fill(0)) {
  const decipher = forge.cipher.createDecipher(
    '3DES-CBC',
    bytesToBinary(normalize3DesKey(key)),
  );
  decipher.start({iv: bytesToBinary(iv)});
  decipher.mode.unpad = false;
  decipher.update(forge.util.createBuffer(bytesToBinary(data), 'raw'));
  decipher.finish();
  return binaryToBytes(decipher.output.getBytes());
}

function desCbcEncrypt(key, data, iv = new Array(8).fill(0)) {
  const cipher = forge.cipher.createCipher('DES-CBC', bytesToBinary(key));
  cipher.start({iv: bytesToBinary(iv)});
  cipher.mode.pad = false;
  cipher.update(forge.util.createBuffer(bytesToBinary(data), 'raw'));
  cipher.finish();
  return binaryToBytes(cipher.output.getBytes());
}

function desCbcDecrypt(key, data, iv = new Array(8).fill(0)) {
  const decipher = forge.cipher.createDecipher('DES-CBC', bytesToBinary(key));
  decipher.start({iv: bytesToBinary(iv)});
  decipher.mode.unpad = false;
  decipher.update(forge.util.createBuffer(bytesToBinary(data), 'raw'));
  decipher.finish();
  return binaryToBytes(decipher.output.getBytes());
}

function retailMac(key, message) {
  const padded = padIso9797M2(message, 8);
  const ka = key.slice(0, 8);
  const kb = key.slice(8, 16);
  const cbc = desCbcEncrypt(ka, padded, new Array(8).fill(0));
  const last = cbc.slice(cbc.length - 8);
  const step2 = desCbcDecrypt(kb, last, new Array(8).fill(0));
  return desCbcEncrypt(ka, step2, new Array(8).fill(0)).slice(0, 8);
}

export {
  sha1,
  randomBytes,
  adjustDesParity,
  tripleDesCbcEncrypt,
  tripleDesCbcDecrypt,
  retailMac,
};
