function toHex(bytes) {
  return (bytes || [])
    .map((byte) => ('00' + (byte & 0xff).toString(16)).slice(-2))
    .join('')
    .toUpperCase();
}

function fromHex(hex) {
  const normalized = `${hex || ''}`.replace(/[^0-9a-f]/gi, '');
  const bytes = [];
  for (let i = 0; i < normalized.length; i += 2) {
    bytes.push(parseInt(normalized.slice(i, i + 2), 16));
  }
  return bytes;
}

function bytesToBinary(bytes) {
  return (bytes || []).map((byte) => String.fromCharCode(byte & 0xff)).join('');
}

function binaryToBytes(binary) {
  const bytes = [];
  for (let i = 0; i < binary.length; i++) {
    bytes.push(binary.charCodeAt(i) & 0xff);
  }
  return bytes;
}

function concatBytes() {
  return Array.prototype.concat.apply([], arguments);
}

function intToBytes(value, length) {
  const bytes = new Array(length).fill(0);
  for (let i = length - 1; i >= 0; i--) {
    bytes[i] = value & 0xff;
    value = Math.floor(value / 0x100);
  }
  return bytes;
}

function bytesToInt(bytes) {
  return (bytes || []).reduce((acc, byte) => acc * 0x100 + (byte & 0xff), 0);
}

function xorBytes(a, b) {
  return a.map((byte, idx) => (byte ^ b[idx]) & 0xff);
}

function padIso9797M2(bytes, blockSize = 8) {
  const out = [...bytes, 0x80];
  while (out.length % blockSize !== 0) {
    out.push(0x00);
  }
  return out;
}

export {
  toHex,
  fromHex,
  bytesToBinary,
  binaryToBytes,
  concatBytes,
  intToBytes,
  bytesToInt,
  xorBytes,
  padIso9797M2,
};
