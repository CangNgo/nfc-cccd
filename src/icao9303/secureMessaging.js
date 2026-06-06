import {IcaoError, getStatus} from './apdu';
import {
  concatBytes,
  padIso9797M2,
  bytesToInt,
} from './bytes';
import {retailMac, tripleDesCbcDecrypt, tripleDesCbcEncrypt} from './crypto';
import {parseTlv, findTlv} from './tlv';

function encodeLength(length) {
  if (length < 0x80) {
    return [length];
  }
  if (length <= 0xff) {
    return [0x81, length];
  }
  return [0x82, (length >> 8) & 0xff, length & 0xff];
}

function encodeTlv(tag, value) {
  const tagBytes = Array.isArray(tag) ? tag : [tag];
  return [...tagBytes, ...encodeLength(value.length), ...value];
}

class SecureMessaging {
  constructor({ksEnc, ksMac, ssc}) {
    this.ksEnc = ksEnc;
    this.ksMac = ksMac;
    this.ssc = ssc;
  }

  incrementSsc() {
    const next = [...this.ssc];
    for (let i = next.length - 1; i >= 0; i--) {
      next[i] = (next[i] + 1) & 0xff;
      if (next[i] !== 0) {
        break;
      }
    }
    this.ssc = next;
    return this.ssc;
  }

  wrap(apdu) {
    this.incrementSsc();

    const [cla, ins, p1, p2] = apdu;
    let offset = 4;
    let data = [];
    let le = null;

    if (apdu.length === 5) {
      le = apdu[4];
    } else if (apdu.length > 5) {
      const lc = apdu[offset++];
      data = apdu.slice(offset, offset + lc);
      offset += lc;
      if (offset < apdu.length) {
        le = apdu[offset];
      }
    }

    const protectedHeader = [(cla | 0x0c) & 0xff, ins, p1, p2];
    const macParts = [this.ssc, padIso9797M2(protectedHeader, 8)];
    const body = [];

    if (data.length > 0) {
      const encrypted = tripleDesCbcEncrypt(this.ksEnc, padIso9797M2(data, 8));
      const do87 = encodeTlv(0x87, [0x01, ...encrypted]);
      body.push(...do87);
      macParts.push(do87);
    }

    if (le !== null) {
      const do97 = encodeTlv(0x97, [le & 0xff]);
      body.push(...do97);
      macParts.push(do97);
    }

    const mac = retailMac(this.ksMac, concatBytes(...macParts));
    const do8e = encodeTlv(0x8e, mac);
    body.push(...do8e);

    return [...protectedHeader, body.length, ...body, 0x00];
  }

  unwrap(response) {
    this.incrementSsc();

    const status = getStatus(response);
    if (status.sw !== 0x9000) {
      throw new IcaoError('UNSUPPORTED_STATUS_WORD', `Protected APDU transport failed: ${status.swHex}`, {status});
    }

    const nodes = parseTlv(status.data);
    const do87 = findTlv(nodes, [0x87]);
    const do99 = findTlv(nodes, [0x99]);
    const do8e = findTlv(nodes, [0x8e]);

    if (!do99 || !do8e) {
      throw new IcaoError('UNSUPPORTED_STATUS_WORD', 'Protected response is missing DO99 or DO8E');
    }

    const macInputParts = [this.ssc];
    if (do87) {
      macInputParts.push(encodeTlv(0x87, do87.value));
    }
    macInputParts.push(encodeTlv(0x99, do99.value));

    const expectedMac = retailMac(this.ksMac, concatBytes(...macInputParts));
    const macOk = expectedMac.every((byte, idx) => byte === do8e.value[idx]);
    if (!macOk) {
      throw new IcaoError('UNSUPPORTED_STATUS_WORD', 'Protected response MAC verification failed');
    }

    const innerSw = bytesToInt(do99.value);
    if (innerSw !== 0x9000) {
      const code = innerSw === 0x6982 || innerSw === 0x6300
        ? 'PACE_REQUIRED_OR_ACCESS_DENIED'
        : 'UNSUPPORTED_STATUS_WORD';
      throw new IcaoError(code, `Protected APDU failed: ${do99.value.map((b) => ('00' + b.toString(16)).slice(-2)).join('').toUpperCase()}`, {sw: innerSw});
    }

    if (!do87) {
      return [];
    }

    const encrypted = do87.value[0] === 0x01 ? do87.value.slice(1) : do87.value;
    const padded = tripleDesCbcDecrypt(this.ksEnc, encrypted);
    const padIdx = padded.lastIndexOf(0x80);
    return padIdx >= 0 ? padded.slice(0, padIdx) : padded;
  }
}

export {SecureMessaging, encodeLength, encodeTlv};
