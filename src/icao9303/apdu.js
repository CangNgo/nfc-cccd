import {concatBytes, toHex} from './bytes';

const LDS_AID = [0xa0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];
const EF_DG1 = [0x01, 0x01];

class IcaoError extends Error {
  constructor(code, message, detail = {}) {
    super(message);
    this.name = 'IcaoError';
    this.code = code;
    this.detail = detail;
  }
}

function selectAid(aid = LDS_AID) {
  return [0x00, 0xa4, 0x04, 0x0c, aid.length, ...aid];
}

function selectFile(fid) {
  return [0x00, 0xa4, 0x02, 0x0c, fid.length, ...fid];
}

function getChallenge(length = 8) {
  return [0x00, 0x84, 0x00, 0x00, length];
}

function externalAuthenticate(data) {
  return [0x00, 0x82, 0x00, 0x00, data.length, ...data, 0x28];
}

function readBinary(offset, length) {
  return [0x00, 0xb0, (offset >> 8) & 0x7f, offset & 0xff, length & 0xff];
}

function getStatus(resp) {
  if (!resp || resp.length < 2) {
    return {sw: null, data: [], swHex: '----'};
  }

  const sw1 = resp[resp.length - 2];
  const sw2 = resp[resp.length - 1];
  return {
    sw: (sw1 << 8) | sw2,
    sw1,
    sw2,
    swHex: toHex([sw1, sw2]),
    data: resp.slice(0, -2),
  };
}

function assertOk(resp, code = 'UNSUPPORTED_STATUS_WORD', message = 'Unexpected APDU status word') {
  const status = getStatus(resp);
  if (status.sw !== 0x9000) {
    throw new IcaoError(code, `${message}: ${status.swHex}`, {status});
  }
  return status.data;
}

async function sendApdu(transceive, apdu, debug, label) {
  const response = await transceive(apdu);
  const status = getStatus(response);
  if (debug) {
    debug.push({label, apdu: toHex(apdu), response: toHex(response), sw: status.swHex});
  }
  return response;
}

function buildProtectedApdu(cla, ins, p1, p2, data, le) {
  const apdu = [cla, ins, p1, p2];
  if (data && data.length > 0) {
    apdu.push(data.length, ...data);
  }
  if (typeof le === 'number') {
    apdu.push(le & 0xff);
  }
  return apdu;
}

export {
  LDS_AID,
  EF_DG1,
  IcaoError,
  selectAid,
  selectFile,
  getChallenge,
  externalAuthenticate,
  readBinary,
  getStatus,
  assertOk,
  sendApdu,
  buildProtectedApdu,
  concatBytes,
};
