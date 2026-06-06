import {
  EF_DG1,
  IcaoError,
  assertOk,
  readBinary,
  selectAid,
  selectFile,
  sendApdu,
} from './apdu';
import {establishBac} from './bac';
import {extractDg1MrzBytes, parseTlv, findTlv, bytesToText} from './tlv';
import {decodeMrzBytes, parseMrz} from './mrz';
import {toHex} from './bytes';

const EF_DG2  = [0x01, 0x02];
const EF_DG11 = [0x01, 0x0b];
const EF_DG12 = [0x01, 0x0c];
const EF_DG13 = [0x01, 0x0d];

function getTlvTotalLength(bytes) {
  if (!bytes || bytes.length < 2) {
    return null;
  }

  let offset = 1;
  if ((bytes[0] & 0x1f) === 0x1f) {
    while (offset < bytes.length && bytes[offset++] & 0x80) {
      // consume multi-byte tag
    }
  }

  if (offset >= bytes.length) {
    return null;
  }

  const firstLength = bytes[offset++];
  if ((firstLength & 0x80) === 0) {
    return offset + firstLength;
  }

  const lengthByteCount = firstLength & 0x7f;
  if (bytes.length < offset + lengthByteCount) {
    return null;
  }

  let length = 0;
  for (let i = 0; i < lengthByteCount; i++) {
    length = length * 0x100 + bytes[offset + i];
  }
  return offset + lengthByteCount + length;
}

function mapSelectAidError(ex) {
  if (ex instanceof IcaoError && ex.detail?.status) {
    const {sw} = ex.detail.status;
    if (sw === 0x6a82 || sw === 0x6999) {
      return new IcaoError(
        'LDS_APPLET_NOT_FOUND',
        'ICAO LDS application was not found on this card',
        ex.detail,
      );
    }
  }
  return ex;
}

async function sendProtected(sm, transceive, apdu, debug, label) {
  const protectedApdu = sm.wrap(apdu);
  const response = await sendApdu(transceive, protectedApdu, debug, label);
  return sm.unwrap(response);
}

async function readFileBytes({transceive, secureMessaging, debug, fid, label}) {
  await sendProtected(
    secureMessaging,
    transceive,
    selectFile(fid),
    debug,
    `SELECT ${label}`,
  );

  let data = [];
  let totalLength = null;
  let offset = 0;
  const chunkSize = 0xe0;

  while (totalLength === null || data.length < totalLength) {
    const remaining = totalLength === null ? chunkSize : totalLength - data.length;
    const le = Math.min(chunkSize, remaining);
    const chunk = await sendProtected(
      secureMessaging,
      transceive,
      readBinary(offset, le),
      debug,
      `READ ${label} @${offset}`,
    );

    if (!chunk.length) {
      break;
    }

    data = data.concat(chunk);
    offset += chunk.length;

    if (totalLength === null) {
      totalLength = getTlvTotalLength(data);
    }
  }

  if (totalLength !== null) {
    data = data.slice(0, totalLength);
  }

  return data;
}

// Extract JPEG from DG2: find tag 5F2E or 7F2E inside the TLV tree
function extractJpegFromDg2(bytes) {
  try {
    const nodes = parseTlv(bytes);
    // tag 5F2E = biometric data block (JPEG/JP2)
    const bio = findTlv(nodes, [0x5f, 0x2e]);
    if (bio && bio.value.length > 0) {
      return bio.value;
    }
    // Some chips use 7F2E
    const bio2 = findTlv(nodes, [0x7f, 0x2e]);
    if (bio2 && bio2.value.length > 0) {
      return bio2.value;
    }
  } catch (_) {
    // ignore parse errors, return raw
  }
  return null;
}

// Parse DG11 optional personal details
// Tags defined in ICAO 9303 part 10
const DG11_TAG_MAP = {
  '5F0E': 'nameOfHolder',       // Full name
  '5F0F': 'otherNames',
  '5F10': 'personalNumber',
  '5F11': 'placeOfBirth',
  '5F12': 'dateOfBirth',        // Full date (may differ from MRZ)
  '5F13': 'address',
  '5F14': 'telephone',
  '5F15': 'profession',
  '5F16': 'title',
  '5F17': 'personalSummary',
  '5F18': 'proofOfCitizenship',
  '5F19': 'otherTravelDocNumbers',
  '5F1A': 'custodyInformation',
};

function parseDg11(bytes) {
  try {
    const nodes = parseTlv(bytes);
    const result = {};
    for (const node of nodes) {
      const tagHex = toHex(node.tag).toUpperCase();
      const key = DG11_TAG_MAP[tagHex];
      if (key) {
        result[key] = bytesToText(node.value) || toHex(node.value);
      }
      // recurse one level for constructed tags
      for (const child of node.children || []) {
        const childTag = toHex(child.tag).toUpperCase();
        const childKey = DG11_TAG_MAP[childTag];
        if (childKey) {
          result[childKey] = bytesToText(child.value) || toHex(child.value);
        }
      }
    }
    return result;
  } catch (_) {
    return {};
  }
}

// DG13 is country-specific. For Vietnam CCCD we try to extract
// printable UTF-8 fields from the TLV tree and return them raw.
function parseDg13(bytes) {
  try {
    const nodes = parseTlv(bytes);
    const fields = [];
    function walk(nodeList, depth) {
      for (const node of nodeList) {
        const tagHex = toHex(node.tag).toUpperCase();
        const text = bytesToText(node.value);
        if (text) {
          fields.push({tag: tagHex, text});
        }
        walk(node.children || [], depth + 1);
      }
    }
    walk(nodes, 0);
    return fields;
  } catch (_) {
    return [];
  }
}

// DG12: document details (issue date, issuing authority, etc.)
const DG12_TAG_MAP = {
  '5F19': 'issuingAuthority',
  '5F26': 'dateOfIssue',
  '5F1B': 'endorsementsOrObservations',
  '5F1C': 'taxOrExitRequirements',
  '5F1D': 'imageOfFront',
  '5F1E': 'imageOfRear',
};

function parseDg12(bytes) {
  try {
    const nodes = parseTlv(bytes);
    const result = {};
    function walk(nodeList) {
      for (const node of nodeList) {
        const tagHex = toHex(node.tag).toUpperCase();
        const key = DG12_TAG_MAP[tagHex];
        if (key) {
          result[key] = bytesToText(node.value) || toHex(node.value);
        }
        walk(node.children || []);
      }
    }
    walk(nodes);
    return result;
  } catch (_) {
    return {};
  }
}

async function readDG1({transceive, documentNumber, dateOfBirth, dateOfExpiry}) {
  const debug = [];

  try {
    try {
      const selectResp = await sendApdu(
        transceive,
        selectAid(),
        debug,
        'SELECT ICAO LDS AID',
      );
      assertOk(selectResp, 'LDS_APPLET_NOT_FOUND', 'Cannot select ICAO LDS application');
    } catch (ex) {
      throw mapSelectAidError(ex);
    }

    const {mrzInfo, secureMessaging} = await establishBac({
      transceive,
      accessInfo: {documentNumber, dateOfBirth, dateOfExpiry},
      debug,
    });

    const dg1Bytes = await readFileBytes({
      transceive,
      secureMessaging,
      debug,
      fid: EF_DG1,
      label: 'EF.DG1',
    });

    if (!dg1Bytes.length) {
      throw new IcaoError('DG1_NOT_FOUND', 'EF.DG1 is empty or cannot be read');
    }

    const mrzBytes = extractDg1MrzBytes(dg1Bytes);
    const mrzText = decodeMrzBytes(mrzBytes);

    return {
      mrzInfo,
      dg1Hex: toHex(dg1Bytes),
      mrzText,
      parsed: parseMrz(mrzText),
      debug,
    };
  } catch (ex) {
    ex.detail = {...(ex.detail || {}), debug};
    throw ex;
  }
}

async function readAllDG({transceive, documentNumber, dateOfBirth, dateOfExpiry}) {
  const debug = [];

  try {
    try {
      const selectResp = await sendApdu(
        transceive,
        selectAid(),
        debug,
        'SELECT ICAO LDS AID',
      );
      assertOk(selectResp, 'LDS_APPLET_NOT_FOUND', 'Cannot select ICAO LDS application');
    } catch (ex) {
      throw mapSelectAidError(ex);
    }

    const {mrzInfo, secureMessaging} = await establishBac({
      transceive,
      accessInfo: {documentNumber, dateOfBirth, dateOfExpiry},
      debug,
    });

    // DG1 — MRZ (required)
    const dg1Bytes = await readFileBytes({
      transceive, secureMessaging, debug, fid: EF_DG1, label: 'EF.DG1',
    });
    if (!dg1Bytes.length) {
      throw new IcaoError('DG1_NOT_FOUND', 'EF.DG1 is empty or cannot be read');
    }
    const mrzBytes = extractDg1MrzBytes(dg1Bytes);
    const mrzText = decodeMrzBytes(mrzBytes);
    const parsed = parseMrz(mrzText);

    // DG2 — Face image (optional, skip on error)
    let faceJpeg = null;
    try {
      const dg2Bytes = await readFileBytes({
        transceive, secureMessaging, debug, fid: EF_DG2, label: 'EF.DG2',
      });
      if (dg2Bytes.length) {
        faceJpeg = extractJpegFromDg2(dg2Bytes);
      }
    } catch (_) {
      debug.push({label: 'EF.DG2', note: 'not available or access denied'});
    }

    // DG11 — Additional personal details (optional)
    let dg11 = null;
    try {
      const dg11Bytes = await readFileBytes({
        transceive, secureMessaging, debug, fid: EF_DG11, label: 'EF.DG11',
      });
      if (dg11Bytes.length) {
        dg11 = parseDg11(dg11Bytes);
      }
    } catch (_) {
      debug.push({label: 'EF.DG11', note: 'not available or access denied'});
    }

    // DG12 — Document details / issue info (optional)
    let dg12 = null;
    try {
      const dg12Bytes = await readFileBytes({
        transceive, secureMessaging, debug, fid: EF_DG12, label: 'EF.DG12',
      });
      if (dg12Bytes.length) {
        dg12 = parseDg12(dg12Bytes);
      }
    } catch (_) {
      debug.push({label: 'EF.DG12', note: 'not available or access denied'});
    }

    // DG13 — Country-specific (Vietnam CCCD extra data, optional)
    let dg13 = null;
    try {
      const dg13Bytes = await readFileBytes({
        transceive, secureMessaging, debug, fid: EF_DG13, label: 'EF.DG13',
      });
      if (dg13Bytes.length) {
        dg13 = parseDg13(dg13Bytes);
      }
    } catch (_) {
      debug.push({label: 'EF.DG13', note: 'not available or access denied'});
    }

    return {
      mrzInfo,
      mrzText,
      parsed,
      dg1Hex: toHex(dg1Bytes),
      faceJpeg,       // Uint8Array / number[] of JPEG bytes, or null
      dg11,           // personal details object or null
      dg12,           // document details object or null
      dg13,           // array of {tag, text} or null
      debug,
    };
  } catch (ex) {
    ex.detail = {...(ex.detail || {}), debug};
    throw ex;
  }
}

export {readDG1, readAllDG};
