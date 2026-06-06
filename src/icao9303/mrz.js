const CHECK_WEIGHTS = [7, 3, 1];

function normalizeDocumentNumber(value) {
  return `${value || ''}`.toUpperCase().replace(/\s/g, '<');
}

function normalizeDate(value) {
  return `${value || ''}`.replace(/[^0-9]/g, '');
}

function charValue(char) {
  if (char >= '0' && char <= '9') {
    return char.charCodeAt(0) - 48;
  }
  if (char >= 'A' && char <= 'Z') {
    return char.charCodeAt(0) - 55;
  }
  if (char === '<') {
    return 0;
  }
  throw new Error(`Invalid MRZ character: ${char}`);
}

function checkDigit(value) {
  const sum = `${value}`.split('').reduce((acc, char, idx) => {
    return acc + charValue(char) * CHECK_WEIGHTS[idx % CHECK_WEIGHTS.length];
  }, 0);
  return `${sum % 10}`;
}

function buildBacKeySeed({documentNumber, dateOfBirth, dateOfExpiry}) {
  const docNo = normalizeDocumentNumber(documentNumber);
  const birth = normalizeDate(dateOfBirth);
  const expiry = normalizeDate(dateOfExpiry);

  if (!docNo) {
    throw new Error('Document number is required');
  }
  if (birth.length !== 6) {
    throw new Error('Date of birth must use YYMMDD');
  }
  if (expiry.length !== 6) {
    throw new Error('Date of expiry must use YYMMDD');
  }

  return `${docNo}${checkDigit(docNo)}${birth}${checkDigit(birth)}${expiry}${checkDigit(expiry)}`;
}

function decodeMrzBytes(bytes) {
  return bytes.map((byte) => String.fromCharCode(byte)).join('');
}

function cleanMrzValue(value) {
  return `${value || ''}`.replace(/</g, ' ').trim();
}

function parseNameLine(line) {
  const [primary, ...secondaryParts] = `${line || ''}`.split('<<');
  const primaryIdentifier = cleanMrzValue(primary);
  const secondaryIdentifier = cleanMrzValue(secondaryParts.join('<'));
  const fullName = [primaryIdentifier, secondaryIdentifier]
    .filter(Boolean)
    .join(' ');

  return {
    primaryIdentifier,
    secondaryIdentifier,
    fullName,
    names: [primaryIdentifier, secondaryIdentifier].filter(Boolean),
  };
}

function splitMrzLines(mrz) {
  const normalized = `${mrz || ''}`.replace(/\r/g, '').trim();
  const lines = normalized.split('\n').filter(Boolean);

  if (lines.length > 1) {
    return {normalized, lines};
  }

  if (normalized.length === 90) {
    return {
      normalized,
      lines: [
        normalized.slice(0, 30),
        normalized.slice(30, 60),
        normalized.slice(60, 90),
      ],
    };
  }

  if (normalized.length === 88) {
    return {
      normalized,
      lines: [normalized.slice(0, 44), normalized.slice(44, 88)],
    };
  }

  if (normalized.length === 72) {
    return {
      normalized,
      lines: [normalized.slice(0, 36), normalized.slice(36, 72)],
    };
  }

  return {normalized, lines};
}

function parseMrz(mrz) {
  const {normalized, lines} = splitMrzLines(mrz);

  if (lines.length >= 3 && lines[0].length === 30) {
    const line1 = lines[0];
    const line2 = lines[1];
    const line3 = lines[2];
    const nameParts = parseNameLine(line3);

    return {
      type: 'TD1',
      raw: normalized,
      lines,
      documentCode: line1.slice(0, 2).replace(/</g, ''),
      issuingState: line1.slice(2, 5).replace(/</g, ''),
      documentNumber: line1.slice(5, 14).replace(/</g, ''),
      documentNumberCheckDigit: line1.slice(14, 15),
      optionalData1: line1.slice(15, 30).replace(/</g, ''),
      dateOfBirth: line2.slice(0, 6),
      dateOfBirthCheckDigit: line2.slice(6, 7),
      sex: line2.slice(7, 8).replace(/</g, ''),
      dateOfExpiry: line2.slice(8, 14),
      dateOfExpiryCheckDigit: line2.slice(14, 15),
      nationality: line2.slice(15, 18).replace(/</g, ''),
      optionalData2: line2.slice(18, 29).replace(/</g, ''),
      compositeCheckDigit: line2.slice(29, 30),
      ...nameParts,
    };
  }

  if (lines.length >= 2 && lines[0].length >= 36) {
    const line1 = lines[0];
    const line2 = lines[1];
    return {
      type: 'TD2_OR_TD3',
      raw: normalized,
      documentCode: line1.slice(0, 2).replace(/</g, ''),
      issuingState: line1.slice(2, 5).replace(/</g, ''),
      names: line1
        .slice(5)
        .split('<<')
        .map((part) => part.replace(/</g, ' ').trim())
        .filter(Boolean),
      documentNumber: line2.slice(0, 9).replace(/</g, ''),
      nationality: line2.slice(10, 13).replace(/</g, ''),
      dateOfBirth: line2.slice(13, 19),
      sex: line2.slice(20, 21).replace(/</g, ''),
      dateOfExpiry: line2.slice(21, 27),
    };
  }

  if (lines.length >= 3) {
    const line1 = lines[0];
    const line2 = lines[1];
    const line3 = lines[2];
    return {
      type: 'TD1',
      raw: normalized,
      documentCode: line1.slice(0, 2).replace(/</g, ''),
      issuingState: line1.slice(2, 5).replace(/</g, ''),
      documentNumber: line1.slice(5, 14).replace(/</g, ''),
      dateOfBirth: line2.slice(0, 6),
      sex: line2.slice(7, 8).replace(/</g, ''),
      dateOfExpiry: line2.slice(8, 14),
      nationality: line2.slice(15, 18).replace(/</g, ''),
      names: line3
        .split('<<')
        .map((part) => part.replace(/</g, ' ').trim())
        .filter(Boolean),
    };
  }

  return {type: 'UNKNOWN', raw: normalized};
}

export {
  normalizeDocumentNumber,
  normalizeDate,
  checkDigit,
  buildBacKeySeed,
  decodeMrzBytes,
  parseMrz,
};
