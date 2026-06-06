import {toHex} from './bytes';
import {findTlv, flattenTlv, parseTlv} from './tlv';
import {decodeMrzBytes, parseMrz} from './mrz';

function fieldText(fields, tagHex) {
  return fields.find((field) => field.tagHex === tagHex)?.text;
}

function parseGenericDg(bytes) {
  const fields = flattenTlv(parseTlv(bytes));
  return {
    rawHex: toHex(bytes),
    fields,
  };
}

function parseDg1(bytes) {
  const nodes = parseTlv(bytes);
  const mrz = findTlv(nodes, [0x5f, 0x1f]);
  const mrzText = mrz ? decodeMrzBytes(mrz.value) : '';
  return {
    rawHex: toHex(bytes),
    mrzText,
    parsed: parseMrz(mrzText),
    fields: flattenTlv(nodes),
  };
}

function parseDg11(bytes) {
  const generic = parseGenericDg(bytes);
  return {
    ...generic,
    parsed: {
      fullName: fieldText(generic.fields, '5F0E'),
      personalNumber: fieldText(generic.fields, '5F10'),
      placeOfBirth: fieldText(generic.fields, '5F11'),
      dateOfBirth: fieldText(generic.fields, '5F2B'),
      permanentAddress: fieldText(generic.fields, '5F42'),
    },
  };
}

function parseDg12(bytes) {
  const generic = parseGenericDg(bytes);
  return {
    ...generic,
    parsed: {
      issuingAuthority: fieldText(generic.fields, '5F19'),
      dateOfIssue: fieldText(generic.fields, '5F26'),
      otherPersons: fieldText(generic.fields, '5F1A'),
      endorsements: fieldText(generic.fields, '5F1B'),
      taxExitRequirements: fieldText(generic.fields, '5F1C'),
      imageOfFront: fieldText(generic.fields, '5F1D'),
      imageOfRear: fieldText(generic.fields, '5F1E'),
    },
  };
}

function parseDg13(bytes) {
  const generic = parseGenericDg(bytes);
  return {
    ...generic,
    parsed: {},
  };
}

export {parseDg1, parseDg11, parseDg12, parseDg13, parseGenericDg};
