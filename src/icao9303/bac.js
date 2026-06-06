import {
  externalAuthenticate,
  getChallenge,
  getStatus,
  IcaoError,
  sendApdu,
} from './apdu';
import {buildBacKeySeed} from './mrz';
import {adjustDesParity, randomBytes, retailMac, sha1, tripleDesCbcDecrypt, tripleDesCbcEncrypt} from './crypto';
import {concatBytes} from './bytes';
import {SecureMessaging} from './secureMessaging';

function stringToBytes(value) {
  return `${value}`.split('').map((char) => char.charCodeAt(0) & 0xff);
}

function deriveKey(kseed, counter) {
  const d = concatBytes(kseed, [0x00, 0x00, 0x00, counter]);
  return adjustDesParity(sha1(d).slice(0, 16));
}

function deriveBacKeys(accessInfo) {
  const mrzInfo = buildBacKeySeed(accessInfo);
  const kseed = sha1(stringToBytes(mrzInfo)).slice(0, 16);
  return {
    mrzInfo,
    kenc: deriveKey(kseed, 0x01),
    kmac: deriveKey(kseed, 0x02),
  };
}

function deriveSessionKeys(kifd, kicc) {
  const ksSeed = kifd.map((byte, idx) => byte ^ kicc[idx]);
  return {
    ksEnc: deriveKey(ksSeed, 0x01),
    ksMac: deriveKey(ksSeed, 0x02),
  };
}

async function establishBac({transceive, accessInfo, debug}) {
  const {kenc, kmac, mrzInfo} = deriveBacKeys(accessInfo);

  const challengeResp = await sendApdu(
    transceive,
    getChallenge(8),
    debug,
    'BAC GET CHALLENGE',
  );

  const chalSw1 = challengeResp[challengeResp.length - 2];
  const chalSw2 = challengeResp[challengeResp.length - 1];
  console.log('[BAC] GET CHALLENGE response len=' + challengeResp.length + ' SW=' + chalSw1?.toString(16).padStart(2,'0') + chalSw2?.toString(16).padStart(2,'0'));
  if (challengeResp.length !== 10 || challengeResp[8] !== 0x90 || challengeResp[9] !== 0x00) {
    throw new IcaoError('BAC_AUTH_FAILED', 'BAC GET CHALLENGE failed', {
      response: challengeResp,
      status: getStatus(challengeResp),
    });
  }

  const rndIcc = challengeResp.slice(0, 8);
  const rndIfd = randomBytes(8);
  const kifd = randomBytes(16);
  const s = concatBytes(rndIfd, rndIcc, kifd);
  const eifd = tripleDesCbcEncrypt(kenc, s);
  const mifd = retailMac(kmac, eifd);

  const authResp = await sendApdu(
    transceive,
    externalAuthenticate(concatBytes(eifd, mifd)),
    debug,
    'BAC EXTERNAL AUTHENTICATE',
  );

  const authSw1 = authResp[authResp.length - 2];
  const authSw2 = authResp[authResp.length - 1];
  console.log('[BAC] EXTERNAL AUTHENTICATE response len=' + authResp.length + ' SW=' + authSw1?.toString(16).padStart(2,'0') + authSw2?.toString(16).padStart(2,'0'));
  console.log('[BAC] mrzInfo used for BAC key:', mrzInfo);

  if (authResp.length !== 42 || authResp[authResp.length - 2] !== 0x90 || authResp[authResp.length - 1] !== 0x00) {
    throw new IcaoError('BAC_AUTH_FAILED', 'BAC external authenticate failed', {
      response: authResp,
      status: getStatus(authResp),
    });
  }

  const eicc = authResp.slice(0, 32);
  const micc = authResp.slice(32, 40);
  const expectedMicc = retailMac(kmac, eicc);
  const macOk = expectedMicc.every((byte, idx) => byte === micc[idx]);
  if (!macOk) {
    throw new IcaoError('BAC_AUTH_FAILED', 'BAC response MAC verification failed');
  }

  const responsePlain = tripleDesCbcDecrypt(kenc, eicc);
  const rndIcc2 = responsePlain.slice(0, 8);
  const rndIfd2 = responsePlain.slice(8, 16);
  const kicc = responsePlain.slice(16, 32);

  const rndIfdOk = rndIfd.every((byte, idx) => byte === rndIfd2[idx]);
  if (!rndIfdOk) {
    throw new IcaoError('BAC_AUTH_FAILED', 'BAC response challenge verification failed');
  }

  const {ksEnc, ksMac} = deriveSessionKeys(kifd, kicc);
  const ssc = concatBytes(rndIcc2.slice(4, 8), rndIfd.slice(4, 8));

  return {
    mrzInfo,
    secureMessaging: new SecureMessaging({ksEnc, ksMac, ssc}),
  };
}

export {deriveBacKeys, establishBac};
