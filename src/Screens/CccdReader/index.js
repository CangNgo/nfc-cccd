import * as React from 'react';
import {
  Alert,
  Image,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import {Button, TextInput} from 'react-native-paper';
import ScreenHeader from '../../Components/ScreenHeader';
import NfcProxy from '../../NfcProxy';

function normalizeDate(value) {
  return `${value || ''}`.replace(/[^0-9]/g, '');
}

function formatError(ex) {
  if (ex?.code === 'LDS_APPLET_NOT_FOUND') {
    return 'Không tìm thấy ICAO LDS applet trên thẻ. CCCD này có thể không expose dữ liệu theo ICAO 9303 qua applet chuẩn.';
  }
  if (ex?.code === 'BAC_AUTH_FAILED') {
    return 'BAC thất bại. Vui lòng kiểm tra số giấy tờ, ngày sinh và ngày hết hạn, hoặc thẻ có thể yêu cầu PACE/CAN.';
  }
  if (ex?.code === 'PACE_REQUIRED_OR_ACCESS_DENIED') {
    return 'Thẻ từ chối truy cập. Khả năng thẻ yêu cầu PACE/CAN hoặc cơ chế bảo vệ riêng.';
  }
  if (ex?.code === 'DG1_NOT_FOUND' || ex?.code === 'INVALID_DG1_TLV') {
    return 'Không đọc/parse được DG1 từ thẻ.';
  }
  return `${ex?.message || ex}`;
}

function FieldRow({label, value}) {
  if (!value) {
    return null;
  }
  return (
    <View style={styles.row}>
      <Text style={styles.rowLabel}>{label}</Text>
      <Text style={styles.rowValue} selectable>{value}</Text>
    </View>
  );
}

function Section({title, children}) {
  return (
    <View style={styles.section}>
      <Text style={styles.sectionLabel}>{title}</Text>
      {children}
    </View>
  );
}

// Convert number[] JPEG bytes to base64 data URI for <Image>
function jpegBytesToDataUri(bytes) {
  if (!bytes || !bytes.length) {
    return null;
  }
  try {
    const binary = bytes.map(b => String.fromCharCode(b & 0xff)).join('');
    // React Native's btoa may not exist; use Buffer if available
    let b64;
    if (typeof btoa !== 'undefined') {
      b64 = btoa(binary);
    } else {
      b64 = Buffer.from(bytes).toString('base64');
    }
    return `data:image/jpeg;base64,${b64}`;
  } catch (_) {
    return null;
  }
}

function formatDateYYMMDD(yymmdd) {
  if (!yymmdd || yymmdd.length !== 6) {
    return yymmdd;
  }
  const yy = yymmdd.slice(0, 2);
  const mm = yymmdd.slice(2, 4);
  const dd = yymmdd.slice(4, 6);
  const year = parseInt(yy, 10) <= 30 ? `20${yy}` : `19${yy}`;
  return `${dd}/${mm}/${year}`;
}

function CccdReaderScreen(props) {
  const [documentNumber, setDocumentNumber] = React.useState('');
  const [dateOfBirth, setDateOfBirth] = React.useState('');
  const [dateOfExpiry, setDateOfExpiry] = React.useState('');
  const [reading, setReading] = React.useState(false);
  const [result, setResult] = React.useState(null);
  const [error, setError] = React.useState(null);
  const [errorDetail, setErrorDetail] = React.useState(null);

  async function readCccd() {
    const dob = normalizeDate(dateOfBirth);
    const doe = normalizeDate(dateOfExpiry);

    if (!documentNumber.trim()) {
      Alert.alert('Missing input', 'Please enter document number / số giấy tờ');
      return;
    }
    if (dob.length !== 6 || doe.length !== 6) {
      Alert.alert('Invalid date', 'Date of birth and expiry must use YYMMDD');
      return;
    }

    setReading(true);
    setResult(null);
    setError(null);
    setErrorDetail(null);

    try {
      const data = await NfcProxy.readIcaoFull({
        documentNumber: documentNumber.trim(),
        dateOfBirth: dob,
        dateOfExpiry: doe,
      });
      setResult(data);
    } catch (ex) {
      console.warn(ex);
      setError(formatError(ex));
      setErrorDetail(ex?.detail?.debug || null);
    } finally {
      setReading(false);
    }
  }

  const parsed = result?.parsed || {};
  const dg11 = result?.dg11 || {};
  const dg12 = result?.dg12 || {};
  const dg13 = result?.dg13 || [];
  const faceUri = jpegBytesToDataUri(result?.faceJpeg);

  return (
    <>
      <ScreenHeader title="CCCD ICAO Reader" navigation={props.navigation} />
      <ScrollView style={styles.wrapper} contentContainerStyle={styles.content}>
        <Text style={styles.helpText}>
          Đọc dữ liệu từ chip NFC trên CCCD/Hộ chiếu theo ICAO 9303.
          Nhập thông tin từ mặt trước thẻ.
        </Text>

        <TextInput
          mode="outlined"
          label="Số CCCD / Document number"
          value={documentNumber}
          autoCapitalize="characters"
          onChangeText={setDocumentNumber}
          style={styles.input}
        />
        <TextInput
          mode="outlined"
          label="Ngày sinh YYMMDD (vd: 040211)"
          value={dateOfBirth}
          keyboardType="number-pad"
          maxLength={6}
          onChangeText={setDateOfBirth}
          style={styles.input}
        />
        <TextInput
          mode="outlined"
          label="Ngày hết hạn YYMMDD (vd: 290211)"
          value={dateOfExpiry}
          keyboardType="number-pad"
          maxLength={6}
          onChangeText={setDateOfExpiry}
          style={styles.input}
        />

        <Button
          mode="contained"
          loading={reading}
          disabled={reading}
          onPress={readCccd}
          style={styles.button}>
          ĐỌC CHIP NFC
        </Button>

        {error && (
          <Section title="LỖI">
            <Text style={styles.errorText}>{error}</Text>
            {errorDetail && (
              <Text selectable style={styles.mono}>
                {JSON.stringify(errorDetail, null, 2)}
              </Text>
            )}
          </Section>
        )}

        {result && (
          <>
            {faceUri && (
              <Section title="ẢNH (DG2)">
                <Image
                  source={{uri: faceUri}}
                  style={styles.faceImage}
                  resizeMode="contain"
                />
              </Section>
            )}

            <Section title="THÔNG TIN CƠ BẢN (DG1 - MRZ)">
              <FieldRow label="Số CCCD" value={parsed.documentNumber} />
              <FieldRow label="Họ tên" value={parsed.fullName || (parsed.names || []).join(' ')} />
              <FieldRow label="Ngày sinh" value={formatDateYYMMDD(parsed.dateOfBirth)} />
              <FieldRow label="Ngày hết hạn" value={formatDateYYMMDD(parsed.dateOfExpiry)} />
              <FieldRow label="Giới tính" value={parsed.sex} />
              <FieldRow label="Quốc tịch" value={parsed.nationality} />
              <FieldRow label="Nơi cấp" value={parsed.issuingState} />
              <FieldRow label="Loại giấy tờ" value={parsed.documentCode} />
            </Section>

            {Object.keys(dg11).length > 0 && (
              <Section title="THÔNG TIN BỔ SUNG (DG11)">
                <FieldRow label="Họ tên đầy đủ" value={dg11.nameOfHolder} />
                <FieldRow label="Tên khác" value={dg11.otherNames} />
                <FieldRow label="Ngày sinh" value={dg11.dateOfBirth} />
                <FieldRow label="Nơi sinh" value={dg11.placeOfBirth} />
                <FieldRow label="Địa chỉ" value={dg11.address} />
                <FieldRow label="Số định danh" value={dg11.personalNumber} />
                <FieldRow label="Điện thoại" value={dg11.telephone} />
                <FieldRow label="Nghề nghiệp" value={dg11.profession} />
              </Section>
            )}

            {Object.keys(dg12).length > 0 && (
              <Section title="THÔNG TIN CẤP (DG12)">
                <FieldRow label="Cơ quan cấp" value={dg12.issuingAuthority} />
                <FieldRow label="Ngày cấp" value={dg12.dateOfIssue} />
                <FieldRow label="Ghi chú" value={dg12.endorsementsOrObservations} />
              </Section>
            )}

            {dg13.length > 0 && (
              <Section title="DỮ LIỆU QUỐC GIA (DG13)">
                {dg13.map((field, idx) => (
                  <FieldRow key={idx} label={field.tag} value={field.text} />
                ))}
              </Section>
            )}

            <Section title="MRZ RAW">
              <Text selectable style={styles.mono}>
                {result.mrzText}
              </Text>
            </Section>

            <Section title="DEBUG APDU">
              <Text selectable style={styles.mono}>
                {JSON.stringify(result.debug, null, 2)}
              </Text>
            </Section>
          </>
        )}
      </ScrollView>
    </>
  );
}

const styles = StyleSheet.create({
  wrapper: {
    flex: 1,
    backgroundColor: 'white',
  },
  content: {
    padding: 20,
    paddingBottom: 40,
  },
  helpText: {
    color: '#555',
    marginBottom: 15,
    lineHeight: 20,
  },
  input: {
    marginBottom: 12,
  },
  button: {
    marginVertical: 8,
  },
  section: {
    padding: 12,
    borderRadius: 8,
    backgroundColor: '#f6f6f6',
    marginTop: 15,
  },
  sectionLabel: {
    fontSize: 13,
    fontWeight: 'bold',
    marginBottom: 8,
    color: '#555',
    textTransform: 'uppercase',
  },
  errorText: {
    color: '#c00',
  },
  row: {
    flexDirection: 'row',
    paddingVertical: 4,
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderBottomColor: '#e0e0e0',
  },
  rowLabel: {
    width: 120,
    color: '#666',
    fontSize: 13,
  },
  rowValue: {
    flex: 1,
    fontSize: 13,
  },
  mono: {
    fontFamily: 'monospace',
    fontSize: 11,
  },
  faceImage: {
    width: 120,
    height: 160,
    alignSelf: 'center',
    borderRadius: 6,
    backgroundColor: '#ddd',
  },
});

export default CccdReaderScreen;
