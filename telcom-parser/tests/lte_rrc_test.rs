use asn1_codecs::{PerCodecData, uper::UperCodec};
use telcom_parser::lte_rrc::BCCH_DL_SCH_Message;

fn hex_to_bin(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn test() {
    let data = hex_to_bin("484c469010600018fd1a9207e22103108ac21bdc09802292cdd20000");
    let mut asn_data = PerCodecData::from_slice_uper(&data);
    let sib1 = BCCH_DL_SCH_Message::uper_decode(&mut asn_data);
    dbg!(&sib1);
}

// ---- CHOICE extension additions ----------------------------------------------------------

use telcom_parser::lte_rrc::{
    ARFCN_ValueEUTRA, ARFCN_ValueNR_r15, CarrierInfoNR_r15,
    CarrierInfoNR_r15SubcarrierSpacingSSB_r15, DL_DCCH_Message, DL_DCCH_MessageType,
    DL_DCCH_MessageType_c1, RRCConnectionReleaseCriticalExtensions,
    RRCConnectionReleaseCriticalExtensions_c1, RedirectedCarrierInfo, ReleaseCause,
};

/// A T-Mobile RRCConnectionRelease (Orbic R562L5 recording, all 36 releases carry these
/// bytes; GSMTAP header stripped). Its redirectedCarrierInfo is `nr-r15`, an extension
/// addition of the CHOICE. Wireshark 4.6: releaseCause other, carrierFreq-r15 387170,
/// subcarrierSpacingSSB-r15 kHz15, smtc-r15 sf20-r15 18 / ssb-Duration sf5.
const RELEASE_NR_R15: &str = "2823020b17a1885280";

/// MSB-first bits to bytes, zero-padded to an octet.
fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

fn push_uint(bits: &mut Vec<bool>, value: u64, width: usize) {
    for i in (0..width).rev() {
        bits.push((value >> i) & 1 == 1);
    }
}

#[test]
fn a_release_redirecting_to_nr_decodes() {
    let data = hex_to_bin(RELEASE_NR_R15);
    let mut d = PerCodecData::from_slice_uper(&data);
    let msg = DL_DCCH_Message::uper_decode(&mut d).expect("the release decodes");
    let DL_DCCH_MessageType::C1(DL_DCCH_MessageType_c1::RrcConnectionRelease(rel)) = msg.message
    else {
        panic!("not an RRCConnectionRelease");
    };
    assert_eq!(rel.rrc_transaction_identifier.0, 0);
    let RRCConnectionReleaseCriticalExtensions::C1(
        RRCConnectionReleaseCriticalExtensions_c1::RrcConnectionRelease_r8(r8),
    ) = rel.critical_extensions
    else {
        panic!("not release-r8");
    };
    assert_eq!(r8.release_cause.0, ReleaseCause::OTHER);
    let Some(RedirectedCarrierInfo::Nr_r15(nr)) = r8.redirected_carrier_info else {
        panic!(
            "redirectedCarrierInfo is not nr-r15: {:?}",
            r8.redirected_carrier_info
        );
    };
    assert_eq!(nr.carrier_freq_r15.0, 387170);
    assert_eq!(nr.subcarrier_spacing_ssb_r15.0, 0);
    let smtc = nr.smtc_r15.expect("smtc-r15 present");
    assert_eq!(smtc.ssb_duration_r15.0, 4);
    assert!(format!("{:?}", smtc.periodicity_and_offset_r15).contains("Sf20_r15"));
    assert!(r8.idle_mode_mobility_control_info.is_none());
    assert!(r8.non_critical_extension.is_none());
}

#[test]
fn a_root_alternative_still_decodes() {
    // extension bit 0, root index 0 (eutra) in 3 bits, ARFCN-ValueEUTRA 100 in 16 bits.
    let mut bits = vec![false];
    push_uint(&mut bits, 0, 3);
    push_uint(&mut bits, 100, 16);
    let data = bits_to_bytes(&bits);
    let mut d = PerCodecData::from_slice_uper(&data);
    match RedirectedCarrierInfo::uper_decode(&mut d).expect("root decodes") {
        RedirectedCarrierInfo::Eutra(ARFCN_ValueEUTRA(v)) => assert_eq!(v, 100),
        other => panic!("root index 0 decoded as {other:?}"),
    }
}

#[test]
fn an_unknown_addition_is_an_error_not_a_root_alternative() {
    // extension bit 1, normally-small index 5 (no such addition), open type of 1 octet.
    let mut bits = vec![true, false];
    push_uint(&mut bits, 5, 6);
    push_uint(&mut bits, 1, 8);
    push_uint(&mut bits, 0, 8);
    let data = bits_to_bytes(&bits);
    let mut d = PerCodecData::from_slice_uper(&data);
    let err = RedirectedCarrierInfo::uper_decode(&mut d).expect_err("index 5 is not an addition");
    assert!(
        format!("{err:?}").contains("not a known Choice addition"),
        "{err:?}"
    );
}

#[test]
fn decoding_resumes_after_the_open_type() {
    // [nr-r15 addition][eutra root] back to back: the second value only decodes if the
    // first left the cursor exactly past its open type.
    let nr = CarrierInfoNR_r15 {
        carrier_freq_r15: ARFCN_ValueNR_r15(387170),
        subcarrier_spacing_ssb_r15: CarrierInfoNR_r15SubcarrierSpacingSSB_r15(0),
        smtc_r15: None,
    };
    let mut inner = PerCodecData::new_uper();
    nr.uper_encode(&mut inner)
        .expect("CarrierInfoNR-r15 encodes");
    let octets = inner.into_bytes();
    assert!(!octets.is_empty() && octets.len() < 128);

    let mut bits = vec![true, false];
    push_uint(&mut bits, 1, 6); // addition index 1 = nr-r15
    push_uint(&mut bits, octets.len() as u64, 8);
    for o in &octets {
        push_uint(&mut bits, *o as u64, 8);
    }
    bits.push(false);
    push_uint(&mut bits, 0, 3);
    push_uint(&mut bits, 2850, 16);
    let data = bits_to_bytes(&bits);
    let mut d = PerCodecData::from_slice_uper(&data);
    match RedirectedCarrierInfo::uper_decode(&mut d).expect("addition decodes") {
        RedirectedCarrierInfo::Nr_r15(v) => assert_eq!(v.carrier_freq_r15.0, 387170),
        other => panic!("{other:?}"),
    }
    match RedirectedCarrierInfo::uper_decode(&mut d).expect("the following root value decodes") {
        RedirectedCarrierInfo::Eutra(ARFCN_ValueEUTRA(v)) => assert_eq!(v, 2850),
        other => panic!("{other:?}"),
    }
}
