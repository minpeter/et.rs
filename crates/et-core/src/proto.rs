//! Protobuf codec generated from upstream `ET.proto` / `ETerminal.proto`.
//! Wire parity is pinned by the `proto_*` entries in `fixtures/wire.json`.

include!(concat!(env!("OUT_DIR"), "/et.rs"));

impl InitialPayload {
    /// Decode an `InitialPayload`, preserving backward compatibility with
    /// pre-#935 et.rs clients that encoded `flowcontrol` as a varint on field
    /// 9 before field 9 was reassigned to upstream `X11ForwardRequest`.
    pub fn decode_compat(buf: &[u8]) -> Result<Self, prost::DecodeError> {
        match <Self as prost::Message>::decode(buf) {
            Ok(payload) => Ok(payload),
            Err(orig_err) => {
                use prost::encoding::{
                    decode_key, decode_varint, skip_field, DecodeContext, WireType,
                };

                let mut cursor = buf;
                let mut filtered = Vec::with_capacity(buf.len());
                let mut legacy_flowcontrol = None;
                let mut saw_legacy_tag9_varint = false;

                while !cursor.is_empty() {
                    let field_start = cursor;
                    let (tag, wire_type) = decode_key(&mut cursor)?;
                    if tag == 9 && wire_type == WireType::Varint {
                        let raw = decode_varint(&mut cursor)?;
                        saw_legacy_tag9_varint = true;
                        let value = raw as i32;
                        if FlowControlMode::try_from(value).is_ok() {
                            legacy_flowcontrol = Some(value);
                        }
                    } else {
                        skip_field(wire_type, tag, &mut cursor, DecodeContext::default())?;
                        let consumed = field_start.len() - cursor.len();
                        filtered.extend_from_slice(&field_start[..consumed]);
                    }
                }

                if !saw_legacy_tag9_varint {
                    return Err(orig_err);
                }

                let mut payload = <Self as prost::Message>::decode(filtered.as_slice())?;
                if payload.flowcontrol.is_none() {
                    payload.flowcontrol = legacy_flowcontrol;
                }
                Ok(payload)
            }
        }
    }
}
