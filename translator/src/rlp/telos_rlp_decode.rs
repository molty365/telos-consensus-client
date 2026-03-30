use alloy::primitives::{Bytes, Signature, TxKind, U256};
use alloy_consensus::{SignableTransaction, Signed, TxLegacy};
use alloy_rlp::{Decodable, Error, Header, Result};
use bytes::Buf;
use tracing::error;

fn decode_fields(data: &mut &[u8]) -> Result<TxLegacy, Error> {
    let nonce = u64::decode(data).map_err(|_| Error::Custom("Failed to decode nonce"))?;
    let gas_price = u128::decode(data).map_err(|_| Error::Custom("Failed to decode gas price"))?;
    let gas_limit_raw = u128::decode(data).map_err(|_| Error::Custom("Failed to decode gas limit"))?;
    let gas_limit: u64 = gas_limit_raw.try_into().unwrap_or(u64::MAX);
    let to = TxKind::decode(data).map_err(|_| Error::Custom("Failed to decode to"))?;
    let value = decode_telos_u256(data).map_err(|_| Error::Custom("Failed to decode value"))?;
    let input = Bytes::decode(data).map_err(|_| Error::Custom("Failed to decode input"))?;

    Ok(TxLegacy {
        chain_id: None,
        nonce,
        gas_price,
        gas_limit,
        to,
        value,
        input,
    })
}

pub trait TelosTxDecodable {
    fn decode_telos_signed_fields(
        buf: &mut &[u8],
        sig: Option<Signature>,
    ) -> Result<Signed<Self>, Error>
    where
        Self: Sized;
}

impl TelosTxDecodable for TxLegacy {
    fn decode_telos_signed_fields(
        buf: &mut &[u8],
        provided_sig: Option<Signature>,
    ) -> Result<Signed<Self>, Error> {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(Error::Custom("Not a list."));
        }

        // record original length so we can check encoding
        let original_len = buf.len();

        let mut tx = decode_fields(buf).expect("Failed to decode fields");

        let sig = match provided_sig.is_some() {
            true => {
                if !buf.is_empty() {
                    // There are some native signed transactions which were RLP encoded with 0 values for signature
                    //   in RLP encoding these 0 values are encoded as [128, 128, 128], so we need purge them
                    //   from the buffer but leave signature value as zeros
                    if buf == &[128, 128, 128] {
                        buf.advance(3);
                    // On testnet, there are native signed transactions with signature data encoded as [0, ...]
                    //   also need to purge these and leave the signature value as zeros
                    } else if buf[0] == 0 {
                        buf.advance(buf.len());
                    } else {
                        let decoded_signature = Signature::decode_rlp_vrs(buf, |buf| {
                            let v = u64::decode(buf)?;
                            Ok(v % 2 != 0)
                        })?;
                        let v = decoded_signature.v();
                        let r = decoded_signature.r();
                        let s = decoded_signature.s();
                        if (v as u64) != 0 || r != U256::ZERO || s != U256::ZERO {
                            return Err(Error::Custom(
                                "Unsigned Telos Native trx with signature data",
                            ));
                        }
                    }
                }
                provided_sig.unwrap()
            }
            false => {
                if buf.is_empty() {
                    return Err(Error::Custom("Trx without signature"));
                }

                let v = u64::decode(buf).map_err(|_| Error::Custom("Failed to decode v"))?;
                let r = decode_telos_u256(buf)?;
                let s = decode_telos_u256(buf)?;

                // EIP-155: v = chain_id * 2 + 35 + y_parity
                // Pre-EIP-155: v = 27 + y_parity
                if v >= 35 {
                    let chain_id = (v - 35) / 2;
                    tx.chain_id = Some(chain_id);
                }
                let y_parity = v % 2 != 0;

                Signature::new(r, s, y_parity)
            }
        };

        let signed = tx.into_signed(sig);
        if buf.len() + header.payload_length == original_len || buf.iter().all(|&b| b == 128) {
            return Ok(signed);
        }

        error!("Transaction has trailing non-zero RLP values: {:?}", signed);
        Err(Error::ListLengthMismatch {
            expected: header.payload_length,
            got: original_len - buf.len(),
        })
    }
}

// decode_telos_u256 decodes rlp value of u256 but without a check if the first bytes are zero
// which is a rlp specification requirement.
// Note: legacy transactions signed by the native network who's RLP value field is encoded as bytes and has a leading zeroes.
fn decode_telos_u256(buf: &mut &[u8]) -> Result<U256> {
    let bytes = Header::decode_bytes(buf, false).expect("Failed to decode bytes");

    // The RLP spec states that deserialized positive integers with leading zeroes
    // get treated as invalid.
    //
    // See:
    // https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/
    //
    // To check this, we only need to check if the first byte is zero to make sure
    // there are no leading zeros
    // if !bytes.is_empty() && bytes[0] == 0 {
    //     return Err(Error::LeadingZero);
    // }

    Ok(U256::try_from_be_slice(bytes).expect("Failed to decode U256 from bytes"))
}
