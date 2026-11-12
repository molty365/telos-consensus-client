use alloy::primitives::{keccak256, Address, Signature, B256, U256};
use rlp::{Rlp, RlpStream};

/// A canonical signed legacy transaction retaining full-width native gas fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyWire {
    raw: Vec<u8>,
    fields: Vec<Vec<u8>>,
    hash: B256,
    pub gas_price: U256,
    pub gas_limit: U256,
    pub chain_id: Option<u64>,
}

impl LegacyWire {
    pub fn decode(raw: &[u8]) -> Result<Self, &'static str> {
        let rlp = Rlp::new(raw);
        if !rlp.is_list() || rlp.item_count().map_err(|_| "invalid list")? != 9 {
            return Err("legacy transaction must contain nine fields");
        }
        let fields = (0..9)
            .map(|i| {
                rlp.at(i)
                    .and_then(|x| x.data())
                    .map(Vec::from)
                    .map_err(|_| "invalid field")
            })
            .collect::<Result<Vec<_>, _>>()?;
        for i in [0, 1, 2, 4, 6, 7, 8] {
            if fields[i].len() > 32 || fields[i].first() == Some(&0) {
                return Err("noncanonical or oversized integer");
            }
        }
        if fields[0].len() > 8 || fields[6].len() > 8 {
            return Err("nonce or signature v exceeds u64");
        }
        if !fields[3].is_empty() && fields[3].len() != 20 {
            return Err("invalid recipient length");
        }
        if encode(&fields) != raw {
            return Err("noncanonical encoding or trailing bytes");
        }
        let v = fields[6].iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        let chain_id = match v {
            27 | 28 => None,
            35.. => Some((v - 35) / 2),
            _ => return Err("invalid signature v"),
        };
        Ok(Self {
            raw: raw.to_vec(),
            hash: keccak256(raw),
            gas_price: U256::from_be_slice(&fields[1]),
            gas_limit: U256::from_be_slice(&fields[2]),
            fields,
            chain_id,
        })
    }

    /// Applies the existing Telos synthetic-signature convention to a native unsigned raw action.
    pub fn from_native_unsigned(raw: &[u8], signature: Signature) -> Result<Self, &'static str> {
        let list = Rlp::new(raw);
        let encoded_len = list
            .payload_info()
            .map_err(|_| "invalid unsigned transaction header")?
            .total();
        if encoded_len > raw.len() || raw[encoded_len..].iter().any(|byte| *byte != 0x80) {
            return Err("unsigned transaction has trailing nonempty values");
        }
        let list = Rlp::new(&raw[..encoded_len]);
        let count = list
            .item_count()
            .map_err(|_| "invalid unsigned transaction list")?;
        if !list.is_list() || !matches!(count, 6 | 9) {
            return Err("unsigned legacy transaction must contain six or nine fields");
        }
        let mut fields = (0..count)
            .map(|i| {
                list.at(i)
                    .and_then(|field| field.data())
                    .map(Vec::from)
                    .map_err(|_| "invalid unsigned legacy transaction field")
            })
            .collect::<Result<Vec<_>, _>>()?;
        if count == 9 && (fields[7].iter().any(|b| *b != 0) || fields[8].iter().any(|b| *b != 0)) {
            return Err("transaction has a genuine signature");
        }
        fields.truncate(6);
        for i in [0, 1, 2, 4] {
            let first = fields[i]
                .iter()
                .position(|b| *b != 0)
                .unwrap_or(fields[i].len());
            fields[i].drain(..first);
        }
        fields.extend([
            integer_bytes(U256::from(signature.v().to_u64())),
            integer_bytes(signature.r()),
            integer_bytes(signature.s()),
        ]);
        Self::decode(&encode(&fields))
    }

    pub fn encoded(&self) -> &[u8] {
        &self.raw
    }

    pub fn hash(&self) -> &B256 {
        &self.hash
    }

    pub fn requires_wide_envelope(&self) -> bool {
        self.gas_price > U256::from(u128::MAX) || self.gas_limit > U256::from(u64::MAX)
    }

    /// The Engine API and execution engine use u64 gas counters. This bound is
    /// an execution/header adapter only; signed bytes and hashes remain full-width.
    pub fn bounded_gas_limit(&self) -> u64 {
        self.gas_limit.min(U256::from(u64::MAX)).to::<u64>()
    }

    pub fn recover_sender(&self) -> Result<Address, &'static str> {
        let v = self.fields[6]
            .iter()
            .fold(0u64, |n, b| (n << 8) | u64::from(*b));
        let parity = if v >= 35 { (v - 35) % 2 } else { v - 27 };
        Signature::from_rs_and_parity(
            U256::from_be_slice(&self.fields[7]),
            U256::from_be_slice(&self.fields[8]),
            parity == 1,
        )
        .map_err(|_| "invalid transaction signature")?
        .recover_address_from_prehash(&self.signing_hash())
        .map_err(|_| "invalid transaction signature")
    }

    pub fn signing_hash(&self) -> B256 {
        let mut fields = self.fields[..6].to_vec();
        if let Some(chain_id) = self.chain_id {
            let bytes = chain_id.to_be_bytes();
            let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
            fields.extend([bytes[first..].to_vec(), vec![], vec![]]);
        }
        keccak256(encode(&fields))
    }
}

fn integer_bytes(value: U256) -> Vec<u8> {
    let bytes = value.to_be_bytes::<32>();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn encode(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut stream = RlpStream::new_list(fields.len());
    for field in fields {
        stream.append(&field.as_slice());
    }
    stream.out().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::hex;

    const INCIDENT: &str = "f88502a02000000000000000000000000000000000000000000000000000000000000000825208948cd843a5dfd59eaddac79a339ca8f5cbfb2b3f02865af3107a40008075a0fcebf0912eca7e2fa9783f26ff68aeaa1eaa4771b2bbd5963b02a648565e7a5aa01ba9d229e453e511bce1559900a756373b7642d7013bf6ac9be579f032c436fe";

    #[test]
    fn accepted_testnet_transaction_preserves_full_price_and_hash() {
        let raw = hex::decode(INCIDENT).unwrap();
        let tx = LegacyWire::decode(&raw).unwrap();
        assert_eq!(tx.gas_price, U256::from(1) << 253);
        assert_eq!(tx.chain_id, Some(41));
        assert_eq!(tx.encoded(), raw);
        // Independently calculated with Python Crypto.Hash.keccak from the native action bytes.
        assert_eq!(
            tx.hash().to_string(),
            "0xba0585ef3661221f5aa4347e8487e0d5a1e8d1b85e0c2ddbdbba6371c3bb5cd5"
        );
        // Independently recovered with Python eth_account.Account.recover_transaction.
        assert_eq!(
            tx.recover_sender().unwrap().to_string().to_lowercase(),
            "0xc96e7ddcd40638adef5f51adcd33d5e3f27c9f2a"
        );
    }

    #[test]
    fn rejects_trailing_and_truncated_bytes() {
        let mut raw = hex::decode(INCIDENT).unwrap();
        raw.push(0);
        assert!(LegacyWire::decode(&raw).is_err());
        raw.truncate(raw.len() - 2);
        assert!(LegacyWire::decode(&raw).is_err());
    }

    #[test]
    fn unsigned_conversion_bounds_the_list_and_only_allows_existing_empty_padding() {
        let signed = LegacyWire::decode(&hex::decode(INCIDENT).unwrap()).unwrap();
        let raw = encode(&signed.fields[..6]);
        let signature = Signature::from_rs_and_parity(U256::from(1), U256::from(2), 42u64).unwrap();
        let expected = LegacyWire::from_native_unsigned(&raw, signature).unwrap();
        let mut padded = raw.clone();
        padded.extend([0x80, 0x80]);
        assert_eq!(
            LegacyWire::from_native_unsigned(&padded, signature).unwrap(),
            expected
        );
        let mut invalid = raw;
        invalid.push(1);
        assert!(LegacyWire::from_native_unsigned(&invalid, signature).is_err());
    }
}
