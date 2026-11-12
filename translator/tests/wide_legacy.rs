use alloy::primitives::{Address, Signature, TxKind, U256};
use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use antelope::api::client::APIClient;
use antelope::chain::checksum::Checksum160;
use antelope::chain::checksum::Checksum256;
use antelope::serializer::Packer;
use telos_translator_rs::block::{ProcessingEVMBlock, ProcessingEVMBlockArgs};
use telos_translator_rs::transaction::{TelosEVMTransaction, TelosTxEnvelope};
use telos_translator_rs::types::evm_types::{PrintedReceipt, RawAction};
use telos_translator_rs::types::ship_types::ShipResult;
use telos_translator_rs::types::translator_types::NameToAddressCache;

const INCIDENT: &str = "f88502a02000000000000000000000000000000000000000000000000000000000000000825208948cd843a5dfd59eaddac79a339ca8f5cbfb2b3f02865af3107a40008075a0fcebf0912eca7e2fa9783f26ff68aeaa1eaa4771b2bbd5963b02a648565e7a5aa01ba9d229e453e511bce1559900a756373b7642d7013bf6ac9be579f032c436fe";
const WIDE_LIMIT: &str = "f884048605988725023d9b2dbf9d8ece375ea1553734dfa5d7b6deb682d025b0e6298128bfc4948cd843a5dfd59eaddac79a339ca8f5cbfb2b3f02865af3107a40008076a09cb3fd91536a224e49a043f1d54310030b35681ecb5aa04cae0737b700e1e0c5a0234fa249296ace3f39d434cb68fb7af05bd9df731d7b389fbed1a5273e95cf77";

fn receipt() -> PrintedReceipt {
    PrintedReceipt {
        charged_gas: "".into(),
        trx_index: 0,
        block: 0,
        status: 1,
        epoch: 0,
        createdaddr: "".into(),
        gasused: "5208".into(),
        logs: vec![],
        output: "".into(),
        errors: None,
    }
}

async fn decode(chain: u64, raw: Vec<u8>) -> Result<TelosEVMTransaction, alloy_rlp::Error> {
    TelosEVMTransaction::from_raw_action(
        chain,
        0,
        Checksum256::default(),
        RawAction {
            tx: raw,
            ..Default::default()
        },
        receipt(),
    )
    .await
}

#[tokio::test]
async fn accepted_testnet_wide_price_keeps_original_hash_trie_and_payload() {
    let raw = hex::decode(INCIDENT).unwrap();
    let tx = decode(41, raw.clone()).await.unwrap();
    let TelosTxEnvelope::WideLegacy(wire) = &tx.envelope else {
        panic!("not a wide legacy transaction")
    };
    assert_eq!(wire.gas_price, U256::from(1) << 253);
    assert_eq!(
        wire.recover_sender().unwrap().to_string().to_lowercase(),
        "0xc96e7ddcd40638adef5f51adcd33d5e3f27c9f2a"
    );
    assert_eq!(
        tx.hash().to_string(),
        "0xba0585ef3661221f5aa4347e8487e0d5a1e8d1b85e0c2ddbdbba6371c3bb5cd5"
    );
    assert_eq!(tx.envelope.gas_limit(), 21_000);
    let mut trie = vec![];
    tx.envelope.encode_for_trie(&mut trie).unwrap();
    assert_eq!(trie, raw);
    let mut payload = vec![];
    tx.envelope.encode_2718(&mut payload);
    assert_eq!(payload, raw);
    assert!(decode(40, raw).await.is_err());
}

#[tokio::test]
async fn unprotected_wide_legacy_keeps_its_wire_signature() {
    // Unprotected v=27/28 transactions have no EIP-155 chain id. The native contract
    // accepts that format; absence of a chain id must not be treated as a wrong chain.
    let raw = hex::decode(INCIDENT).unwrap();
    let fields = rlp::Rlp::new(&raw);
    let mut stream = rlp::RlpStream::new_list(9);
    for i in 0..9 {
        if i == 6 {
            stream.append(&27u8);
        } else {
            stream.append(&fields.at(i).unwrap().data().unwrap());
        }
    }
    let raw = stream.out().to_vec();
    let tx = decode(41, raw.clone()).await.unwrap();
    let TelosTxEnvelope::WideLegacy(wire) = &tx.envelope else {
        panic!("not a wide legacy transaction")
    };
    assert_eq!(wire.chain_id, None);
    assert_eq!(wire.encoded(), raw);
    // Independently recovered and hashed using Python eth-account and eth-utils.
    assert_eq!(
        wire.recover_sender().unwrap().to_string().to_lowercase(),
        "0xc107eee2569f0cdb510249ff7ac8d18921a61be8"
    );
    assert_eq!(
        wire.hash().to_string(),
        "0x80c6623409b5817f2706efc40686f0076ba4c24e7b786b27d5eb6b48afbfcb8d"
    );
}

#[tokio::test]
async fn native_unsigned_wide_price_uses_existing_synthetic_signature() {
    let signed = hex::decode(INCIDENT).unwrap();
    let list = rlp::Rlp::new(&signed);
    let first_six = (0..6)
        .map(|i| list.at(i).unwrap().data().unwrap().to_vec())
        .collect::<Vec<_>>();
    let sender = Checksum160::from_hex("a81803217967f4a8e5306057ef75c452685613ab").unwrap();
    let block_hash =
        Checksum256::from_hex("1b1c496c4afd3afc8d0b349bf581c391f7f9b8119d9cf90257ae72932aac9a80")
            .unwrap();
    let expected = hex::decode("f88502a02000000000000000000000000000000000000000000000000000000000000000825208948cd843a5dfd59eaddac79a339ca8f5cbfb2b3f02865af3107a4000802aa01b1c496c4afd3afc8d0b349bf581c391f7f9b8119d9cf90257ae72932aac9a83a0a81803217967f4a8e5306057ef75c452685613ab000000000000000000000000").unwrap();
    for zero_signature in [false, true] {
        let mut fields = first_six.clone();
        if zero_signature {
            // The contract reads integer fields numerically before generating its synthetic tx.
            fields[1].insert(0, 0);
            fields.extend([vec![117], vec![], vec![]]);
        }
        let mut stream = rlp::RlpStream::new_list(fields.len());
        for field in fields {
            stream.append(&field.as_slice());
        }
        let tx = TelosEVMTransaction::from_raw_action(
            41,
            3,
            block_hash,
            RawAction {
                tx: stream.out().to_vec(),
                sender: Some(sender),
                ..Default::default()
            },
            receipt(),
        )
        .await
        .unwrap();
        let TelosTxEnvelope::WideLegacy(wire) = &tx.envelope else {
            panic!("not a wide legacy transaction")
        };
        assert_eq!(wire.chain_id, Some(3));
        assert_eq!(wire.encoded(), expected);
        assert_eq!(
            wire.hash().to_string(),
            "0x3493715736367ac81ca94fd69c95371eb3d3d6b83273528fc61617c69828356f"
        );
        let mut trie = Vec::new();
        tx.envelope.encode_for_trie(&mut trie).unwrap();
        assert_eq!(trie, expected);
    }
}

#[tokio::test]
async fn supplied_native_sender_does_not_replace_a_genuine_signature() {
    let raw = hex::decode(INCIDENT).unwrap();
    let tx = TelosEVMTransaction::from_raw_action(
        41,
        0,
        Checksum256::default(),
        RawAction {
            tx: raw.clone(),
            sender: Some(
                Checksum160::from_hex("a81803217967f4a8e5306057ef75c452685613ab").unwrap(),
            ),
            ..Default::default()
        },
        receipt(),
    )
    .await
    .unwrap();
    let TelosTxEnvelope::WideLegacy(wire) = &tx.envelope else {
        panic!("not a wide legacy transaction")
    };
    assert_eq!(wire.encoded(), raw);
    assert_eq!(
        wire.recover_sender().unwrap().to_string().to_lowercase(),
        "0xc96e7ddcd40638adef5f51adcd33d5e3f27c9f2a"
    );
}

#[tokio::test]
async fn ordinary_signed_legacy_and_type_two_keep_existing_encoding() {
    let signature = Signature::from_rs_and_parity(U256::from(1), U256::from(2), 117u64).unwrap();
    let legacy = TxLegacy {
        chain_id: Some(41),
        nonce: 2,
        gas_price: 100,
        gas_limit: 21_000,
        to: TxKind::Call(Address::ZERO),
        value: U256::from(1),
        input: Default::default(),
    };
    let type_two = TxEip1559 {
        chain_id: 41,
        nonce: 2,
        gas_limit: 21_000,
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 0,
        to: TxKind::Call(Address::ZERO),
        value: U256::from(1),
        input: Default::default(),
        access_list: Default::default(),
    };
    for expected in [
        TxEnvelope::Legacy(legacy.into_signed(signature)),
        TxEnvelope::Eip1559(type_two.into_signed(signature)),
    ] {
        let raw = expected.encoded_2718();
        let tx = decode(41, raw.clone()).await.unwrap();
        assert!(matches!(&tx.envelope, TelosTxEnvelope::Ethereum(_)));
        assert_eq!(tx.hash(), expected.tx_hash());
        let mut trie = vec![];
        tx.envelope.encode_for_trie(&mut trie).unwrap();
        assert_eq!(trie, raw);
        let mut payload = vec![];
        tx.envelope.encode_2718(&mut payload);
        assert_eq!(payload, raw);
    }
}

#[tokio::test]
async fn malformed_or_unsupported_transactions_return_errors() {
    for raw in [vec![], vec![1], vec![2], vec![0xc0], vec![0xc1, 0x80]] {
        assert!(decode(41, raw).await.is_err());
    }
}

#[tokio::test]
async fn captured_native_block_translates_with_original_transaction_and_receipt_roots() {
    let raw = include_bytes!("fixtures/native-454838636.ship.bin");
    let mut result = ShipResult::default();
    assert_eq!(result.unpack(raw), raw.len());
    let ShipResult::GetBlocksResultV0(result) = result else {
        panic!("not a native block")
    };
    let identity = result.this_block.clone().unwrap();
    assert_eq!(identity.block_num, 454838636);
    let mut block = ProcessingEVMBlock::new(ProcessingEVMBlockArgs {
        chain_id: 41,
        block_num: identity.block_num,
        block_hash: identity.block_id.clone(),
        prev_block_hash: result.prev_block.as_ref().map(|p| p.block_id.clone()),
        lib_num: result.last_irreversible.block_num,
        lib_hash: result.last_irreversible.block_id.clone(),
        result,
        skip_events: false,
    });
    block.deserialize();
    let parent = "0xce6c16e8b2e9be1e336e87761d005d086d33d338e40b6c85f55f6637bf0c9b8e"
        .parse()
        .unwrap();
    let (header, payload) = block
        .generate_evm_data(parent, 57, &NameToAddressCache::new(APIClient::default()))
        .await
        .unwrap();
    assert_eq!(header.number, 454838579);
    assert_eq!(payload.transactions.len(), 1);
    assert_eq!(
        payload.transactions[0].as_ref(),
        hex::decode(INCIDENT).unwrap()
    );
    assert_eq!(payload.gas_used, 21000);
    assert_eq!(block.transactions[0].0.receipt.status, 1);
    // Independent Python RLP + keccak calculation of each single-leaf ordered trie.
    assert_eq!(
        header.transactions_root.to_string(),
        "0x28699c74cac3371b32aaec35900a7f8d8c37ba3139889c04615bfd46ff2e0671"
    );
    assert_eq!(
        header.receipts_root.to_string(),
        "0x056b23fbba480696b65fe5a59b8f2148a1299103c4f57df839233af2cf4ca2d2"
    );
}

#[tokio::test]
async fn gas_limit_u64_and_u128_boundaries_preserve_wire_hash_and_sender() {
    // Generated independently with Python eth-account, rlp and eth-utils.
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/wide-gas-limit-boundaries.json")).unwrap();
    for fixture in fixtures.as_array().unwrap() {
        let limit: U256 = fixture["gas_limit"].as_str().unwrap().parse().unwrap();
        let raw = hex::decode(fixture["raw"].as_str().unwrap()).unwrap();
        let wire = telos_translator_rs::rlp::wide_legacy::LegacyWire::decode(&raw).unwrap();
        assert_eq!(wire.gas_limit, limit);
        assert_eq!(wire.bounded_gas_limit(), u64::MAX);
        assert_eq!(wire.hash().to_string(), fixture["hash"].as_str().unwrap());
        assert_eq!(
            wire.recover_sender().unwrap().to_string().to_lowercase(),
            fixture["sender"].as_str().unwrap()
        );
        let tx = decode(41, raw.clone()).await.unwrap();
        assert_eq!(
            matches!(&tx.envelope, TelosTxEnvelope::WideLegacy(_)),
            limit > U256::from(u64::MAX)
        );
        assert_eq!(tx.envelope.gas_limit(), u128::from(u64::MAX));
        let mut encoded = vec![];
        tx.envelope.encode_2718(&mut encoded);
        assert_eq!(encoded, raw);
        let mut trie = vec![];
        tx.envelope.encode_for_trie(&mut trie).unwrap();
        assert_eq!(trie, raw);
    }
}

#[tokio::test]
async fn native_unsigned_wide_limit_keeps_full_limit_in_synthetic_wire() {
    let signed = hex::decode(WIDE_LIMIT).unwrap();
    let fields = rlp::Rlp::new(&signed);
    let mut unsigned = rlp::RlpStream::new_list(6);
    for index in 0..6 {
        unsigned.append(&fields.at(index).unwrap().data().unwrap());
    }
    let tx = TelosEVMTransaction::from_raw_action(
        41,
        0,
        Checksum256::default(),
        RawAction {
            tx: unsigned.out().to_vec(),
            sender: Some(
                Checksum160::from_hex("a81803217967f4a8e5306057ef75c452685613ab").unwrap(),
            ),
            ..Default::default()
        },
        receipt(),
    )
    .await
    .unwrap();
    let TelosTxEnvelope::WideLegacy(wire) = tx.envelope else {
        panic!("not a wide legacy transaction")
    };
    assert_eq!(wire.chain_id, Some(3));
    assert_eq!(
        wire.gas_limit,
        U256::from_be_slice(fields.at(2).unwrap().data().unwrap())
    );
    assert_eq!(wire.bounded_gas_limit(), u64::MAX);
}

#[tokio::test]
async fn captured_native_wide_limit_block_bounds_header_and_keeps_original_roots() {
    let raw = include_bytes!("fixtures/native-454839376.ship.bin");
    let mut result = ShipResult::default();
    assert_eq!(result.unpack(raw), raw.len());
    let ShipResult::GetBlocksResultV0(result) = result else {
        panic!("not a native block")
    };
    let identity = result.this_block.clone().unwrap();
    assert_eq!(identity.block_num, 454839376);
    let mut block = ProcessingEVMBlock::new(ProcessingEVMBlockArgs {
        chain_id: 41,
        block_num: identity.block_num,
        block_hash: identity.block_id.clone(),
        prev_block_hash: result.prev_block.as_ref().map(|p| p.block_id.clone()),
        lib_num: result.last_irreversible.block_num,
        lib_hash: result.last_irreversible.block_id.clone(),
        result,
        skip_events: false,
    });
    block.deserialize();
    let (header, payload) = block
        .generate_evm_data(
            Default::default(),
            57,
            &NameToAddressCache::new(APIClient::default()),
        )
        .await
        .unwrap();
    assert_eq!(header.number, 454839319);
    assert_eq!(header.gas_limit, u128::from(u64::MAX));
    assert_eq!(payload.gas_limit, u64::MAX);
    assert_eq!(payload.block_hash, header.hash_slow());
    assert_eq!(payload.transactions.len(), 1);
    assert_eq!(
        payload.transactions[0].as_ref(),
        hex::decode(WIDE_LIMIT).unwrap()
    );
    assert_eq!(payload.gas_used, 21000);
    let transaction = &block.transactions[0].0;
    let TelosTxEnvelope::WideLegacy(wire) = &transaction.envelope else {
        panic!("not a wide legacy transaction")
    };
    // Independent Python eth-account, RLP and keccak from the captured native raw action.
    assert_eq!(
        wire.hash().to_string(),
        "0x7da8021d719a9b50c266727d5dc93dffe167d1971a497e55666280b18f995bbf"
    );
    assert_eq!(
        wire.recover_sender().unwrap().to_string().to_lowercase(),
        "0xc96e7ddcd40638adef5f51adcd33d5e3f27c9f2a"
    );
    assert_eq!(
        header.transactions_root.to_string(),
        "0x9b093cfe49d1731b11158a16a14aecbb6a61ef57d9de457167cfb36c0b39a747"
    );
    assert_eq!(
        header.receipts_root.to_string(),
        "0x056b23fbba480696b65fe5a59b8f2148a1299103c4f57df839233af2cf4ca2d2"
    );
    assert_eq!(transaction.receipt.status, 1);
    assert_eq!(transaction.receipt.charged_gas, "05988725023d");
}
