# SV2 wire fixtures

## Specification

Pinned `stratum-mining/sv2-spec` at `0e7f711c7a928ddf5326c7a0c943a8c42437d299`.

- [§3](https://github.com/stratum-mining/sv2-spec/blob/0e7f711c7a928ddf5326c7a0c943a8c42437d299/03-Protocol-Overview.md) defines primitive widths, little-endian framing and common messages. The base extension ID is zero. Channel messages set bit 15 of the extension field.
- [§5.3](https://github.com/stratum-mining/sv2-spec/blob/0e7f711c7a928ddf5326c7a0c943a8c42437d299/05-Mining-Protocol.md) defines mining payloads. The Go field `MinNTime` corresponds to `ntime_start`. Both channel-open success messages end with a group ID. Both opens use the same error type.
- [§8](https://github.com/stratum-mining/sv2-spec/blob/0e7f711c7a928ddf5326c7a0c943a8c42437d299/08-Message-Types.md) lists message numbers and channel bits. In particular, the mining protocol uses `0x15` for a standard job, `0x1f` for an extended job, `0x20` for a new previous hash and `0x21` for a target. The template distribution protocol has a separate previous-hash message.

## Messages

Pinned the Stratum Reference Implementation (SRI) at `stratum-mining/stratum` commit `7c94afba647d32833d157d0106872e7b493c506d`. Each line is a case name and the hex of a complete plaintext frame, including its six-byte header. These are ports of SRI test inputs. We packed the fields independently using the widths and order above. SRI defines these cases in Rust.

- `dispatch.txt` ports the no-TLV cases in [check_dispatch](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/handlers-sv2/tests/dispatch.rs) for the supported common and mining messages. Each payload is the shortest all-zero sequence for that type. Tests also change the channel bit, extension ID and declared length independently.
- `mining.txt` uses [create_setup_connection](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/subprotocols/common-messages/src/setup_connection.rs#L589-L602) for `setup`. The version range in this codec fixture comes from the upstream version negotiation test.
- The standard and extended job, previous-hash and share triplets come from `test_share_validation_block_found` in [standard.rs](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/channels-sv2/src/client/standard.rs#L1246-L1314) and [extended.rs](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/channels-sv2/src/client/extended.rs#L1761-L1848). The extended fixture preserves the witness bytes of SRI's test coinbase.
- `active-job` is the initial job in [test_past_jobs_respect_constructor_override](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/channels-sv2/src/client/standard.rs#L1061-L1100). It covers a populated `OPTION[U32]`.

## Noise ECDH

`ecdh.csv` contains all seven rows and columns 1–5, 12 and 13 (one-based) from the [BIP-324 packet encoding vectors](https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0324/packet_encoding_test_vectors.csv). The scalar inputs are published test data.

`EllswiftECDHXOnly` produces `mid_x_shared`. `V2Ecdh` produces `mid_shared_secret`, the tagged hash over the exact initiator and responder encodings in that order and the shared X coordinate. [SV2 §4.4.2](https://github.com/stratum-mining/sv2-spec/blob/0e7f711c7a928ddf5326c7a0c943a8c42437d299/04-Protocol-Security.md) and [SRI's initiator](https://github.com/stratum-mining/stratum/blob/7c94afba647d32833d157d0106872e7b493c506d/sv2/noise-sv2/src/initiator.rs) use the latter for both `ee` and `es`.
