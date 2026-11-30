# Frozen V7: evidence and limits

Status: experimental historical CSV compatibility profile; not approved as a production/live feature exporter.
Frozen JAR SHA-256: 5fdd58df87bee51f7140b5f2cde668a488eaf2dd7536ecf5b27f70b983d04cfb.
Full Monday V7 export SHA-256: c7ee00927ad135da8f7c8af31f6610d5bae86e0357c02e364351e341361e3462.
Source reviewed report SHA-256: 9f4f115056a830c7e87752cdb53cb06fe30cd447207a69b9e0caa744958d6eb7.

## Established evidence
- 127 development reference flows: 75 transformed float32 numeric features matched exactly in native Windows results, independently recomputed from submitted CSVs.
- Full Monday: original and export each contain 529,918 records; 15 invalid-duration records per input align uniquely and remain excluded from numeric transformation.
- 527,938 valid unique pairs: 527,531 exact feature matches and 407 mismatches.
- Remaining rows per input: 1,963 ambiguous and 2 unmatched. Ambiguous rows are not forced into one-to-one assignments.
- All 527,441 V6 exact matched original records remain exact matches under V7. Former 100 unmatched UDP original records become 90 exact unique matches, 1 unique header-feature mismatch, and 9 ambiguous records.
- Padding examples are consistent with captured Ethernet padding being included in original packet lengths. This is historical compatibility behavior, not a standard definition of UDP payload.

## Unresolved and excluded claims
- Protocol-zero initial-window differences: 310 valid unique pairs. Examples start at ARP and ICMP packet timestamps; exported zero is not an authoritative actual network protocol.
- UDP header-related feature differences: 97 valid unique pairs; some original values are negative or otherwise anomalous. No invented constants added to reproduce these values.
- Two unmatched original records: 410904 and 454518. Packet-to-flow identity/segmentation remains unresolved.
- Ambiguous repeated signatures remain separate from unique matches.
- Raw backward bulk fields differ but are excluded from the frozen 75-feature model input. Thus model-feature agreement does not imply equality of every CSV field.
- Full Monday was used during development; it is not an independent V7 validation set. Other days are not established compatible.
- Timestamp interpretation, completed graph windows, node aggregation, prediction parity, exporter emission delay and live accuracy are not established.

## Next diagnostic
Inspect time alignment on valid unique pairs with a read-only database query. Infer the modal whole-second offset only as a diagnostic scenario, record start/completion window differences, and evaluate a clearly labeled one-second truncation uncertainty scenario. Do not assign a timezone or change inference timing from this result alone.

No changes to row eligibility, protocol handling, trained model, decision threshold, scaling or imputation are authorized by this evidence document itself. A later implementation must document and validate its chosen behavior.
