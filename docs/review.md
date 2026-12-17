# Review record

Two independent fresh-context automated reviewers read the same pre-fix packet of contract, endpoint and wire code, identified by SHA-256 27379d618f25a9f746eab0a4c851e624061aea843d89e73800de83813f6347d8. One examined protocol and cryptographic calculations against public specifications. The other exercised the implementation and lifecycle. A separate model author also found the rotation problem. These were bounded AI reviews. No human security audit, certification, external endorsement or independent review of the final driver is implied.

|Observation|Disposition|
|---|---|
|A malformed higher generation erased the previous generation floor. Both reviewers reproduced rollback.|Separate high-water mark survives failure. Close the old exchange and disable starts until valid reprovisioning. Test rollback and equal-generation retry.|
|Rejected pin could populate the next attempt's cache.|Validate type and canonical DER at installation and parse before assigning cache. Repeated failed starts tested.|
|Retry after 32768 server application records could throw out of receive.|Close at exhaustion. Regression sends 32767 data records after the initial ACK and retries Finished.|
|Second HRR random in ServerHello could trigger decapsulation.|Reject before decapsulation. Regression checks zero decapsulations.|
|Missing closure and other alert behavior.|Added authenticated shutdown and rejection of delayed data after closure. Full alert generation remains open.|
|A generic receipt ACK cannot prove peer acceptance.|Paired-only delayed ACK convention retained. General cumulative ACKs and fragmented client Finished remain unsupported.|
|Old unprotected challenges can stall a later attempt.|Require bounded expiry, queue retirement and fresh restart. No availability under persistent replay.|
|Independent hand-encoded schedule reproduced both Finished values and decrypted one application record.|Positive evidence on the reviewed snapshot only. No provider or full wire conformance proof.|

Tests are in [the endpoint suite](../test/endpoints.test.mjs). The [state model](../model/README.md) checks a separate abstraction. Before operational use seek external review of the final port, replay scope, identity authority, memory isolation, erasure, metadata leakage and failure behavior. Report suspected vulnerabilities privately to the repository owner through a trusted channel. Do not attach secrets to public issues.
