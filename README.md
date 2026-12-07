# signnode

Signnode is a planned local-first campus attendance and collaboration platform. The repository currently contains a small Rust core prototype for issuing and verifying server-signed attendance receipts; the mobile app, encrypted local database, sync relay, messaging, AI, cloud storage, and biometric features are not implemented yet.

## Attendance receipt core

The Rust library in `src-tauri` provides a versioned, domain-separated Ed25519 receipt format. Receipt identifiers and the issue timestamp are included in the signed payload, and clients can verify receipts against a trusted server public key without contacting a server.

Run its tests with:

```sh
cd src-tauri
cargo test
```

This prototype does not store receipts, implement trusted offline time, issue student attendance submissions, or provide a server/key-management service. Those are required before it can be used as an attendance system.
