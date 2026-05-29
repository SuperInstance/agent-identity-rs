# agent-identity-rs

Agent identity management and trust verification — register agents with public keys and roles, verify trust, handle expiration and revocation.

## What This Gives You

- **Agent identities**: public key, role assignments, expiry timestamps, metadata
- **Trust store**: register agents, verify trust status, revoke compromised agents
- **Key fingerprints**: hex fingerprint from public key bytes (first 8 bytes)
- **Role-based access**: assign roles, verify required roles are present
- **Expiration handling**: identities with `expires_at` automatically fail verification after expiry

## Quick Start

```rust
use agent_identity::{AgentIdentity, TrustStore, VerificationResult};

// Create an agent identity with roles
let agent = AgentIdentity::new("agent-1", vec![0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89])
    .with_role("admin")
    .with_role("read")
    .with_expiry(1735689600);  // expires at timestamp

println!("Fingerprint: {}", agent.fingerprint());
// → "ab:cd:ef:01:23:45:67:89"

assert!(agent.has_role("admin"));
assert!(!agent.is_expired(1000000));  // not yet expired

// Trust store: register and verify
let mut store = TrustStore::new();
store.register(agent);

assert_eq!(store.verify("agent-1", 0), VerificationResult::Trusted);

// Revoke an agent
store.revoke("agent-1");
assert_eq!(store.verify("agent-1", 0), VerificationResult::Revoked);
```

## API Reference

### AgentIdentity

```rust
impl AgentIdentity {
    pub fn new(agent_id: &str, public_key: Vec<u8>) -> Self;
    pub fn with_role(self, role: &str) -> Self;
    pub fn with_expiry(self, ts: u64) -> Self;
    pub fn with_metadata(self, key: &str, value: &str) -> Self;
    pub fn fingerprint(&self) -> String;       // hex of first 8 key bytes
    pub fn has_role(&self, role: &str) -> bool;
    pub fn is_expired(&self, now: u64) -> bool;
    pub fn verify_roles(&self, required: &[&str]) -> Result<(), Vec<String>>;
}
```

### TrustStore

```rust
impl TrustStore {
    pub fn new() -> Self;
    pub fn register(&mut self, identity: AgentIdentity);
    pub fn verify(&self, agent_id: &str, now: u64) -> VerificationResult;
    pub fn revoke(&mut self, agent_id: &str);
    pub fn is_registered(&self, agent_id: &str) -> bool;
}
```

### VerificationResult

`Trusted` | `Unknown` | `Expired` | `Revoked`

## How It Fits

Part of the [SuperInstance OpenConstruct](https://github.com/SuperInstance/OpenConstruct) ecosystem. Works after:

- **agent-handshake-rs** — identity verified once the handshake is established
- **agent-manifest-rs** — manifests can reference agent identities for authorization

Used by any agent that needs authenticated communication.

## Testing

**8 tests** covering identity creation, role assignment, fingerprint generation, trust registration, revocation, expiration, and role verification.

## Installation

```toml
# Cargo.toml
[dependencies]
agent-identity = { git = "https://github.com/SuperInstance/agent-identity-rs" }
```

Requires Rust 2021 edition. No external dependencies.
