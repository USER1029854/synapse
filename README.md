# Synapse Bridge (Ethereum) — Security Audit

Defensive security review of the Synapse Bridge proxy
`0x2796317b0fF8538F253012862c06787Adfb8cEb6` and its money/authority graph,
focused on ways an **unprivileged** attacker could take value or seize control.

- **Full report:** [`audit/REPORT.md`](audit/REPORT.md)
- **Evidence artifacts:** [`audit/evidence/`](audit/evidence/) (live authority/role state, token map + decimals, LayerZero ULN/DVN configs, receive libraries)

## Verdict

No exploitable unprivileged vulnerability found on the Ethereum side. The
implementation upgraded on 2025‑07‑28 is behaviorally the standard Synapse
Bridge v8 (deployed bytecode matches verified source and is correctly gated).
The flagged "authority move" — granting `NODEGROUP_ROLE` to a new **LayerZero
OApp adapter** (`0x5ba000bb…005ba`) — is a legitimate, Gnosis‑Safe‑authorized
change whose withdrawal path is protected by the LayerZero endpoint gate, a
per‑source‑chain peer check, and a strong 2‑of‑2 DVN receive config (LayerZero
Labs + Nethermind).

The substantive result is a **trust‑model analysis**: the change expands the
bridge's trust surface to LayerZero + 17 source‑chain adapters. See the report
for the entry‑point ledger, composition analysis, rebuttal register, named
off‑chain trust assumptions, and the one item that could not be verified from
this environment (the dormant Cronos peer).
