# Security

## Report a Vulnerability

Please do not write about it in a public issue. Send a [private report](https://github.com/bigDSanalyst/ring-cutover-core/security/advisories/new) instead, for which you need a GitHub account. If that page does not let you, open an issue that only asks for a private way to report something, without any details.

These help most:

- the version that you used (tag or commit), and the versions of Kubernetes and Cilium
- what an attacker must have to begin with, and what they get
- the steps or a test that show it

## What Is Known Already

[`LIMITS.md`](LIMITS.md) lists what this bundle does not protect against and what its proofs do not cover. If something gets around the guard, the gate or the flip and is not in that list, it is worth a report.

## Fixes

A published release cannot be changed any more. So a fix comes as a new version, and [`UPGRADES.md`](UPGRADES.md) says how to get there. [Verify Bundle Integrity](README.md#1-verify-bundle-integrity) shows whether your copy is the one that was published.
