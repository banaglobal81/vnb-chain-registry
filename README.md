# VNB Chain ID Registry

Public registry of chain IDs and chain metadata. Anyone can register a chain by pull request.

- Add one file: `chains/vnb-<chainId>.json` (the only path a PR may touch). Use the canonical format:
  `python3 tools/registry/check.py --print-canonical my-entry.json > chains/vnb-<chainId>.json`.
- Check locally (standard library only): `python3 -B tools/registry/check.py --tree .`
- The merge bot runs the same checks (C-1..C-12) on `main + PR`. Green PRs are merged in order; the first merge for
  an ID wins. Merged entries appear in the next signed release.
- Reading: the signed artifact `https://registry.testnet.vnbchain.com/v1/latest` with its signature
  `https://registry.testnet.vnbchain.com/v1/latest.sig` (staging family, SLH-DSA-SHAKE-128s, context `VNB-CHAINREG-v1`).
  `https://registry.testnet.vnbchain.com/chains.json` is an unsigned aggregate for convenience and is never a trust source.
- This is the **staging** registry of the VNB testnet. Its key is not the production key. Labels are information, not a
  guarantee (a registered chain is not an endorsement).

Releases are tags `r-<UTC date>-<n>` on `main`. The signer accepts only tags reachable from `main`.

