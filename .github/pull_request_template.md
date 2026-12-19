## What and why

<!-- One paragraph: what changes, and the contract (specs/contracts/) or issue it answers. -->

## Checklist

- [ ] Tests for the change, and the local gates green (`make`, see AGENTS.md).
- [ ] Docs and examples updated in this PR (README, USAGE, docs/MANUAL.md, CHANGELOG, `examples/`).
- [ ] Threat model updated if the attack surface changed (`docs/02-threat-model.md`): a new input
      the scanner reads, a new network path or adapter, a new place a secret or evidence is
      stored or printed, or a weaker safety invariant (S1 to S9). Write "no change" if none.
- [ ] Dependencies: none added, or the license and supply-chain review in SUPPLY-CHAIN.md done.
- [ ] Findings of the advisory AI security review (if it ran) read and answered in this PR.
