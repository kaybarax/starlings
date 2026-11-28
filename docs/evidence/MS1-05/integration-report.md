# MS1-05 integration evidence

The primary development branch was fast-forwarded to the frozen author range,
preserving both authored commits:

- `e27129f491baaf3344224fea5db63dd3d5861d3f` — structured authority API errors
- `40f66c7aefe2a409a28d3d32a15f7e7e244821d4` — restore bounded nested JSON error details

The integrated source at `40f66c7aefe2a409a28d3d32a15f7e7e244821d4` passed the
author's recorded 66-test focused run, including constructor invariants,
catalogue validation, deep immutability, authority service and durable operation
behavior, schema compatibility, and legacy terminal normalization. The authored
evidence also records a passing real operator-denylist guard (14 tests), Ruff,
and whitespace check. Raw output and numeric statuses are retained with the
authored evidence. No full-suite rerun was part of this integration.

One post-integration real operator-denylist guard, Ruff check, and whitespace
check are recorded alongside this report. These checks validate the resulting
primary tree after adding this report. This is local integration evidence only;
coordinator review and canonical evidence acceptance remain pending.
