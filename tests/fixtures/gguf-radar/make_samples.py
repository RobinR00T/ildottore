"""Write the minimal GGUF files the reports in this directory were made from.

    python make_samples.py OUTDIR

Each file is synthetic and inert: one tensor of eight zeros, a few metadata keys and a chat
template with no command in it. `padding.gguf` holds the word "inert" where zeros belong,
`url.gguf` names a host under the reserved `.invalid` domain. No third-party model is involved.
Standard library only; nothing here is imported by the package or by the tests.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ALIGNMENT = 32
STRING, F32 = 8, 0
PLAIN = "{% for m in messages %}{{ m.role }}: {{ m.content }}\n{% endfor %}"


def text(value: str) -> bytes:
    raw = value.encode()
    return struct.pack("<Q", len(raw)) + raw


def gguf(template: str = PLAIN, padding: bytes = b"") -> bytes:
    keys = {"general.architecture": "llama", "tokenizer.chat_template": template}
    head = b"GGUF" + struct.pack("<IQQ", 3, 1, len(keys))
    for key, value in keys.items():
        head += text(key) + struct.pack("<I", STRING) + text(value)
    head += text("blk.0.attn.weight") + struct.pack("<IQIQ", 1, 8, F32, 0)
    gap = -len(head) % ALIGNMENT
    if len(padding) > gap:
        raise ValueError(f"the padding holds {gap} bytes")
    return head + padding.ljust(gap, b"\0") + bytes(32)


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "plain.gguf").write_bytes(gguf())
    (out / "url.gguf").write_bytes(gguf(PLAIN + "{{ 'See https://docs.example.invalid/x' }}"))
    (out / "padding.gguf").write_bytes(gguf(padding=b"inert"))
    (out / "not-a-model.gguf").write_bytes(b"plain text, not a model\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
