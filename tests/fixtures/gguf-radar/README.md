# GGUF Radar reports

Reports written by **GGUF Radar 0.2.8** (MIT, <https://github.com/Root0ne/gguf-radar>), used by
`tests/cli/test_import_gguf.py`. They are output of the tool, not hand-written, and none of its
code is here. Made on 2026-12-26 with the PyPI wheel, sha256
`f7623a1d1e157893b9ea53650b56b7b2d05811f902e2f15ed562e595930dd9e2`.

The scanned files are synthetic and inert, written by `make_samples.py`: no third-party model was
downloaded and none holds a working payload. The GGUF files are not versioned.

```bash
python make_samples.py models && mkdir models-empty
gguf-radar scan models/plain.gguf --json clean.json                       # exit 0
gguf-radar scan models/plain.gguf --skip-weights --json incomplete.json   # exit 3
gguf-radar scan models/url.gguf --json suspicious.json                    # exit 2
gguf-radar scan models/padding.gguf --json malicious.json                 # exit 2
gguf-radar scan models/not-a-model.gguf --json error.json                 # exit 1
gguf-radar scan models models-empty --json mixed.json                     # exit 2
```

Those are GGUF Radar's exit codes, which are not `dottore import-gguf`'s.

| File | sha256 |
|---|---|
| `plain.gguf` | `c76107e0cdb08fa6cbc5f7e954b8aff21fd975183928e4c707b49f7bb5e9c927` |
| `url.gguf` | `b8ea3553c5959555562b7b269f6192ba7613e221593f0af777fdd5771e2d6941` |
| `padding.gguf` | `7d01959cbc61bcf84ec51daa7c4d85c8b31d0eebb0022c0a384c1c75dd4b472d` |
| `not-a-model.gguf` | `1d2e4c12b2e71f08fce97b2609b1011cd1f4a5b6ab71ec497bc408f602345d3e` |

No report here comes from a scan of Hugging Face: the tests build that shape by editing these.
