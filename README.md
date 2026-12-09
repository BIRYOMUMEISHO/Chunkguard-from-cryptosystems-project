# ChunkGuard — supplied SEFS source snapshot

This repository preserves the supplied 1,332-line app.py unchanged. Its identity as the exact version used in the manuscript has not been established. The report describes a 1,565-line version with recovery features absent here. Historical raw runs and the original 30-case suite have not been recovered.

## Run
Python 3 with Tkinter and PyCryptodome is required. On Ubuntu install python3-tk if needed.

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## New benchmark
`python benchmarks/run.py` runs five trials per size on synthetic ASCII text in temporary storage, recording individual operation timings, summary statistics and environment information. These are NEW measurements, not the original paper data. This harness does not reproduce the original component profiling or 30-case suite. The original read/write window is not established; this harness uses a 16-byte read and one-byte patch at offset zero.

## Security limitations
Educational prototype only. Keys and metadata are plaintext; direct disk access defeats confidentiality and allows forgery. The API trusts supplied usernames, and text-oriented operations do not guarantee arbitrary binary-file support. Do not use real sensitive files or publish runtime storage, credentials or keys.
