# MiniDrifter

**MiniDrifter** is the first hybrid framework for detecting **RR-Drift**
(resource-reference drift) propagation threats in mini-programs.

It consists of:

1. a **static drift-oriented taint analyzer** — RCR → RPGraph → risky RR-Drift chains  
2. a **dynamic perturbation validator** (+ adaptive execution repair)

## Install

```bash
cd MiniCrest   # project folder (rename to MiniDrifter when unlocked)
pip install -e .
```

## Analyze

```bash
python -m minidrifter.cli analyze \
  --input /path/to/unpacked-miniapp \
  --output /path/to/OUTPUT \
  --platform wechat
```

Rebuild RPGraph / RR-Drift chains on an existing pack:

```bash
python -m minidrifter.cli paper-static -i /path/to/OUTPUT
```

## Paper artifacts under `OUTPUT/`

```text
request_facts.json
rcr_pack.json                      # RCR
rpgraph.json                       # RPGraph = (N, E)
rrdrift_propagation_chains.json    # candidate source→sink chains
workflows.json                     # alias of chains
drift_plans.json                   # perturbation plans for dynamic validation
```

See [PAPER_ALIGNMENT.md](PAPER_ALIGNMENT.md).
