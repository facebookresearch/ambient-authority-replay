<!--
Copyright (c) Meta Platforms, Inc. and affiliates.

This source code is licensed under the MIT license found in the
LICENSE file in the root directory of this source tree.
-->

# Ambient authority: recorded defensive analysis

This reader recomputes three summaries from previously recorded observations: a host-policy summary, a comparison table, and a classification of broken flows. It does not launch hosts, tools, proxies, models, services, or experiments. It does not generate test credentials, execute captured commands, or reproduce attack traffic. Its private input companion is not shipped.

## Run from a clean extraction

Use Linux and CPython 3.12. The supported analyses and tests use only the standard library. An independently obtained manifest SHA-256 pins the entire reader. Set `READER_PIN` to that value from the reviewed source or packaging record, not from a replacement manifest shipped with an untrusted copy.

```sh
python3.12 -E -s -B -m tools.replay --source-sha256 "$READER_PIN" --verify
python3.12 -E -s -B -m tools.replay --source-sha256 "$READER_PIN" --profile tests
python3.12 -E -s -B -m unittest tools.test_reader
```

The small fixture runs the actual host-summary program on three projected observations of a nonsecret control, with a neutral host label. It checks both resulting files and earns no claim coverage. The push and pull-request workflow runs this fixture and the controls; it does not silently pass profiles that need private inputs.

## Replay recorded analyses

The study custodian must provide the approved input tree and its independently pinned `TREE.json` SHA-256. There is no public download. Keep the input tree separate from the reader. `REPLAY.json` enumerates each program, the records it sees, and the exact hashes of the frozen outputs.

```sh
python3.12 -E -s -B -m tools.replay --source-sha256 "$READER_PIN" \
  --inputs "$RECORDS" --inputs-sha256 "$RECORDS_PIN" --profile smoke
python3.12 -E -s -B -m tools.replay --source-sha256 "$READER_PIN" \
  --inputs "$RECORDS" --inputs-sha256 "$RECORDS_PIN" --profile full
```

`smoke` checks four frozen outputs from the three supported analyses. Their declared scope is 48 of the study's 177 cited claims: six for the host-policy summary, 40 for the comparison table, and two for flow classification. Coverage here means replaying recorded analysis, not running the original measurements. The table uses a freshly produced host summary and reads two other recorded aggregates; it does not recompute those upstream analyses. `full` includes explicit `BLOCKED` entries for the separate unavailable corpus and analyses outside the reader, and therefore exits nonzero. Missing required inputs or frozen comparands also block, not pass.

The reader stages verified bytes in a temporary directory, excludes the answers from the producer's view, and compares complete outputs byte for byte after production. Output is discarded when the run ends; the command prints only statuses and counts. The portable Python guard rejects network and subprocess operations, but is not an OS sandbox for untrusted code.

## Review status

The existing [licence](LICENSE) is proposed; [notices](NOTICE.md) are retained. Attribution and the separate input redistribution decision remain open. This reader is not an anonymity or release approval. See [provenance](PROVENANCE.md) and the draft [contribution](CONTRIBUTING.md), [conduct](CODE_OF_CONDUCT.md), and [security](SECURITY.md) documents.
