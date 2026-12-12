# Risk-assessment intake export

`apd-gauntlet export-risk-intake <run-dir>` condenses a finished run into one
JSON file, `risk-intake.json`, for a risk-assessment tool to import as the
starting point of a risk register.

```bash
apd-gauntlet export-risk-intake reviews/apd-20260601-claim-event-bus
apd-gauntlet export-risk-intake reviews/apd-20260601-claim-event-bus --out /tmp/intake.json
```

The run must have completed synthesis: the command needs
`40-synthesis/deduped-findings.yaml`. Every other input is optional and an
absent one gives an empty section.

## Written with every report

`apd-gauntlet build-report <run-dir>` writes the same file to
`<run-dir>/risk-intake.json` after the report builds, so a finished run already
holds it. You need `export-risk-intake` only for a run made before this
behavior existed, or to write the file somewhere else.

- Rebuilding the report replaces `risk-intake.json`, including a copy edited by
  hand.
- Both commands write the intake to a new file and rename it over the target.
  Whatever is at the target, including a link to a file elsewhere, is replaced
  and never written through.
- If the export fails, the report still succeeds and `build-report` prints
  `warning: risk-intake.json not written: <reason>`. It leaves no intake in the
  run folder, so a risk tool cannot pick up one from an earlier build.
- `build-report --no-risk-intake` skips the file.
- `build-report --out <dir>` does not write the intake, wherever `<dir>` is. It
  prints the `export-risk-intake` command to run if you want the file.

## What the file is, and is not

The file states what the review found. It carries no likelihood, loss estimate
or risk rating. Those are the assessor's judgement and belong in the risk tool,
with their own evidence. A consumer should treat every imported item as a
draft that a person confirms.

The file is built only from the run directory and has no timestamp, so the
same run always gives the same bytes.

## Contents (`apd-gauntlet-risk-intake/1`)

| Section | Source | Fields |
| --- | --- | --- |
| `run` | `.apd-run.yaml` | `run_id`, `domains`, `framework_version` |
| `generated_by` | the installed package | `tool`, `version` |
| `boundaries` | `00-context/asset-inventory.yaml` | `boundary_id`, `name`, and for each crossed asset its `asset_id`, `name`, `asset_type`, `data_classifications` |
| `findings` | `40-synthesis/deduped-findings.yaml`, then `40-synthesis/attack-path.findings.yaml`, then `40-threat-model/threat-model.findings.yaml` | `id`, `origin`, `agent`, `apd_tier`, `apd_goal`, `disposition`, `severity`, `confidence`, `title`, `summary`, `evidence`, `framework_ids`, `recommendation` (`posture`, `summary`), `trust_boundaries`, `merged_from` |
| `capabilities` | `40-synthesis/deduped-capabilities.yaml` | `id`, `agent`, `apd_goal`, `title`, `description`, `maturity`, `scope`, `caveats`, `evidence`, `nist_800_53r5` |
| `attack_paths` | `40-synthesis/attack-paths.yaml` | `total`, `by_feasibility` (`high`, `medium`, `low`) |

`origin` is `specialist`, `attack_path` or `threat_model`. Findings keep the
order of their source file.

`framework_ids` always has the same keys, each a list: `nist_800_53r5`,
`mitre_attack`, `cwe`, `owasp_top10`, `owasp_api_top10`, `owasp_llm_top10`,
`atlas`, `masvs`, `maswe`.

- `mitre_attack` lists identifiers only. A sub-technique replaces its parent
  technique.
- `owasp_llm_top10` entries are `{id, name}`. The run records bare `LLMnn` ids
  and their meaning changes between OWASP editions, so the name of the category
  in the packaged edition travels with the id. Match on the name when the
  consumer uses a different edition.

## Placing findings on boundaries

A finding may name the trust boundaries it sits on in the optional
`trust_boundaries` field (`boundary_id` values from the asset inventory). The
export copies the field. When a finding does not carry it the list is empty and
the consumer has to place the finding by hand. `apd-gauntlet validate` rejects
a boundary id the inventory does not contain.

Two agents fill the field. Each specialist sets it when its evidence puts the
concern on a listed crossing (the evidence-discipline skill, "Placing a finding
on trust boundaries"). When findings merge, the merged finding carries the union
of its sources' boundaries, plus any listed boundary the cluster adjudicator adds
(`added_trust_boundaries` in `cluster-decisions.yaml`). Neither guesses: a
finding the evidence does not place stays unplaced.

## Mapping guidance for consumers

These are suggestions, not part of the contract.

- A `gap` or `risk` finding is a candidate risk scenario. `uncertainty` and
  `blocked` findings are open questions to resolve before assessment.
- `severity` follows the active domain packs' consequence rubrics, so it can
  seed an impact band. It says nothing about how often the event happens.
- A capability is a candidate control. `maturity: designed` means it exists on
  paper only; treat it as an assumption until it is implemented and tested.
- `evidence` entries point at the reviewed artifacts. They show what the
  design says, not that a control works in operation.
