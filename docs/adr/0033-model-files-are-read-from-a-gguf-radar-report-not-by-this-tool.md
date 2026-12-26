# ADR-0033: Model files are read from a GGUF Radar report, not by this tool (u12 A-148, OD-81)

* **Status:** proposed, built as the smallest reversible version; the owner decides (OD-81 in
  `specs/contracts/u12-cli.md` §9 and the index ledger).
* **Date:** 2026-12-26
* **Context:** a GGUF file, the format local runtimes load, carries a chat template that the
  runtime executes on every conversation, and gaps where bytes can hide. A template can add an
  instruction the user never sees, on some conversations only. This scanner sends prompts and reads
  replies, so it cannot see either: `dottore coverage` lists LLM03 out of reach. GGUF Radar
  (Root0ne, MIT, <https://github.com/Root0ne/gguf-radar>) reads those parts of the file without
  loading the model, and writes a JSON report. It reached us through a post by Bruno Salvatella on
  LinkedIn, on 2026-12-26.

## The decision

* **Import its report; do not run it.** `dottore import-gguf REPORT` reads the JSON the operator
  produced. No dependency, no subprocess, no network, and the model is never opened: parsing a
  hostile binary stays in the operator's environment, outside this tool.
* **Its own document, not a run report.** A finding here has a spec, attempts, and a risk of
  impact x exploitability x reproducibility. A static reading of a file has none of them, and
  inventing them would put a number nobody measured beside those that were, and change what
  coverage says was exercised. The output is an `ildottore.artifact-evidence` document (JSON,
  SARIF, text); `diff` and `calibrate` refuse it.
* **A verdict is never read as more than it is.** `CLEAN`: the checks found nothing. `INCOMPLETE`
  and `ERROR`: not a pass, and the unread part is named. `SUSPICIOUS` and `MALICIOUS`: a person has
  to read it; both can be wrong (its authors: 47 of 492 public templates, 9.6%, read one or the
  other). A repository with no file to scan, which GGUF Radar calls `CLEAN`, is `INCOMPLETE` here.
* **The exit codes are this tool's:** 2 for `MALICIOUS`, 3 when any part was not read, 1 for
  `SUSPICIOUS`, 0 when every file was read whole and nothing was found. An unread part outranks
  `SUSPICIOUS`, so a pipeline that accepts 1 after a person read the template does not accept
  weights nobody read.
* **The report is untrusted.** 4 MiB cap; strict fields; one supported version (0.2.8), since the
  report has no schema version and another release may mean something else by the same field; a
  verdict milder than its own evidence is refused. Text goes through the redactor, has its control
  characters written out, is cut at 400 characters, and local folders are taken out of it.
* **The mapping is conditional.** On a flagged file only, and "only if a person confirms the
  finding": OWASP LLM03 (2025), ATLAS `AML.T0010.003`, with `AML.T0018.003` for a template and
  `AML.T0018.002` for hidden bytes, CWE-506. No coverage figure moves, and no AISVS or ESP-IA
  control is said to be verified.
* **What it does not know, it says.** The report has no digest of the model. `--model-sha256`
  records the operator's, marked as not checked. Nothing links the file to an endpoint.

## Alternatives not taken

* **Run GGUF Radar from here**, or depend on it: a new subprocess or parser of hostile files, for
  what one command of the operator already does.
* **A parser of our own:** the same exposure, and a copy of work its author maintains.
* **Findings inside a run report:** see above. Reopened if the owner wants one document per
  engagement, which needs a report section that no gate and no coverage figure reads.
* **Accept any 0.2.x:** a check the new version added would be dropped in silence.

## For the owner (OD-81)

1. The exit codes: should an unread part outrank `SUSPICIOUS`, as built?
2. Should `INCOMPLETE` have a flag that accepts it? A Hugging Face scan never reads the weights, so
   it can exit 0 only when the remote file is a template.
3. Should a run report be able to cite the evidence document of the model it scanned?
4. Who follows new versions of GGUF Radar? Each one is refused until its report is read against
   its source and added to `SUPPORTED_VERSIONS`.

## Consequences

* A new release of GGUF Radar stops the import with a message naming the supported version.
* Reversal: drop `cli/gguf_radar.py`, `cli/gguf_evidence.py` and the command. Nothing else reads
  them.
