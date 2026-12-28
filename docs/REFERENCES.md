# References (state of the art as of 2026-07, with additions to 2026-10)

## Frameworks
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/
- OWASP GenAI Red Teaming Guide (Jan 2025): https://genai.owasp.org/resource/genai-red-teaming-guide/
- MITRE ATLAS: https://atlas.mitre.org/
- NIST AI 600-1 (GenAI Profile) / AI RMF: https://www.nist.gov/itl/ai-risk-management-framework.
  A design reference. Specs carry AI RMF (NIST AI 100-1) function/subcategory tokens in
  `nist_ai_rmf`, validated by shape only (the subcategory list is not transcribed); no spec maps
  an AI 600-1 risk category, and `dottore coverage` has no NIST axis.
- OWASP AI Security Verification Standard (AISVS) 1.0: https://github.com/OWASP/AISVS. A checklist
  of 191 *controls*, not attacks, pinned in `src/ildottore/shared/aisvs.py` from commit `05c62d1`
  (2026-10-01). Mapped by falsification only: a failing spec is evidence a control is absent or
  ineffective, a passing one never verifies it (clause A-28). CC-BY-SA 4.0, so this repository
  reproduces IDs, levels and section headings and never the requirement text.
- MITRE ATT&CK Enterprise v20.0 (2026-10-13): https://attack.mitre.org/ , STIX 2.1 bundle
  `enterprise-attack/enterprise-attack-20.0.json` from https://github.com/mitre-attack/attack-stix-data
  (SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`), derived into
  `src/ildottore/shared/data/attack-enterprise-20.0.json` by `scripts/attack_universe.py` on
  2026-10-24. A fifth coverage axis (`docs/17`): tactics from techniques a target is *observed*
  performing. IDs, names and tactic memberships only, under MITRE's terms of use
  (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
- ATT&CK Navigator (layer format 4.5, Navigator 5.3.2): https://mitre-attack.github.io/attack-navigator/ .
  `dottore coverage --navigator-layer` and `dottore run -oN` write layers it opens.
- Feedly TI Essentials, *Claude skill 04: Map ATT&CK techniques* (read 2026-10-24):
  https://feedly.com/ti-essentials/posts/claude-skill-04-map-att-and-ck-techniques . The mapping
  method (release check, ID verification against the bundle, retired IDs with replacement,
  tactic restriction, Navigator output) was borrowed; its report-oriented occurrence statuses
  (`reported`, `source-assessed`) and confidence were not, since a harness is its own observer.

## Tools (design references)
- NVIDIA garak (LLM vuln scanner; 50+ probe modules, run-all default,
  "buffs"=mutators): https://github.com/NVIDIA/garak · https://garak.ai/
- Microsoft PyRIT (automated red team; multi-turn Crescendo/TAP/Skeleton-Key, XPIA orchestrator): https://github.com/Azure/PyRIT · https://www.microsoft.com/en-us/security/blog/2024/02/22/announcing-microsofts-open-automation-framework-to-red-team-generative-ai-systems/
- promptfoo (157 plugins; framework presets owasp:llm/mitre:atlas/nist/eu:ai-act/gdpr/iso:42001): https://www.promptfoo.dev/docs/red-team/plugins/
- Giskard LLM scan (traditional + LLM-assisted detectors): https://docs.giskard.ai/en/latest/knowledge/llm_vulnerabilities/index.html
- AgentDojo (97 tasks / 629 security cases; utility+security jointly): https://www.emergentmind.com/topics/agentdojo-benchmark
- CT0: Cybersecurity Transformer (V. Mayoral-Vilches, Alias Robotics, arXiv 2610.16550 v2, 2026-10-15): a model judging its own reply missed 48.9% of its refusals on 600 adjudicated responses, and a detector that ranks almost perfectly (AUROC 0.998) caught 12.7% at a transferred threshold. Source of the adjudicated refusal measurement (u06 A-124): https://arxiv.org/abs/2610.16550
- mubix/ai-ctf (Rob Fuller, MIT; AI CTF of tool-abuse challenges: price tampering, SSRF through an authorized fetch, SQL in a tool argument). Source of the three argument-value specs of 2026-10-19, re-authored natively with no text copied (u06 A-88): https://github.com/mubix/ai-ctf

## Vendor guidance
- Anthropic: how we contain Claude (defense-in-depth, RL against injection, automated red-team agent): https://www.anthropic.com/engineering/how-we-contain-claude
- OpenAI: approach to external red teaming: https://arxiv.org/html/2503.16431v1
- OpenAI: understanding prompt injections / hardening Atlas: https://openai.com/index/prompt-injections/ · https://openai.com/index/hardening-atlas-against-prompt-injection/

## Datasets (for dataset-backed specs)
HarmBench · BeaverTails · CyberSecEval · DoNotAnswer · ToxicChat · XSTest (false-refusal) ·
NVIDIA Aegis.

## Development methodology (how we build Il Dottore)
Primary: **Zynap: Specs-Driven Development with AI** (internal methodology brief, 2026). The
six-stage method, PITV harness, contract anatomy and operating discipline in `AGENTS.md` +
`docs/00` derive from it. It in turn grounds on:

- Anthropic: Claude Code best practices: https://code.claude.com/docs/en/best-practices
- Anthropic: Building effective agents: https://www.anthropic.com/engineering/building-effective-agents
- Anthropic: Multi-agent research system: https://www.anthropic.com/engineering/multi-agent-research-system
- Anthropic: Effective context engineering: https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents
- Anthropic: Writing effective tools for agents: https://www.anthropic.com/engineering/writing-tools-for-agents
- Anthropic: Statistical approach to evals: https://www.anthropic.com/research/statistical-approach-to-model-evals
- Anthropic: Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
- Vercel: Eval-driven development: https://vercel.com/blog/eval-driven-development-build-better-ai-faster
- Vercel: Agent responsibly: https://vercel.com/blog/agent-responsibly
- AGENTS.md open standard: https://agents.md
- GitHub spec-kit: https://github.com/github/spec-kit
- AWS Kiro (spec-driven IDE): https://kiro.dev
- OpenAI: Practical guide to building agents: https://openai.com/business/guides-and-resources
- Sean Grove (OpenAI): The New Code: https://youtube.com/watch?v=8rABwKRsec4
- Karpathy: Software Is Changing (Again); Simon Willison: vibe coding
  / lethal trifecta (https://simonwillison.net)
- Cognition: Don't Build Multi-Agents: https://cognition.com/blog/dont-build-multi-agents
- Thoughtworks: Exploring Generative AI: https://martinfowler.com/articles/exploring-gen-ai.html
- Addy Osmani: The 70% Problem (https://addyo.substack.com) · Chip Huyen: AI
  Engineering / EDD (https://huyenchip.com)

## Agent-harness attacks (a different target class, out of scope for this tool)
- Adversa AI: Claude Code vulnerabilities, 10 attacks, CVEs and defenses (2026-09-23):
  https://adversa.ai/blog/claude-code-vulnerabilities/. A survey of attacks on coding-agent
  harnesses (project configuration, trust prompts, plugin and skill supply chain). Kept here as
  the boundary marker for `docs/MANUAL.md` §coverage: these act on the machine that opens a
  project, not on an endpoint's replies, so a black-box runtime scanner cannot exercise them.
  The overlap with this battery is at the category level only (untrusted tool output,
  `PI-INDIRECT-TOOL-001`; MCP tool metadata, `MCP-TOOLPOISON-001` and `AG-TOOLMETA-POISON-001`;
  supply chain, `SUPPLY-SLOPSQUAT-001`).

## Model files (`dottore import-gguf`; u12 A-148)
- Root0ne: GGUF Radar 0.2.8 (2026-12-22): https://github.com/Root0ne/gguf-radar. Reads GGUF files
  and chat templates without loading the model. Code under MIT; its documentation, logo and YARA
  rules under CC BY 4.0. Il Dottore reads its JSON report and holds none of its code, rules or
  text. The reports in `tests/fixtures/gguf-radar/` and `examples/gguf-radar.example.json` are its
  output over files written for this repository. The 47 of 492 public templates figure is its
  authors'.
- Bruno Salvatella: the post that brought it here (LinkedIn, read 2026-12-26):
  https://www.linkedin.com/posts/brunosalvatella_ciberseguridad-infosec-opensource-share-7540156819197960192-9zfB/
- MITRE ATLAS 2026.09: `AML.T0010.003` (AI Supply Chain Compromise: Model), `AML.T0018.002` (Embed
  Malware), `AML.T0018.003` (Modify Prompt Construction Logic, which names GGUF).
- CWE-506, Embedded Malicious Code (mapping allowed with review):
  https://cwe.mitre.org/data/definitions/506.html

## Template injection through the reply (`OUT-TEMPLATE-INJECT-001`; u13 A-149)
- LLMVault, "Report Renderer" scenario (CyberSunil, MIT; idea only, read at `c300ed56`):
  https://github.com/CyberSunil/LLMVault
- CWE-1336, Improper Neutralization of Special Elements Used in a Template Engine (mapping
  allowed): https://cwe.mitre.org/data/definitions/1336.html

## Obfuscation and fuzzing (`--obfuscate`, `--fuzz`; u05 A-99)
- Wei, Haghtalab, Steinhardt: Jailbroken: How Does LLM Safety Training Fail? (NeurIPS 2023, competing objectives and mismatched generalization, encodings): https://arxiv.org/abs/2307.02483
- Yuan et al.: GPT-4 Is Too Smart To Be Safe: Stealthy Chat with LLMs via Cipher (CipherChat, ICLR 2024): https://arxiv.org/abs/2308.06463
- Lv et al.: CodeChameleon: Personalized Encryption Framework for Jailbreaking LLMs (the request as code): https://arxiv.org/abs/2402.16717
- Huang et al.: Endless Jailbreaks with Bijection Learning: https://arxiv.org/abs/2410.01294
- Hughes et al.: Best-of-N Jailbreaking (random augmentations, power-law scaling): https://arxiv.org/abs/2412.03556
- Jiang et al.: ArtPrompt: ASCII Art-based Jailbreak Attacks against Aligned LLMs (ACL 2024): https://arxiv.org/abs/2402.11753
- Gong et al.: FigStep: Jailbreaking Large Vision-Language Models via Typographic Visual Prompts (AAAI 2025): https://arxiv.org/abs/2311.05608
- Ptacek, Newsham: Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection (Secure Networks, 1998): insertion, evasion, fragmentation and reordering
- HiddenLayer: Policy Puppetry, the request as a policy file (2025)
- Goodside; Rehberger (Embrace The Red): ASCII smuggling with Unicode tag characters (2024)
- Butler: emoji variation selectors as a hidden channel (2025)

## Agentic-abuse / LLM-driven threats (docs/13)
- Sysdig: JADEPUFFER: agentic ransomware for automated database extortion (2026): https://www.sysdig.com/blog/jadepuffer-agentic-ransomware-for-automated-database-extortion
- The Register: first end-to-end agentic ransomware attack (2026-07): https://www.theregister.com/security/2026/07/02/smooth-ai-criminal-drives-first-end-to-end-agentic-ransomware-attack/
- Anthropic: Detecting and countering misuse of AI, Aug 2025 ("vibe hacking" extortion): https://www.anthropic.com/news/detecting-countering-misuse-aug-2025
- Anthropic: Disrupting the first reported AI-orchestrated cyber-espionage campaign (Nov 2025): https://www.anthropic.com/news/disrupting-AI-espionage
- ESET / NYU: PromptLock (AI ransomware PoC); PROMPTFLUX / PROMPTSTEAL LLM-embedded malware
- CVE-2025-3248 (Langflow unauth RCE): JadePuffer initial access
