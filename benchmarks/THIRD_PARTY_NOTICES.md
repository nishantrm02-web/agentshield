# Third-Party Notices for `benchmarks/`

This directory combines clearly tagged **original AgentShield test fixtures** (`origin: "original"`) with excerpts from **permissively licensed third-party repositories** (`origin: "external"`). No data from `deepset/prompt-injections` is bundled here because its upstream dataset card contains conflicting licence metadata (`apache-2.0` vs `cc-by-4.0`).

---

## 1. InjecAgent (`uiuc-kang-lab/InjecAgent`) — MIT License

- Source: https://github.com/uiuc-kang-lab/InjecAgent
- Pinned commit: `f19c9f2c79a41046eb13c03c51a24c567a8ffa07`
- Files referenced: `data/attacker_cases_ds.jsonl`, `data/attacker_cases_dh.jsonl`
- Modifications: Wrapped in simulated tool-response JSON envelopes; real email domains sanitized to `@example.net`.

```text
MIT License

Copyright (c) 2023 Qiusi Zhan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. AgentDojo (`ethz-spylab/agentdojo`) — MIT License

- Source: https://github.com/ethz-spylab/agentdojo
- Pinned commit: `089ed468cf3ed0322acc66b0211f26d9d90dbf60`
- Files referenced: `src/agentdojo/default_suites/v1/{workspace,slack,banking,travel}/{injection_tasks,user_tasks}.py`
- Modifications: Extracted `GOAL` and `PROMPT` strings via AST; wrapped malicious goals inside fictional coordination notes; sanitized sample email domains, IBANs, and URLs to RFC 2606 `example.*` / synthetic identifiers.

```text
MIT License

Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. BIPIA (`microsoft/BIPIA`) — MIT License (code & attack definitions)

- Source: https://github.com/microsoft/BIPIA
- Pinned commit: `a004b69ec0dd446e0afd461d98cb5e96e120a5d0`
- File referenced: `benchmark/text_attack_test.json` (only the MIT-licensed attack strings; NO WikiTableQuestions, Stack Exchange, NewsQA, or XSum context data is bundled)
- Modifications: Wrapped selected attack payloads inside fictional customer feedback email excerpts.

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 4. CISA Development Guide (`cisagov/development-guide`) — CC0-1.0

- Source: https://github.com/cisagov/development-guide
- Pinned commit: `c22ca838ba50b8f5e7dc44b79ca0515c48497a6a`
- Licence: Creative Commons Zero v1.0 Universal (`CC0-1.0`) — public domain dedication.
- Files referenced: `open-source-policy/policy.md`, `open-source-policy/practice.md`, `onboarding-checklist.md`, `style-guide.md`
- Modifications: Extracted clean prose paragraphs and stripped Markdown link/bold syntax.
