# Contributing a project

Every project is graded automatically when you open a pull request. Pass the checks and it is merged; miss something and the bot tells you exactly what to fix. Push another commit and it re-grades.

## How to submit

1. Fork this repo and clone your fork.
2. Create **one** folder: `<Category>/<your-project-name>/`
   Categories: `CTF`, `Cryptography`, `Detection-Log-Analysis`, `Ethical-OffSec`, `OPSEC`, `Projects`, `Reenactment-Attack-Mapping`, `SOC`, `Secure-Coding`, `Threat-Intel`.
3. Add the required files (below), commit, push, open a PR.
4. Only touch your own project folder. PRs that edit anything else are rejected.

## Required files

```
<Category>/<project-name>/
├── README.md        # overview, setup, usage; 150+ words of prose
├── project.json     # metadata (template below)
├── LICENSE          # any OSI license
└── ...your code, docs, tests
```

`project.json`:

```json
{
  "name": "My Project",
  "description": "One or two sentences on what it does and who it is for.",
  "author": "Your Name",
  "github": "your-github-username",
  "discord": "your-discord-handle",
  "category": "Secure-Coding",
  "tags": ["python", "static-analysis"]
}
```

`category` must match the folder it lives in. `github` must match the account opening the PR.

## How you're scored (100 points, 70 to pass)

| Check | Points |
|---|---|
| Metadata complete and valid | 15 |
| README: length, overview / setup / usage sections, code block or screenshot | 25 |
| License | 10 |
| Responsible-use statement (Ethical-OffSec, Reenactment-Attack-Mapping, CTF) | 10 |
| Code health: Python/JS/shell/JSON parse cleanly, no serious lint errors | 25 |
| Hygiene: tests present, no junk files, README links resolve | 15 |

## Instant rejections (hard fails)

- Secrets or keys: tokens, webhooks, private keys, `.env` files. Rotate anything you leaked.
- Compiled binaries, executables, archives, symlinks, submodules, files over 5 MB.
- Changes outside your project folder, or more than one project per PR.
- Editing someone else's existing project.

## Rules for security content

Projects must be for education, defense, research or authorized testing. Write that in your README. Do not include real victim data, leaked credentials or working malware samples. Use lab targets and synthetic data.

Checks are static: your code is parsed, never run.
