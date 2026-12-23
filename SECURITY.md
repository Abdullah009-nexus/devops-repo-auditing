# Security

## Reporting a problem

Please report vulnerabilities privately through **Security → Report a vulnerability** on the GitHub repository, not in a public issue. Include the version or commit, the steps to reproduce and the impact. Use harmless samples only; never attach real malware or real credentials.

A missed or false finding is not a vulnerability: open a normal issue with a small example.

## What the tool does with your code

- `scan` and `verify` run entirely on your machine, need no API key and send nothing anywhere. Code in the audited repository is never executed, and no git command that can run a repository's configured programs is used.
- `guard` reads git objects on your machine. Its daily watch talks only to GitHub, through the GitHub CLI's own login, and keeps private copies of your branches as git objects under `~/.devops-audit`.
- `agent.py --repo` sends the parts of the repository it reads to the LLM provider you configure, with detected secrets redacted.
- Used as an assistant skill, your assistant sees the files it reads, under that assistant's own data policy.

Secret redaction and the malware rules are pattern-based. They reduce risk but cannot find everything.
