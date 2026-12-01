# Bandit B102 static contract

This Python 3.9+ tool verifies the source-declared B102 rule in one exact Bandit snapshot. It confirms the rule ID, AST event, qualified call name, severity, confidence and CWE. The checker accepts the pinned Git blob on standard input, verifies its size and SHA-256, and parses it as syntax.

Use an existing local Git checkout containing the reference commit. From the candidate directory, run this command in a shell that preserves bytes in pipelines, such as Git Bash or Windows Command Prompt.

```sh
git -C "/path/to/local/bandit" cat-file blob 92ae8b82fb422a639f0ed8d99e96cea769594e08:bandit/plugins/exec.py | python -B check_b102.py
```

The tool prints one JSON record. A match returns exit code 0 and reports B102, the `Call` event, `exec`, medium severity, high confidence and the command-injection CWE classification. Missing or changed bytes return exit code 2 before parsing. This is a declaration check for one source file. It imports no Bandit package and never executes the input.

## Rights

This repository contains original study code and documentation without an additional grant of reuse rights. Obtain the reference file separately from [PyCQA/Bandit at the pinned commit](https://github.com/PyCQA/bandit/blob/92ae8b82fb422a639f0ed8d99e96cea769594e08/bandit/plugins/exec.py). That file is copyright 2014 Hewlett-Packard Development Company, L.P. and is covered by the [upstream Apache License 2.0](https://github.com/PyCQA/bandit/blob/92ae8b82fb422a639f0ed8d99e96cea769594e08/LICENSE).
