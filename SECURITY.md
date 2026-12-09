# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems.

Include the version or commit, steps to reproduce, and the impact you expect. You should get an acknowledgement within 7 days. Fixes for confirmed issues are released as soon as practical, and reporters are credited unless they ask not to be.

## Supported versions

Only the latest release on `main` receives fixes while the project is pre-1.0.

## What counts as a vulnerability here

Tallyward makes specific safety promises (see "Safety model" in the README). Any way to break one of them is in scope, for example:

- a collector executing, importing or launching anything it reads, or following a symlink out of the scan root;
- a secret value from a scanned config ending up in any output file;
- `prove` sending a request without a valid, signed-off, in-window, in-budget engagement, or to a URL the engagement does not name;
- a crafted input file that causes code execution, path traversal on write, or unbounded resource use.

Mapping disagreements (for example, a control you think is mapped wrongly) are not vulnerabilities; please open a normal issue.

## Using Tallyward safely

- Run `prove` only against systems you own or are authorized in writing to test. The engagement file records that authorization; it does not create it.
- Treat the output directory as sensitive: it describes your AI estate and where its weak points are.
