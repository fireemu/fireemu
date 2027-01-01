# Security policy

## Report a vulnerability privately

Use [GitHub Security Advisories to submit a private vulnerability report](https://github.com/fireemu/fireemu/security/advisories/new). If private reporting is unavailable, ask a maintainer for a private channel without disclosing the issue. Keep details out of public issues, pull requests and discussions until coordinated disclosure.

Include the affected version, operating system, configuration, exposure required, impact and a minimal reproduction using synthetic data. Remove credentials, personal information and sensitive logs. Review any diagnostic bundle before attaching it.

## Supported versions

Security fixes target the latest stable minor release. Use the newest patch in that release line. Older minor releases and prereleases have no guaranteed backports.

## Local and CI threat model

Fireemu is a local and CI emulator, not a production server. Bind listeners to loopback and run each job in a trusted, isolated environment. Do not expose emulator ports through public interfaces, tunnels or shared CI networks. Other processes on the same host may be able to reach loopback listeners.

Emulated authentication and Security Rules are for testing application behavior. Protect control tokens, snapshots and diagnostic files as sensitive test artifacts. Functions execute project code with the runner's permissions. Use synthetic credentials and data, keep production secrets out of the environment and isolate untrusted projects from developer machines and privileged CI jobs.
