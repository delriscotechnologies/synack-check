# Security Policy

## Supported Version

Security fixes are applied to the latest version on the `main` branch.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting from the repository's **Security** tab when available. Do not include captures, addresses or other sensitive information in a public issue.

## Security Model

SYN-ACK Check runs as administrator because Pktmon requires it. Each test:

- captures traffic on all network adapters for up to about 9 seconds, truncated to 128 bytes per packet
- opens one TCP connection to the target you enter and sends no payload
- keeps the full capture in a private temporary folder and deletes it after analysis
- saves only the tested connection's packets and the result text to a Desktop folder readable by you and SYSTEM

Saved captures contain addresses and TCP headers. Handle them as network evidence.
