<h1 align="center">SYN-ACK Check</h1>

<p align="center">
  TCP handshake checker for network troubleshooting.
</p>

---

A Windows PowerShell GUI that tests one outbound IPv4 TCP connection and shows, from captured packets, whether the SYN, SYN-ACK and ACK actually happened.

> Use SYN-ACK Check only on systems and networks you own or are authorized to test.

## Install

Requires Windows 10 or 11 with Pktmon and Windows PowerShell 5.1. Open Windows PowerShell as administrator:

```powershell
git clone https://github.com/delriscotechnologies/synack-check.git
cd synack-check
.\synack-check.ps1
```

If your execution policy blocks the script, follow your organization's policy, or run `Unblock-File .\synack-check.ps1` for a copy you trust.

## What it does

1. Starts a short Pktmon capture on the network adapters.
2. Opens one TCP connection to the target from the routed local address, with an 8-second timeout.
3. Matches SYN, SYN-ACK and ACK for that exact connection by address, port, sequence and acknowledgment numbers.
4. Shows the verdict and the matched packets, and saves `flow.pcapng` (only that connection) and `result.txt` in a new `synack-check-<timestamp>` folder on your Desktop.

The full capture is written to a temporary folder and deleted after analysis.

## Output

Screenshots from the native Windows 11 validation.

**Ready.** Enter the destination IPv4 address and TCP port.

![GUI ready for a TCP handshake test](assets/gui-ready.png)

**Capturing.** The test runs in the background; **Run test** remains disabled until it finishes.

![GUI while capturing and testing](assets/gui-capturing.png)

**Completed.** Handshake reports the verdict. SYN, SYN-ACK and ACK show matched steps as True or False; False means the capture did not confirm that step.

![GUI showing a confirmed SYN, SYN-ACK and ACK flow](assets/gui-result.png)

## Scope and limits

- IPv4 targets and one TCP connection per test. Loopback, multicast and this computer's own routed address are rejected.
- The capture shows only what this computer's network adapters saw. A missing SYN-ACK does not say where it was dropped.
- Pktmon is a system-wide tool: the test fails if another Pktmon capture is running, and existing Pktmon filters apply.
- Analysis stops above 64 MB of capture or 512 packets on the tested connection. Only Ethernet captures are analyzed.

See [SECURITY.md](SECURITY.md) for security notes.

## License

SYN-ACK Check is released under the [MIT License](LICENSE).
