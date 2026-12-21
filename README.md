# SentinelLog v2.0

**Windows event monitoring · Mini SIEM · SOC investigation lab**

[Download v2.0](https://github.com/RahulRS328/SentinelLog/archive/refs/tags/v2.0.0.zip) · [Sample logs](sample.jsonl) · [Investigation report](examples/incident-report.json) · [Detection rules](#detection-logic)

Review recent Windows events, inspect alert evidence and compare historical Defender changes with the latest protection status. A separate offline lab lets you practice with fictional logins and firewall events.

![SentinelLog offline lab showing the critical login and its supporting evidence](dashboard.png)

## Try an investigation in one minute

Open `index.html` in a browser, choose **Import JSONL**, and select [sample.jsonl](sample.jsonl). Search for `192.0.2.45` and compare the two related alerts. The [five-alert report](examples/incident-report.json) includes the source line numbers so you can verify each finding.

| Demo events | Critical | High | Medium | Rejected |
| ---: | ---: | ---: | ---: | ---: |
| 203 | 1 | 3 | 1 | 0 |

All example events, the report and the screenshot use the same synthetic fixture. The example report includes only alert evidence. **Export JSON** in the dashboard also includes every accepted event.

## How the data flows

```mermaid
flowchart LR
    A[Windows event logs] --> B[PowerShell collector]
    B -->|Local session| C[Windows rules]
    C -->|Eligible network events| D[Correlation engine]
    E[Synthetic or imported JSONL] --> D
    C --> F[Dashboard]
    D --> F
    F -->|Manual export| G[Local JSON report]
```

## Monitor this PC

1. On Windows, extract the project and double-click **Start SentinelLog.cmd**. Alternatively, run `powershell.exe -NoProfile -File .\Monitor.ps1` in the VS Code terminal. Use a normal account. Keep the console open.
2. The launcher opens a private localhost session. Check the channel cards and the UTC refresh time. If the browser closes, reuse the private link in the console while the collector runs. Keep the link private.
3. Scroll to **Event explorer**. Choose a channel or search for a provider or event ID. Select a timestamp to see the exact fields. Use the channel and record number to look up the full entry in Windows Event Viewer.
4. **Pause** freezes this tab. **Resume** refreshes the snapshot. **Load demo** switches to synthetic logs. **Live monitor** returns to Windows. Close the launcher console or press Ctrl+C to shut down the local listener.

The live view polls after each five-second interval while open and caches Defender status for one minute. Background browser tabs may refresh more slowly. The read-only PowerShell collector looks back 24 hours and returns up to 100 newest matching records per channel. Counts and alerts represent this rolling snapshot. Older events can disappear and brief bursts may be missed. No service or scheduled task is installed.

| Channel | What to review |
| --- | --- |
| System | Service Control Manager 7045 and Kernel-Power 41 flag a service installation or an unexpected restart. Both may have ordinary explanations. |
| Application | Searchable provider, level, timestamp, event ID and record number for investigation. |
| Defender | 1116, 1118 and 5001 flag a detection, remediation failure or protection shutdown. Compare the event timestamp with the **Defender now** card. |
| Security | 1102, 4720 and 4740 flag audit log clearing, account creation and lockout. Eligible 4624, 4625 and inbound 5157 records feed the four correlation rules below. |

**Access denied** means the session cannot read that channel. **Quiet** means the query returned no matches. **Latest 100** indicates a truncated window. Windows audit settings determine which events exist. The launcher leaves permissions and audit settings unchanged. If Security is unavailable, live login and firewall rules have no input. Local logons without a usable source address and native IPv6 addresses stay outside the IPv4 correlation engine. A blank queue cannot establish that the device is safe.

### Local data handling

The dashboard requests selected fields from a session-protected localhost endpoint. It omits raw message bodies and command lines. Security events can contain account names, source addresses and ports. Keep exports, private links and real screenshots out of Git. Never replace the tracked sample files with personal data.

For troubleshooting, run `powershell.exe -NoProfile -File .\Monitor.ps1 -Check` to print channel health and total record count. If port 18767 is occupied, use `-Port 18769` when launching the monitor.

## Run the offline lab

1. Download and extract the repository or clone it. Open the folder in VS Code.
2. Open `index.html` in Edge or Chrome, or press **F5** in VS Code with the included Edge launch configuration. The demo runs offline without a build step.
3. Confirm **203 events, 5 alerts, 1 critical, 0 rejected**. Filter by **Critical**, then search for `alex`.
4. Select **Export JSON** for the full analysis, including all accepted events, rejected line numbers and alert evidence. Filters affect only the display.
5. Select **Import JSONL** and choose [sample.jsonl](sample.jsonl) to reproduce the demo from the raw file.

## Investigation brief · VPN access

On 15 June 2026 at 09:47:20 UTC, `vpn-01` recorded the first of five failed logins for `alex` from `192.0.2.45`. The fifth failure at 09:47:56 triggered SL01. A successful login 24 seconds later triggered SL03. Search for the source address to see both alerts.

| Evidence | Source lines | Interpretation |
| --- | --- | --- |
| Five failures | 161, 162, 163, 165, 166 | Repeated attempts against one account |
| Successful authentication | 169 | The same source gained access within the correlation window |

**Disposition — needs investigation.** A user retrying a forgotten password could produce the same sequence. Check MFA results, device identity, the account owner's explanation and subsequent session activity. The sample lacks those records, so the evidence alone cannot confirm compromise.

## Detection logic

Every rule groups events by source IPv4 address and destination host. SL01 and SL03 also require the same account. Windows include the exact boundary.

| Rule | Severity | Trigger | Demo alerts |
| --- | --- | --- | ---: |
| SL01 | High | 5 failures in 5 minutes | 2 |
| SL02 | High | Failures for 4 distinct accounts in 2 minutes | 1 |
| SL03 | Critical | Success after at least 5 failures in 10 minutes since the previous success | 1 |
| SL04 | Medium | Denials on 8 distinct destination ports in 60 seconds | 1 |

The engine sorts by event time, retaining file order for ties. SL01, SL02 and SL04 alert when a count crosses its threshold and rearm when it drops below. SL03 clears its history after each matching success. Duplicate lines count as separate events. Shared gateways, stale credentials and scheduled monitoring can produce false positives.

## Import format

Use UTF-8 JSON Lines up to 2,000,000 bytes. Each nonblank line holds one object. Use UTC timestamps with whole seconds, a host name containing letters, digits, dots, underscores or hyphens, and a source IPv4 address. Authentication events require a user string. Denials require an integer port from 1 to 65535.

```jsonl
{"time":"2026-06-15T09:47:20Z","host":"vpn-01","src":"192.0.2.45","type":"failure","user":"alex"}
{"time":"2026-06-15T09:48:20Z","host":"vpn-01","src":"192.0.2.45","type":"success","user":"alex"}
{"time":"2026-06-15T09:49:00Z","host":"edge-01","src":"192.0.2.82","type":"deny","port":8000}
```

Invalid lines are skipped and reported by line number. The chart shows nonempty five-minute intervals. Imports replace the current in-memory analysis. The bundled data is fictional. Keep real logs and exported reports outside the repository.

## Development

Node.js 22+ is needed only for development. No npm packages are required.

```sh
node --test
node generate.js
git diff --exit-code -- demo.js sample.jsonl examples/incident-report.json
```

- [engine.js](engine.js) validates input and evaluates sliding windows. The rule table defines thresholds in seconds and event counts.
- [app.js](app.js) renders the queue, chart and evidence using browser DOM APIs.
- [generate.js](generate.js) rebuilds the raw fixture and its offline browser copy.
- [engine.test.js](engine.test.js) covers expected evidence, time boundaries, grouping, suppression, resets and invalid input.
- [windows.js](windows.js) maps Windows events to alerts. [Windows tests](windows.test.js) exercise the mapping with simulated records.
- The [optional GitHub Actions template](examples/detection-tests.yml) runs the tests and checks the generated evidence. To enable it in a fork, copy it to `.github/workflows/test.yml`.

## Scope

This single-device project provides near-real-time review and offline analysis. It does not capture packets, store long-term records, block traffic or replace endpoint protection. Raw EVTX and vendor-specific files require conversion for manual JSONL import.
