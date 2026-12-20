# Case 001: Baseline admin activity on ubuntu-target

**Date:** 20 Dec 2026 · **Analyst:** Aneetta · **Verdict:** Benign (authorised test activity)

## 1. Summary

On 20 Dec 2026 I performed four routine administrator actions on ubuntu-target to see how Wazuh detects everyday system activity: a failed sudo password, creating a user, deleting that user, and installing a package. Wazuh raised a burst of alerts mapped to MITRE ATT&CK tactics including Privilege Escalation, Persistence, Credential Access and Impact, all at informational to medium severity. All activity was confirmed as authorised by matching alert timestamps to my own action log. The review found one detection false positive and one configuration issue (an orphaned home directory) that lowered the server's CIS benchmark score. Fixing it produced a third alert spike, a reminder that remediation is visible to the SIEM too.

## 2. Environment

- **SIEM:** Wazuh 5.0.0 (all-in-one) on wazuh-server, 192.168.64.8
- **Endpoint:** ubuntu-target, 192.168.64.9, Ubuntu 24.04.5 LTS (ARM64), Wazuh agent ID 001
- **Platform:** UTM virtual machines on an Apple M4 Mac, isolated shared network
- **Time zone:** server logs are in UTC. Local time (Adelaide) is UTC+10:30.

## 3. Actions performed

| Time (local) | Time (UTC) | Action | Command |
|---|---|---|---|
| ~12:11 | ~01:41 | Failed sudo password (one wrong attempt) | `sudo ls` |
| 12:17 | 01:47 | Created user `labtest` | `sudo adduser labtest` |
| 12:18–12:22 | 01:48–01:52 | Deleted user `labtest` | `sudo deluser labtest` |
| 12:18–12:22 | 01:48–01:52  | Installed package `tree` | `sudo apt install -y tree` |
| ~12:30 | ~02:00 | Remediation: removed orphaned folder, restarted agent | `sudo rm -r /home/labtest`, `sudo systemctl restart wazuh-agent` |

The 12:17 time is confirmed by the creation timestamp of `/home/labtest` (01:47 UTC). The other times come from the alert spikes in the findings graph.

## 4. What Wazuh detected

![Findings graph showing alert spikes at 12:11, 12:17 and 12:30](screenshots/findings-spike.png)

The findings graph shows three spikes, each matching an entry in the action log:

| Time (local) | Alerts per minute | Cause |
|---|---|---|
| ~12:11 | ~13 | Failed sudo password and first sudo commands |
| ~12:17 | ~12 | Creating user `labtest` |
| 12:18–12:22 | 1–3 | Deleting `labtest` and installing `tree` (smaller bursts) |
| ~12:30 | ~10 | Remediation: removing the orphaned folder and restarting the agent |
| 12:33–12:50 | 1–3 | Background activity, including the configuration rescan after the agent restart |

One command produced several alerts, because each underlying system change (user, group, home folder, password) writes its own log entry. Between and after the spikes, the endpoint produced a steady 1–3 events per minute. This is its normal baseline, and the spikes stand out as clear departures from it.

| Action | MITRE technique(s) | Tactic(s) | 
|---|---|---|
| Failed sudo password | Brute Force; Valid Accounts | Credential Access | 
| Successful sudo commands | Abuse Elevation Control Mechanism; Valid Accounts | Privilege Escalation | 
| `adduser labtest` | Create Account; Account Manipulation; Modify Authentication Process | Persistence | 
| `deluser labtest` | Account Access Removal | Impact | 
| `apt install tree` | Service Stop; Create or Modify System Process; Command and Scripting Interpreter | Impact; Persistence; Execution | 
![MITRE ATT&CK technique and tactic breakdown](screenshots/mitre-techniques.png)

**Tactic totals (last hour):** Privilege Escalation 26, Persistence 24, Impact 19, Credential Access 14, Stealth 8.

**PCI DSS mapping:** 10.2.1.5 (8), 10.2.1.4 (5), 2.2.2 (4), 8.3.5 (4), 8.3.6 (4).

## 5. Analysis

**Admin vs attacker.** Every action I performed matches a known attacker technique. Creating an account is a common way for attackers to keep access (Persistence), and deleting an account soon after can look like covering tracks or locking out administrators. Wazuh cannot see intent, only actions, so it correctly flagged all of them. The verdict depends on context: every alert timestamp matches an entry in my own action log, all actions came from my own user account, and they happened inside an agreed test window. That makes this a **benign true positive**: real detections of activity that turned out to be authorised.

**How I worked out the Impact alerts.** The overview only showed a tactic count (Impact: 19), so my first explanation was a hypothesis. I then opened the MITRE ATT&CK detail view, which listed the techniques behind it: **Service Stop** and **Account Access Removal**. Both belong to the Impact tactic in MITRE ATT&CK. I matched Account Access Removal to `deluser`, and Service Stop to services restarting during the package install. This confirmed the hypothesis with evidence instead of assumption.

**Severity.** All alerts were informational, low or medium; none were high or critical. This is appropriate. A single failed password, creating a user and installing a package are normal administrative events on their own, not emergencies. A real SOC receives large volumes of low-severity alerts, and the analyst's job is to recognise which ones need escalation.

**Stealth (8).** These alerts were not yet attributed to a specific action. To review in a follow-up.

**Compliance.** PCI DSS requires organisations that handle card payments to log failed access attempts (10.2.1.4) and changes to accounts and credentials, such as creating accounts and using elevated privileges (10.2.1.5). The alerts above show that this logging works on ubuntu-target: an auditor could trace who created and deleted `labtest`, and when.

## 6. Findings and recommendations

1. **False positive: single failed sudo labelled "Brute Force".**
   Brute force means many repeated guesses, but one mistyped password triggered the technique label.
   *Recommendation:* tune the rule so Brute Force requires several failures from the same user or source within a short time window.

2. **Orphaned home directory after deleting a user.**
   `sudo deluser labtest` removed the account but left `/home/labtest`, still owned by UID 1001, which no longer belonged to any user. If a new user were later assigned UID 1001, they would inherit these files. The CIS Ubuntu 24.04 benchmark score dropped from **50.6% (120 passed / 117 failed)** to **47.7% (113 passed / 124 failed)**.
   ```
   $ ls -l /home
   drwxr-x--- 4 aneetta aneetta 4096 Dec 16 11:41 aneetta
   drwxr-x--- 2    1001    1001 4096 Dec 20 01:47 labtest
   ```
   The owner of `labtest` shows only as the number 1001, because no user with that ID exists any more.

   | Before (50.6%) | After deleting the user (47.7%) |
   |---|---|
   | ![CIS score before](screenshots/cis-score-before.png) | ![CIS score after](screenshots/cis-score-after.png) |

   *Fix:* removed the folder with `sudo rm -r /home/labtest`.
   *Recommendation:* use `sudo deluser --remove-home <user>` as part of the offboarding process.

3. **Remediation also triggered alerts.**
   Removing the folder and restarting the Wazuh agent produced the third spike at ~12:30. Restarting or stopping a security agent is a common first step for attackers who want to work unseen, so this is exactly the kind of event a SOC should notice.
   *Recommendation:* announce and log planned maintenance on monitored machines (for example, a change ticket), so analysts can match agent restarts to approved work. Treat any unannounced agent restart as worth investigating.

4. **Time zone mismatch between logs and local time.**
   Server logs are in UTC while my notes used Adelaide time (UTC+10:30), so times had to be converted before they matched.
   *Recommendation:* record all investigation times in UTC, as SOC teams do, so events from different systems line up.

## 7. Lessons learned

- Normal administration and attacker behaviour look the same to a SIEM. Context (who, when, and whether it was expected) is what turns an alert into a verdict.
- A summary view is a starting point, not an answer. Checking the detailed technique view corrected my first guess about the Impact alerts.
- Deleting a user cleanly matters: leftover files are a real security and compliance issue, and the configuration assessment caught it.
- Remediation generates alerts too. Restarting a security agent looks like an attacker disabling defences, so even fixes should be logged and announced.
- Every machine has a background baseline of events. Attacks and changes show up as departures from that baseline.
- Trust log timestamps over memory, and always note the time zone.

## Evidence

- `screenshots/findings-spike.png`: findings graph with the three alert spikes (12:00–12:55)
- `screenshots/mitre-techniques.png`: MITRE ATT&CK technique breakdown
- `screenshots/cis-score-before.png`: CIS score 50.6% (16 Dec 2026)
- `screenshots/cis-score-after.png`: CIS score 47.7% after deleting the user (20 Dec 2026)
- `ls -l /home` output: included as text in Finding 2
