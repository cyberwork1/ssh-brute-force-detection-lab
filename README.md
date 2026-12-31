# ssh-brute-force-detection-lab
SSH brute-force attack simulated with Hydra and detected in Splunk, with an alert and dashboard, in a VirtualBox home lab.
# SSH Brute-Force Detection Lab

# Overview
I simulated an SSH password-guessing attack in a home lab and detected it in Splunk, including the point where the attacker successfully logged in.

# Lab setup
- VirtualBox with a NAT adapter and a host-only network
- Attacker: Kali Linux (192.168.56.102)
- Target: Ubuntu Server 26.04 LTS with OpenSSH (192.168.56.101)
- SIEM: Splunk Enterprise on the Windows host

# Attack simulation
I created a test account with a deliberately weak password and attacked it with Hydra using a 10-password list:

`hydra -l testuser -P passwords.txt -t 4 -f -V ssh://192.168.56.101`

I ran it three times: once with a mistyped username, once when the account password did not match the list, and once successfully.

![Hydra success](screenshots/01-hydra-success.png)
![Login events](screenshots/02-log-events.png)

## Detection
I uploaded `/var/log/auth.log` to Splunk. This search flags more than five failed logins and at least one success for the same IP and user in a 5-minute window:

```
index=main sourcetype=linux_secure ("Failed password" OR "Accepted password")
| rex "(?<action>Failed|Accepted) password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| bin _time span=5m
| stats count(eval(action="Failed")) as failures count(eval(action="Accepted")) as successes by _time, src_ip, user
| where failures > 5 AND successes > 0
```

![Detection result](screenshots/05-detection-search.png)

## Alert and dashboard
I saved the search as a High-severity alert running every 5 minutes, and built a dashboard showing failed logins over time, top source IPs and detections.

![Alert settings](screenshots/03-alert-settings.png)
![Triggered alerts](screenshots/04-triggered-alerts.png)
![Dashboard](screenshots/06-dashboard.png)

## Findings
- 29 failed logins, all from 192.168.56.102
- `testuser` was compromised on 27 December 2026 at about 16:20 UTC
- The successful run produced 9 failures and 1 success within seconds

## MITRE ATT&CK and recommendations
Technique: T1110.001 (Brute Force: Password Guessing)

- Block the source IP and reset the compromised password
- Check what the account did after logging in
- Use SSH keys or MFA instead of passwords alone
- Keep SSH's built-in penalties on and consider fail2ban

## Limitations and what I learned
- I disabled SSH's `PerSourcePenalties` so the attack could run
- The log was uploaded manually, so the alert repeated on the same events
- The search counts failures and successes in a window but does not check their order
- Fixed windows can miss attacks that are slow or split across two windows

**What I learned:** [add two or three points in your own words]
