<div align="center">

# 🛡️ SSH Brute-Force Detection — Splunk SIEM Dashboard

### A Splunk-powered detection system that catches both simple and distributed (botnet-style) SSH brute-force attacks using correlation-based SPL queries.

![Splunk](https://img.shields.io/badge/Splunk-Enterprise-000000?style=for-the-badge&logo=splunk&logoColor=white)
![SPL](https://img.shields.io/badge/Language-SPL-FF6600?style=for-the-badge)
![SIEM](https://img.shields.io/badge/Category-SIEM%20%2F%20Blue%20Team-blue?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-brightgreen?style=for-the-badge)

**Author:** Meziane Mohamed

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [The Detection Problem](#-the-detection-problem)
- [Dataset](#-dataset)
- [Setup — Importing Data into Splunk](#-setup--importing-data-into-splunk)
- [SPL Queries — Search & Verification](#-spl-queries--search--verification)
- [Dashboard Evolution: Version 1 → Version 2](#-dashboard-evolution-version-1--version-2)
- [Final Dashboard](#-final-dashboard)
- [How Each Panel Works](#-how-each-panel-works)
- [Key Findings](#-key-findings)
- [Limitations & Future Improvements](#-limitations--future-improvements)
- [What I Learned](#-what-i-learned)
- [Legal & Ethical Use Disclaimer](#-legal--ethical-use-disclaimer)
- [License](#-license)

---

## 🧭 Overview

This project uses **Splunk Enterprise** — a production-grade SIEM (Security Information and Event Management) platform — to detect SSH brute-force attacks in a synthetic but realistic authentication log. Unlike the earlier Python-based tools in this learning series, this project focuses on a skill most SOC teams rely on daily: **writing effective SPL (Search Processing Language) queries and building actionable dashboards** on top of an industry-standard platform.

The core focus of this project is a detail many basic detection setups miss: **a single per-IP attempt threshold is not enough.** Sophisticated attackers spread their attempts across many different IP addresses (a botnet) so that no single source ever crosses the threshold — while the *service itself* is still clearly under attack.

This project was built to deepen practical understanding of:
- SPL query construction (`rex`, `stats`, `bucket`, `timechart`, `eval`)
- Correlation and aggregation-based detection logic
- Dashboard design for security operations
- The limitations of naive, single-indicator threshold detection

---

## 🎯 The Detection Problem

A traditional brute-force detection rule looks like this:

```spl
index=ssh_logs "Failed password"
| stats count by src_ip
| where count > 10
```

This catches an attacker hammering from **one IP address** — but it completely misses a **distributed, low-and-slow attack**, where dozens or hundreds of IPs (often a botnet) each make only 1–2 attempts against the same service. No individual IP ever crosses the threshold, yet the service is receiving a clear, coordinated wave of failed logins. The example uses `10` to match the single-source query documented below.

This project addresses both patterns with two separate but complementary SPL queries:

| Attack Pattern | Detection Method | What It Catches |
|---|---|---|
| **Single-source brute-force** | Per-IP attempt count | One IP repeatedly guessing passwords |
| **Distributed / botnet brute-force** | Aggregate attempts + distinct IP count over a short time window | Many IPs, each below threshold, hitting the service in a coordinated burst |

---

## 📊 Dataset

A synthetic `auth.log` file (513 events, ~30 hours of activity) was generated to include four realistic patterns simultaneously:

1. **Normal background traffic** — legitimate users logging in from internal IPs, occasionally mistyping a password
2. **Light random scanning noise** — occasional invalid-user attempts from scattered IPs
3. **Three single-source brute-force incidents** — individual attacker IPs making 30–55 rapid attempts each
4. **Two distributed botnet waves** — 45 and 60 unique IPs respectively, each making only 1–2 attempts within a ~2-minute window

This mix ensures the dashboard has to actually *distinguish* real attacks from background noise — not just count everything that looks suspicious.

---

## 🛠️ Setup — Importing Data into Splunk

1. **Settings → Add Data → Upload** the `auth.log` file
2. On the **Set Source Type** screen, Splunk automatically detected the correct format: `linux_secure` — event breaks and timestamps were parsed correctly out of the box
3. Created a dedicated index: `ssh_logs` (kept separate from `main` for clean, readable queries)
4. Verified the import with a basic search:

```spl
index=ssh_logs
```

> → Returned **513 events**, confirming a complete, lossless import.

---

## 🔍 SPL Queries — Search & Verification

Before building any dashboard panel, every query was tested and verified directly in the Search screen.

### Query 1 — Raw event verification

<p align="center">
	<img src="screenshots/01_search_events.png" alt="Search results showing all 513 imported events" width="100%">
</p>

All 513 events imported correctly, with `sourcetype=linux_secure` auto-detected and timestamps parsed accurately.

### Query 2 — Login outcome breakdown

```spl
index=ssh_logs ("Failed password" OR "Accepted password")
| eval result=if(match(_raw, "Accepted"), "Success", "Failed")
| stats count by result
```

<p align="center">
	<img src="screenshots/02_search_stats.png" alt="Statistics view showing 389 failed and 124 successful logins" width="100%">
</p>

Result: **389 failed** attempts vs **124 successful** logins — confirming the dataset has a realistic, heavily failure-weighted distribution typical of a system under attack.

---

## 📈 Dashboard Evolution: Version 1 → Version 2

Like the other projects in this series, this dashboard wasn't built perfectly on the first attempt — it was iterated on.

### Version 1 — Functional but unrefined

The first working version had all core panels in place, but with default table formatting, no color coding, and panels stacked in single columns rather than organized into a meaningful layout.

<p align="center">
	<img src="screenshots/03_dashboard_v1_top.png" alt="Dashboard V1 top section — single value, pie chart, and area chart" width="100%">
</p>

<p align="center">
	<img src="screenshots/04_dashboard_v1_bottom.png" alt="Dashboard V1 bottom section — suspicious IPs table and distributed attack line chart" width="100%">
</p>

At this stage, all the detection logic was already correct — the three single-source attackers and both distributed waves were clearly identified — but the presentation didn't yet communicate severity at a glance.

### Version 2 — Refined and analyst-ready

The final version restructured the layout into a proper KPI row, added severity-based color coding (green → yellow → red), converted the distributed-attack panel to a clearer stacked column chart, and added a new panel analyzing which usernames were targeted most.

---

## 🖥️ Final Dashboard

<p align="center">
	<img src="screenshots/05_dashboard_v2_final.png" alt="Final SSH Brute-Force Detection Dashboard with KPI row, charts, and tables" width="100%">
</p>

---

## 🧩 How Each Panel Works

### KPI Row (Top)

| Panel | Query Logic | Purpose |
|---|---|---|
| **Total Failed Attempts** | `stats count` on all `"Failed password"` events | Immediate scale of failure volume |
| **Total Successful Logins** | `stats count` on all `"Accepted password"` events | Baseline for comparison |
| **Unique Attacker IPs** | `stats dc(src_ip)` — distinct count of IPs with at least one failed attempt | Shows how widespread the failed-login sources are, including background noise |
| **Detected Botnet Waves** | Counts how many 2-minute time buckets exceeded both the attempt and unique-IP thresholds | Directly answers "how many coordinated attack waves happened today?" |

### Failed Login Attempts Over Time

```spl
index=ssh_logs "Failed password"
| timechart span=1h count
```

An hourly area chart of all failed attempts. The visible spikes correspond directly to the three single-source incidents and two distributed waves in the dataset — giving an analyst an immediate visual entry point into *when* to investigate further.

### 🚨 Suspicious IPs — Single-Source Brute-Force

```spl
index=ssh_logs "Failed password"
| rex field=_raw "from (?<src_ip>[\d\.]+)"
| stats count as attempts by src_ip
| where attempts > 10
| sort -attempts
```

Extracts the source IP from each raw event using a regular expression, counts attempts per IP, and filters to only IPs exceeding a reasonable threshold. Results are color-coded (green → red) based on attempt volume.

### 🕸️ Distributed Attack Waves — Botnet Pattern

```spl
index=ssh_logs "Failed password"
| rex field=_raw "from (?<src_ip>[\d\.]+)"
| bucket _time span=2m
| stats count as total_attempts, dc(src_ip) as unique_ips by _time
| where total_attempts > 15 AND unique_ips > 10
| sort _time
```

This is the core of the "advanced attacker" detection. Instead of grouping by IP, it groups by **2-minute time windows** and checks two conditions together: a high total attempt count **and** a high number of *distinct* IPs. A single attacker hammering one IP will never trigger this — only a genuinely distributed, coordinated burst will.

### Login Outcome Distribution

A simple pie chart (`Success` vs `Failed`) giving instant visual context on how skewed the traffic is toward failure — a strong general indicator that something is actively being attacked.

### Top Targeted Usernames

```spl
index=ssh_logs "Failed password"
| rex field=_raw "for (invalid user )?(?<username>\S+) from"
| stats count as attempts by username
| sort -attempts
| head 8
```

Extracts the targeted username from each event (handling both `Failed password for root` and `Failed password for invalid user mysql` formats) and ranks the most-targeted accounts — revealing attacker intent, since `admin` and `root` being the top targets is a strong sign of generic, automated credential-guessing rather than a targeted attack.

---

## 🔑 Key Findings

Running this dashboard against the dataset surfaced a clear, actionable picture:

- **3 single-source attackers** identified with high confidence (30–55 attempts each): `198.51.100.23`, `203.0.113.77`, `203.0.113.150`
- **2 distributed botnet waves** detected (45 and 60 unique IPs respectively) — attacks that a naive per-IP threshold rule would have **completely missed**, since no individual IP in either wave exceeded 2 attempts
- **`admin` and `root`** were by far the most targeted usernames, consistent with automated, non-targeted credential-guessing tools rather than a manual, researched attack

---

## ⚠️ Limitations & Future Improvements

- **Static thresholds** — the `attempts > 10` and `total_attempts > 15 / unique_ips > 10` values are fixed. A production deployment would tune these against real baseline traffic, or use Splunk's built-in anomaly detection (`anomalydetection` command) instead of hard-coded numbers.
- **Single log source** — this dashboard only analyzes SSH authentication logs. Correlating with firewall or web server logs (as explored conceptually in the `LogParser` project) would allow tracing an attacker's full path, not just the SSH stage.
- **No automated alerting configured** — the dashboard is for visual/manual analysis. A next step would be converting the distributed-attack query into a scheduled Splunk **Alert** that triggers a notification automatically.
- **IP reputation not checked** — flagged IPs aren't cross-referenced against any threat intelligence feed (e.g., AbuseIPDB) to confirm they're known-bad sources.

### Planned improvements
- [ ] Convert the distributed-attack detection query into a scheduled Splunk Alert
- [ ] Add a lookup table to enrich attacker IPs with geolocation data
- [ ] Tune thresholds using Splunk's `anomalydetection` command instead of static values
- [ ] Correlate this SSH data with firewall/web logs for full attack-chain visibility
- [ ] Add drilldown functionality so clicking a suspicious IP filters all panels to that IP's activity

---

## 🎓 What I Learned

Building this project reinforced several concepts specific to working with a real SIEM platform rather than custom-built tools:

- **Why single-indicator thresholds fail** — designing the distributed-attack query made concrete something that's easy to state abstractly: attackers adapt to known detection rules, and effective detection often requires looking at *aggregate* service-level behavior, not just individual source behavior.
- **SPL as a distinct query paradigm** — translating logic I'd already written in Python (`ip_counts[ip] += 1`) into SPL's `stats`/`by` aggregation model clarified how declarative query languages express the same ideas differently than imperative code.
- **The value of `bucket` for time-windowed analysis** — grouping events into fixed time windows before aggregating is what actually makes distributed-attack detection possible; without it, `dc(src_ip)` across the whole dataset would just count *all* IPs ever seen, not IPs acting together in a short burst.
- **Dashboard design communicates severity, not just data** — the difference between Version 1 and Version 2 wasn't the underlying detection logic (which was already correct) — it was making the *severity* of findings visually obvious at a glance through color, layout, and KPI framing.

---

## ⚖️ Legal & Ethical Use Disclaimer

> **This project is provided strictly for educational purposes.**

- All log data used in this project is **synthetically generated** — no real user credentials, real attacker IPs, or real system data are included.
- This dashboard and its detection logic are intended for learning SIEM concepts and are not a production-ready security control.
- The author assumes **no responsibility** for misuse of the techniques described here.

---

## 📄 License

This project is licensed under the **MIT License** — free to use, modify, and distribute with attribution.

---

<div align="center">

**Built by Meziane Mohamed** as part of a hands-on cybersecurity learning journey (SOC Analyst track).

⭐ If this project was useful or interesting, consider starring the repo!

</div>