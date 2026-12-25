# Linux Log Analyser

A Python-based cybersecurity project that analyses Linux authentication logs to identify potentially suspicious login activities, monitor privileged command execution, and generate security reports through an interactive HTML dashboard.

## Project Objective

The objective of this project is to automate Linux authentication log analysis, detect suspicious login patterns, monitor sudo activity, and present security events through a centralized dashboard.

## Features

### 1. Failed and Successful Login Detection

- Reads Linux authentication logs.
- Detects failed login attempts.
- Detects successful login attempts.
- Extracts source IP addresses.
- Counts authentication attempts by IP.
- Identifies repeated failed login attempts.
- Performs time-based detection when supported by the selected analyser.
- Generates security summaries.

### 2. Time-Based SSH Brute-Force Detection

- Detects repeated failed SSH logins within a configurable time window.
- Uses a sliding-window algorithm for detection.
- Groups authentication failures by source IP.
- Detects multiple suspicious login bursts.
- Supports IPv4 and IPv6 source addresses.
- Generates time-based security alerts.

### 3. Authentication Correlation

- Correlates repeated failed authentication attempts with a subsequent successful login.
- Checks whether the successful login comes from the same source IP.
- Uses a five-minute correlation window after the detected failure sequence.
- Generates alerts for potentially suspicious authentication activity.
- Does not treat a successful login after failures as proof of account compromise.

### 4. Sudo Activity Monitoring

Monitors privileged command execution and detects suspicious sudo authentication activity.

**Capabilities:**
- Successful sudo command detection.
- Failed sudo authentication detection.
- Username extraction.
- Timestamp extraction.
- Sensitive administrative command detection.
- Monitoring of privileged command execution.

**Detection Mechanisms:**
- Journal-based log analysis.
- Rule-based command monitoring.
- Detection of failed sudo authentication.
- Sensitive command identification.

### 5. Security Report Summary and Severity Statistics

- Generates consolidated CSV security reports.
- Calculates total detected security events.
- Displays severity statistics for CRITICAL, HIGH, MEDIUM and LOW events.
- Calculates the percentage distribution of severity levels.
- Categorizes events by event type.
- Displays an overall security status based on detected severity.
- Integrates SSH and sudo security events into a single report.

**Output:**
- Terminal security summary.
- `reports/security_report.csv`.

### 6. HTML Security Dashboard

Provides a browser-based interface to visualize detected security events.

**Dashboard Capabilities:**
- Displays total security events.
- Displays failed login alerts.
- Displays suspicious source IP counts.
- Displays sudo activity statistics.
- Visualizes security event statistics using charts.
- Displays security alerts in a structured table.
- Provides colour-coded HIGH, MEDIUM and LOW severity indicators.
- Supports searching security events.
- Provides severity-based filtering.
- Reads generated JSON data from the Python backend.

**Technologies:**
- HTML
- CSS
- JavaScript
- Chart.js
- Python JSON integration

**Dashboard Components:**
- `index.html` – Dashboard structure.
- `style.css` – Dashboard styling.
- `script.js` – Dashboard functionality.
- `app.py` – Python dashboard data generator.

### 7. Advanced SSH Brute-Force Detection

Detects advanced SSH brute-force attack patterns.

- **Distributed Brute-Force Detection**

- 	Identifies multiple IP addresses attempting SSH logins within a 60-second window.

- 	Detects coordinated login attempts from multiple sources.

- **Multiple Username Attack Detection**

-	Identifies a single IP address attempting authentication against multiple usernames.

-	Detects potential username enumeration and brute-force behaviour.

### 8. SSH Attack Pattern Analysis

- Analyses SSH authentication failures over extended periods.
- Groups failed login attempts by source IP address.
- Identifies persistent SSH attack behaviour.
- Tracks attack duration and active five-minute intervals.
- Calculates total failed attempts and peak activity.
- Generates alerts for suspicious long-term SSH attack patterns.
- Assigns HIGH severity to detected persistent attack patterns.

### 9. Threat Intelligence Integration

- Integrates with the AbuseIPDB threat intelligence API.
- Checks suspicious public IP addresses against external threat intelligence data.
- Validates IP addresses before performing reputation checks.
- Filters private and non-global IP addresses.
- Retrieves abuse confidence scores and total reported incidents.
- Classifies IP addresses into three categories:
  - LOW_RISK
  - SUSPICIOUS
  - MALICIOUS
- Handles API errors, invalid IP addresses and missing API keys.
- Integrates threat intelligence results into the consolidated CSV security report.
- Assigns severity levels based on abuse confidence scores.

**Threat Intelligence Classification:**

| Abuse Confidence Score | Classification | Severity |
|---|---|---|
| 0–24 | LOW_RISK | INFO |
| 25–74 | SUSPICIOUS | HIGH |
| 75–100 | MALICIOUS | CRITICAL |

**Requirements:**

- Python 3
- Requests library
- AbuseIPDB API key

**API Key Configuration:**

Set the API key as an environment variable before running the analyser:

```bash
export ABUSEIPDB_API_KEY="YOUR_API_KEY"
```

The API key is stored outside the source code and should never be committed to GitHub.

### 10. SSH Attack Pattern Analysis

- Analyses SSH authentication failures over extended periods.
- Identifies persistent SSH attack behaviour.
- Groups failed login attempts by source IP.
- Tracks the number of failed attempts across multiple five-minute intervals.
- Calculates attack duration, first seen, last seen and peak attempts.
- Generates HIGH severity alerts for suspicious persistent SSH activity.

### 11. Incident Investigation & Timeline

- Automatically groups related security events into incidents.
- Generates unique incident IDs (e.g., INC-001).
- Groups events based on source IP and a 30-minute inactivity window.
- Organises security events chronologically.
- Classifies incidents based on detected attack patterns.
- Determines the highest severity associated with each incident.
- Generates an investigation summary containing:
  - Incident ID
  - Incident type
  - Source IP
  - Severity level
  - Total security events
  - First seen and last seen timestamps
  - Event type statistics
- Displays an incident timeline with timestamps, event types and descriptions.

**Objective:** Help SOC analysts investigate suspicious activities, understand event sequences and reconstruct potential security incidents from collected security alerts.

## Technologies Used

- Python 3
- Kali Linux
- Linux systemd journal
- Regular Expressions
- CSV
- JSON
- HTML5
- CSS3
- JavaScript
- Chart.js
- Git and GitHub

## Project Structure

```text
linux-log-analyser/
│
├── log_analyser.py
├── real_log_analyser.py
├── csv_reporter.py
├── sudo_monitor.py
│
├── dashboard/
│   ├── app.py
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── sample_logs/
│   ├── ssh.log
│   └── ssh_real.log
│
├── reports/
│   └── security_report.csv
│
├── dashboard_data.json
├── requirements.txt
├── README.md
└── .gitignore
```

## Requirements

- Python 3
- Linux operating system
- SSH authentication logs for real log analysis
- Modern web browser
- Internet connection for the Chart.js CDN

No external Python packages are currently required.

## How to Run

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
```

### 2. Navigate into the Project

```bash
cd linux-log-analyser
```

### 3. Run the Sample Analyser

```bash
python3 log_analyser.py
```

### 4. Export Real SSH Journal Entries

```bash
sudo journalctl -u ssh --since "24 hours ago" \
-o short-iso --no-pager > sample_logs/ssh_real.log
```

### 5. Run Real Log Analysis

```bash
python3 real_log_analyser.py
```

### 6. Generate Dashboard Data

```bash
python3 dashboard/app.py
```

This generates:

```text
dashboard_data.json
```

### 7. Launch the HTML Dashboard

From the project root:

```bash
python3 -m http.server 8000
```

Open the following address in your browser:

```text
http://127.0.0.1:8000/dashboard/
```

The dashboard displays the generated security report data.

**Note:** Run the Python dashboard data generator again whenever you want to refresh the JSON data from an updated CSV report.

## Detection Logic

The analyser identifies failed and successful SSH authentication events using message patterns.

Repeated authentication failures can be flagged using configurable thresholds.

Authentication correlation checks whether a successful login follows repeated failures from the same source IP within the configured correlation window.

Sudo monitoring identifies privileged command execution and failed sudo authentication events.

The dashboard processes the generated security report and presents event statistics and alert information.

## Testing

The project has been tested using fictional SSH authentication records and real SSH journal events from a Kali Linux environment.

### Time-Based SSH Brute-Force Tests

- Tested five failed login attempts within 60 seconds.
- Verified that attempts spread across more than 60 seconds do not trigger alerts.
- Tested multiple attack bursts from the same IP.

### Authentication Correlation Tests

- Same IP with repeated failures followed by success: alert generated.
- Successful login from a different IP: no correlation alert.
- No successful login after failures: no correlation alert.
- Successful login outside the five-minute window: no correlation alert.

### Sudo Monitoring Tests

- Successful sudo execution.
- Failed sudo authentication.
- Repeated failed authentication.
- Sensitive administrative command detection.

### Dashboard Tests

- Verified Python-to-JSON data generation.
- Verified CSV report integration.
- Verified statistic cards and chart rendering.
- Verified security alert table.
- Tested event search functionality.
- Tested HIGH, MEDIUM and LOW severity filters.
- Verified combined search and severity filtering.

## Limitations

- Detection depends on available log sources.
- Different Linux distributions may use different authentication log formats.
- Repeated failures do not automatically prove malicious activity.
- Current detection patterns cover selected SSH authentication events only.
- IP reputation analysis is not currently implemented.
- The dashboard uses generated JSON reports and is not a live real-time monitoring system.
- Dashboard charts require access to the Chart.js CDN.

## Future Enhancements

- Advanced brute-force detection.
- Suspicious login behaviour detection.
- IP reputation and threat intelligence integration.
- Advanced severity classification.
- Dashboard date and time filtering.
- Automated log monitoring.
- Email security notifications.
- Improved detection accuracy and testing.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes.

Only analyse systems and logs that you are authorised to access.
