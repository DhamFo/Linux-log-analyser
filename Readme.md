
# Linux Log Analyser

A Python-based cybersecurity project that analyses
Linux authentication logs to identify potentially
suspicious login activities.

## Project Objective

The objective of this project is to automate the
analysis of Linux authentication logs and help
identify suspicious login patterns.

## Features

### 1. Failed and Successful login detection

- Reads Linux authentication logs.
- Detects failed login attempts.
- Detects successful login attempts.
- Extracts source IP addresses.
- Counts authentication attempts by IP.
- Identifies repeated failed login attempts.
- Performs time-based detection (when supported
  by the selected analyser).
- Generates security summaries.

### 2. Time-based SSH brute force detection

- Detects repeated failed SSH logins within a
  configurable time window.
- Uses a sliding-window algorithm for detection.
- Groups authentication failures by source IP.
- Detects multiple suspicious login bursts.
- Supports IPv4 and IPv6 source addresses.
- Generates time-based security alerts.

### 3. Authentication Correlation

- Correlates repeated failed authentication attempts with a subsequent successful login.
- Checks whether the successful login comes from the same source IP.
- Uses a five-minute correlation window after the detected failure sequence.
- Generates an alert for potentially suspicious authentication activity.
- Does not treat a successful login after failures as proof of account compromise.

### 4: Sudo Activity Monitoring

Monitors privileged command execution and
detects suspicious sudo authentication activity.

### 5: Security Report Summary and Severity Statistics

- Generates consolidated CSV security reports.
- Calculates total detected security events.
- Displays severity statistics for CRITICAL, HIGH, MEDIUM and LOW events.
- Calculates the percentage distribution of each severity level.
- Categorizes events by event type.
- Displays an overall security status based on detected severity.
- Integrates SSH and SUDO security events into a single report.

**Output:**```Terminal security summary and reports/security_report.csv.```

#### Capabilities

- Successful sudo command detection
- Failed sudo authentication detection
- Username extraction
- Timestamp extraction
- Repeated authentication failure detection
- Sensitive administrative command detection

#### Detection Mechanisms

- Journal-based log analysis
- Rule-based command monitoring
- Five-minute authentication failure threshold

#### Testing

- Successful sudo execution
- Failed sudo authentication
- Repeated failed authentication
- Sensitive administrative command detection

## Technologies Used

- Python 3
- Kali Linux
- Linux systemd journal
- Regular Expressions
- CSV

## Project Structure

```text
linux-log-analyser/
├── log_analyser.py
├── real_log_analyser.py
├── sample_logs/
│   └── ssh.log
├── reports/
│   └── sample_report.csv
├── README.md
├── requirements.txt
└── .gitignore
```

## Requirements

- Python 3
- Linux operating system
- SSH authentication logs for real log analysis

No external Python packages are currently required.

## How to Run

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
```

Navigate into the project:

```bash
cd linux-log-analyser
```

Run the sample analyser:

```bash
python3 log_analyser.py
```

For real system log analysis, first export
SSH journal entries:

```bash
sudo journalctl -u ssh --since "24 hours ago" \
-o short-iso --no-pager > sample_logs/ssh_real.log
```

Run:

```bash
python3 real_log_analyser.py
```

## Detection Logic

The analyser identifies failed and successful
SSH authentication events using message patterns.

Repeated authentication failures can be flagged
using configurable thresholds.

## Testing

The project was tested using fictional SSH
authentication records and real SSH journal
events from a Kali Linux environment.

### Time-based SSH brute force tests

- Tested five failed login attempts within 60 seconds.
- Verified that attempts spread across more than
  60 seconds do not trigger alerts.
- Tested multiple attack bursts from the same IP.

### Authentication Correlation Tests

- Same IP with repeated failures followed by success: alert generated.
- Successful login from a different IP: no correlation alert.
- No successful login after failures: no correlation alert.
- Successful login outside the five-minute window: no correlation alert.

## Limitations

- Detection depends on available log sources.
- Different Linux distributions may use different
  authentication log formats.
- Repeated failures do not automatically prove
  malicious activity.
- Current detection patterns cover selected
  SSH authentication events only.

## Disclaimer

This project is developed for educational and
defensive cybersecurity purposes.

Only analyse systems and logs that you are
authorised to access.
