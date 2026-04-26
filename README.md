# Keylogger Detection Scanner

A Python tool that scans your Windows machine for suspicious activity commonly associated with keyloggers and malware.

## What it detects
- Running processes with suspicious names or running from suspicious paths
- Command line arguments of background processes
- Programs set to run automatically on startup
- Network connections made by suspicious processes

## Why I built this
Instead of building a keylogger, I built something that detects one. This project helped me understand how malware hides, how detection tools work, and why false positives are a real challenge in cybersecurity.

## What I learned
- Real malware often uses innocent-looking process names to evade detection
- Signature-based detection (name matching) has limits — behavior-based detection is more effective
- Even legitimate software like VS Code installers can trigger false positives when running from Temp folders

## Requirements
```
pip install psutil
```

## Usage
```
python detector.py
```
Opens `report.html` in your browser with a full scan report.

## Disclaimer
This tool is for educational purposes only. Only run it on your own machine.
