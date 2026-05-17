#!/usr/bin/env python3

import subprocess
import os
import sys
import datetime
import json

def print_banner():
    print("=" * 60)
    print("   UNIX HARDENING AUDIT TOOL")
    print("=" * 60)

def check_suid_sgid():
    """Find SUID and SGID files on the system"""
    print("\n[CHECK 1] Searching for SUID/SGID files...")
    
    try:
        cmd = "find / -type f -perm /6000 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        output = result.stdout.strip()
        
        if output and output != "":
            files = output.split("\n")
            count = len(files)
            print(f"  [!] Found {count} SUID/SGID files")
            if count > 0:
                print(f"  First 3 files: {files[:3]}")
            
            if count > 30:
                score_deduction = 10
                severity = "high"
            elif count > 10:
                score_deduction = 5
                severity = "medium"
            else:
                score_deduction = 2
                severity = "low"
                
            return {"status": "warning", "count": count, "files": files[:10], 
                    "score_deduction": score_deduction, "severity": severity}
        else:
            print("  [✓] No SUID/SGID files found")
            return {"status": "good", "count": 0, "files": [], 
                    "score_deduction": 0, "severity": "none"}
            
    except Exception as e:
        print(f"  [ERROR] Could not scan: {e}")
        return {"status": "error", "count": -1, "files": [], 
                "score_deduction": 0, "severity": "error"}

def check_world_writable():
    """Find world-writable directories"""
    print("\n[CHECK 2] Searching for world-writable directories...")
    
    try:
        cmd = "find / -type d -perm -o+w 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        output = result.stdout.strip()
        
        if output and output != "":
            dirs = output.split("\n")
            count = len(dirs)
            print(f"  [!] Found {count} world-writable directories")
            if count > 0:
                print(f"  First 3: {dirs[:3]}")
            
            if count > 50:
                score_deduction = 10
                severity = "high"
            elif count > 10:
                score_deduction = 5
                severity = "medium"
            else:
                score_deduction = 2
                severity = "low"
                
            return {"status": "warning", "count": count, "dirs": dirs[:10],
                    "score_deduction": score_deduction, "severity": severity}
        else:
            print("  [✓] No world-writable directories found")
            return {"status": "good", "count": 0, "dirs": [],
                    "score_deduction": 0, "severity": "none"}
            
    except Exception as e:
        print(f"  [ERROR] Could not scan: {e}")
        return {"status": "error", "count": -1, "dirs": [],
                "score_deduction": 0, "severity": "error"}

def check_sudoers():
    """Check for weak sudoers rules"""
    print("\n[CHECK 3] Checking sudoers for weak rules...")
    
    dangerous_commands = ["sudo su", "sudo bash", "sudo sh", "sudo -i"]
    weak_rules = []
    
    try:
        cmd = "sudo -l 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        output = result.stdout.strip()
        
        if not output or output == "":
            print("  [✓] No sudo access detected")
            return {"status": "good", "weak_rules": [], "has_sudo": False,
                    "score_deduction": 0, "severity": "none"}
        
        if "NOPASSWD" in output:
            weak_rules.append("NOPASSWD found - commands can run without password")
        
        for dangerous in dangerous_commands:
            if dangerous.lower() in output.lower():
                weak_rules.append(f"Found '{dangerous}' - allows privilege escalation")
        
        if "(ALL) ALL" in output or "(ALL : ALL) ALL" in output:
            weak_rules.append("User has full ALL access - complete system access")
        
        if weak_rules:
            print(f"  [!] Found {len(weak_rules)} weak sudoers rule(s):")
            for rule in weak_rules:
                print(f"      - {rule}")
            return {"status": "warning", "weak_rules": weak_rules, "has_sudo": True,
                    "score_deduction": 15, "severity": "high"}
        else:
            print("  [✓] No weak sudoers rules detected")
            return {"status": "good", "weak_rules": [], "has_sudo": True,
                    "score_deduction": 0, "severity": "none"}
            
    except Exception as e:
        print(f"  [ERROR] Could not check sudoers: {e}")
        return {"status": "error", "weak_rules": [], "has_sudo": False,
                "score_deduction": 0, "severity": "error"}

def check_open_ports():
    """Check for listening ports (potential open services)"""
    print("\n[CHECK 4] Checking for open/listening ports...")
    
    try:
        cmd = "ss -tuln 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        output = result.stdout.strip()
        
        if not output or output == "":
            print("  [✓] Could not check ports or no ports found")
            return {"status": "good", "ports": [],
                    "score_deduction": 0, "severity": "none"}
        
        lines = output.split("\n")[1:]
        ports = []
        
        for line in lines:
            parts = line.split()
            if len(parts) >= 5:
                protocol = parts[0]
                local_address = parts[4]
                
                if ":" in local_address:
                    port = local_address.split(":")[-1]
                    if port.isdigit():
                        ports.append(f"{protocol}:{port}")
        
        unique_ports = list(set(ports))
        count = len(unique_ports)
        
        if count > 0:
            print(f"  [!] Found {count} listening port(s):")
            for p in unique_ports[:10]:
                print(f"      - {p}")
            if count > 10:
                print(f"      ... and {count - 10} more")
            
            if count > 5:
                score_deduction = 10
                severity = "high"
            else:
                score_deduction = 5
                severity = "medium"
                
            return {"status": "warning", "ports": unique_ports,
                    "score_deduction": score_deduction, "severity": severity}
        else:
            print("  [✓] No open listening ports found")
            return {"status": "good", "ports": [],
                    "score_deduction": 0, "severity": "none"}
            
    except Exception as e:
        print(f"  [ERROR] Could not check ports: {e}")
        return {"status": "error", "ports": [],
                "score_deduction": 0, "severity": "error"}

def check_cron_jobs():
    """Check for insecure cron jobs (writable scripts, root jobs)"""
    print("\n[CHECK 5] Checking for insecure cron jobs...")
    
    issues = []
    cron_locations = [
        "/etc/crontab",
        "/etc/cron.d/",
        "/etc/cron.daily/",
        "/etc/cron.hourly/",
        "/etc/cron.weekly/",
        "/etc/cron.monthly/"
    ]
    
    try:
        cmd = "crontab -l 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        if result.stdout.strip():
            issues.append("User crontab entries found - review manually")
        
        for location in cron_locations:
            if os.path.exists(location):
                if os.path.isdir(location):
                    files = os.listdir(location)
                    for f in files:
                        full_path = os.path.join(location, f)
                        if os.path.isfile(full_path):
                            if os.stat(full_path).st_mode & 0o002:
                                issues.append(f"World-writable cron script: {full_path}")
                else:
                    if os.stat(location).st_mode & 0o002:
                        issues.append(f"World-writable cron file: {location}")
        
        if issues:
            print(f"  [!] Found {len(issues)} cron security issue(s):")
            for issue in issues[:5]:
                print(f"      - {issue}")
            return {"status": "warning", "issues": issues,
                    "score_deduction": 10, "severity": "medium"}
        else:
            print("  [✓] No obvious cron security issues found")
            return {"status": "good", "issues": [],
                    "score_deduction": 0, "severity": "none"}
            
    except Exception as e:
        print(f"  [ERROR] Could not check cron jobs: {e}")
        return {"status": "error", "issues": [],
                "score_deduction": 0, "severity": "error"}

def check_outdated_packages():
    """Check for outdated packages that need security updates"""
    print("\n[CHECK 6] Checking for outdated packages...")
    
    try:
        if os.path.exists("/usr/bin/apt") or os.path.exists("/usr/bin/apt-get"):
            print("  [*] Detected APT package manager")
            cmd = "apt list --upgradable 2>/dev/null | grep -v 'Listing' | wc -l"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            count_str = result.stdout.strip()
            
            count = int(count_str) if count_str.isdigit() else 0
            
            if count > 0:
                print(f"  [!] Found {count} outdated packages needing updates")
                
                cmd_list = "apt list --upgradable 2>/dev/null | grep -v 'Listing' | head -5"
                result_list = subprocess.run(cmd_list, shell=True, capture_output=True, text=True)
                packages = result_list.stdout.strip().split("\n")
                
                for pkg in packages:
                    if pkg:
                        print(f"      - {pkg}")
                
                if count > 10:
                    score_deduction = 15
                    severity = "critical"
                else:
                    score_deduction = 10
                    severity = "high"
                    
                return {"status": "warning", "count": count, "packages": packages,
                        "score_deduction": score_deduction, "severity": severity}
            else:
                print("  [✓] All packages are up to date")
                return {"status": "good", "count": 0, "packages": [],
                        "score_deduction": 0, "severity": "none"}
                
        else:
            print("  [⚠] Could not detect package manager")
            return {"status": "error", "count": -1, "packages": [],
                    "score_deduction": 0, "severity": "error"}
            
    except Exception as e:
        print(f"  [ERROR] Could not check packages: {e}")
        return {"status": "error", "count": -1, "packages": [],
                "score_deduction": 0, "severity": "error"}

def calculate_score(results):
    """Calculate final security score from 0-100"""
    starting_score = 100
    total_deduction = 0
    
    for result in results:
        total_deduction += result.get("score_deduction", 0)
    
    final_score = max(0, starting_score - total_deduction)
    return final_score, total_deduction

def print_score_summary(score, total_deduction, results):
    """Print the score summary"""
    print("\n" + "=" * 60)
    print("   SECURITY SCORE SUMMARY")
    print("=" * 60)
    
    if score >= 90:
        rating = "A+ (Excellent)"
        color = "🟢"
    elif score >= 80:
        rating = "A (Good)"
        color = "🟢"
    elif score >= 70:
        rating = "B (Fair)"
        color = "🟡"
    elif score >= 60:
        rating = "C (Poor)"
        color = "🟠"
    else:
        rating = "F (Critical)"
        color = "🔴"
    
    print(f"\n  {color} Final Score: {score}/100")
    print(f"  Rating: {rating}")
    print(f"  Total Points Deducted: {total_deduction}")
    
    print("\n  Deduction Breakdown:")
    check_names = ["SUID/SGID files", "World-writable dirs", "Sudoers rules", 
                   "Open ports", "Cron jobs", "Outdated packages"]
    for i, result in enumerate(results):
        deduction = result.get("score_deduction", 0)
        if deduction > 0:
            severity = result.get("severity", "unknown")
            print(f"    - {check_names[i]}: -{deduction} ({severity})")

def generate_html_report(results, final_score, total_deduction):
    """Generate HTML report from audit results"""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = subprocess.run("hostname", shell=True, capture_output=True, text=True).stdout.strip()
    
    # Determine rating and color
    if final_score >= 90:
        rating = "Excellent"
        rating_color = "#2ecc71"
    elif final_score >= 80:
        rating = "Good"
        rating_color = "#27ae60"
    elif final_score >= 70:
        rating = "Fair"
        rating_color = "#f39c12"
    elif final_score >= 60:
        rating = "Poor"
        rating_color = "#e67e22"
    else:
        rating = "Critical"
        rating_color = "#e74c3c"
    
    check_names = ["SUID/SGID Files", "World-Writable Directories", "Sudoers Rules", 
                   "Open Ports", "Cron Jobs", "Outdated Packages"]
    
    # Build HTML content
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>UNIX Hardening Audit Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #f5f5f5;
            margin: 0;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{
            margin: 0;
            font-size: 2.5em;
        }}
        .header p {{
            margin: 10px 0 0;
            opacity: 0.9;
        }}
        .score-section {{
            text-align: center;
            padding: 30px;
            background-color: #f8f9fa;
            border-bottom: 1px solid #dee2e6;
        }}
        .score-circle {{
            display: inline-block;
            width: 150px;
            height: 150px;
            border-radius: 50%;
            background: conic-gradient({rating_color} 0deg {final_score * 3.6}deg, #e0e0e0 {final_score * 3.6}deg 360deg);
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 20px auto;
            position: relative;
        }}
        .score-inner {{
            width: 120px;
            height: 120px;
            border-radius: 50%;
            background-color: white;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
        }}
        .score-number {{
            font-size: 48px;
            font-weight: bold;
            color: {rating_color};
        }}
        .score-label {{
            font-size: 14px;
            color: #666;
        }}
        .rating {{
            font-size: 24px;
            font-weight: bold;
            color: {rating_color};
            margin-top: 10px;
        }}
        .findings-table {{
            padding: 20px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #dee2e6;
        }}
        th {{
            background-color: #667eea;
            color: white;
            font-weight: 600;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .severity-critical {{ color: #e74c3c; font-weight: bold; }}
        .severity-high {{ color: #e67e22; font-weight: bold; }}
        .severity-medium {{ color: #f39c12; font-weight: bold; }}
        .severity-low {{ color: #27ae60; font-weight: bold; }}
        .severity-good {{ color: #2ecc71; font-weight: bold; }}
        .footer {{
            background-color: #f8f9fa;
            padding: 15px;
            text-align: center;
            color: #666;
            font-size: 12px;
            border-top: 1px solid #dee2e6;
        }}
        .details {{
            padding: 20px;
            background-color: #f8f9fa;
            margin: 10px 20px;
            border-radius: 5px;
        }}
        .details h3 {{
            margin-top: 0;
            color: #667eea;
        }}
        .details ul {{
            margin: 5px 0;
            padding-left: 20px;
        }}
        .details li {{
            margin: 5px 0;
            font-family: monospace;
            font-size: 12px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 UNIX Hardening Audit Report</h1>
            <p>Generated on: {timestamp}</p>
            <p>Hostname: {hostname}</p>
        </div>
        
        <div class="score-section">
            <h2>Security Score Summary</h2>
            <div class="score-circle">
                <div class="score-inner">
                    <div class="score-number">{final_score}</div>
                    <div class="score-label">out of 100</div>
                </div>
            </div>
            <div class="rating">Rating: {rating}</div>
            <p>Total Points Deducted: {total_deduction}</p>
        </div>
        
        <div class="findings-table">
            <h2>Audit Findings</h2>
            <table>
                <thead>
                    <tr>
                        <th>Check</th>
                        <th>Status</th>
                        <th>Score Deduction</th>
                        <th>Severity</th>
                    </tr>
                </thead>
                <tbody>
"""
    
    for i, result in enumerate(results):
        status = result.get("status", "unknown")
        deduction = result.get("score_deduction", 0)
        severity = result.get("severity", "none")
        
        if status == "good":
            status_display = "✅ Pass"
            severity_class = "severity-good"
        elif status == "warning":
            status_display = "⚠️ Warning"
            severity_class = f"severity-{severity}"
        else:
            status_display = "❌ Error"
            severity_class = "severity-critical"
        
        html_content += f"""
                    <tr>
                        <td>{check_names[i]}</td>
                        <td>{status_display}</td>
                        <td>-{deduction}</td>
                        <td class="{severity_class}">{severity.upper() if severity != "none" else "NONE"}</td>
                    </tr>
"""
    
    html_content += """
                </tbody>
            </table>
        </div>
        
        <div class="details">
            <h3>📋 Detailed Findings</h3>
"""
    
    # Add detailed findings
    for i, result in enumerate(results):
        if result.get("status") == "warning":
            html_content += f"<h4>{check_names[i]}</h4><ul>"
            if i == 0 and "files" in result:
                for f in result["files"][:5]:
                    html_content += f"<li>{f}</li>"
                if result["count"] > 5:
                    html_content += f"<li>... and {result['count'] - 5} more</li>"
            elif i == 1 and "dirs" in result:
                for d in result["dirs"][:5]:
                    html_content += f"<li>{d}</li>"
            elif i == 2 and "weak_rules" in result:
                for r in result["weak_rules"]:
                    html_content += f"<li>{r}</li>"
            elif i == 3 and "ports" in result:
                for p in result["ports"][:5]:
                    html_content += f"<li>{p}</li>"
            elif i == 4 and "issues" in result:
                for issue in result["issues"][:5]:
                    html_content += f"<li>{issue}</li>"
            elif i == 5 and "packages" in result:
                for pkg in result["packages"][:5]:
                    if pkg:
                        html_content += f"<li>{pkg}</li>"
            html_content += "</ul>"
    
    html_content += f"""
        </div>
        
        <div class="footer">
            <p>UNIX Hardening Audit Tool | Generated by Security Audit Script</p>
            <p>This report is for educational purposes only.</p>
        </div>
    </div>
</body>
</html>
"""
    
    # Save HTML file
    report_file = f"audit_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(report_file, "w") as f:
        f.write(html_content)
    
    print(f"\n[✓] HTML report saved as: {report_file}")
    return report_file

def remediate_outdated_packages():
    """Fix outdated packages"""
    print("\n[REMEDIATION] Updating outdated packages...")
    answer = input("  Do you want to update all outdated packages? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Running apt update...")
        subprocess.run("sudo apt update -y", shell=True)
        print("  [*] Running apt upgrade...")
        subprocess.run("sudo apt upgrade -y", shell=True)
        print("  [✓] Packages updated successfully")
        return True
    else:
        print("  [✗] Skipped package updates")
        return False

def remediate_suid_sgid():
    """Remove SUID/SGID bits from non-essential files"""
    print("\n[REMEDIATION] Fixing SUID/SGID files...")
    print("  [!] WARNING: Removing SUID/SGID from system files may break functionality")
    answer = input("  Do you want to remove SUID/SGID from non-standard files? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Removing SUID/SGID from /home directory files...")
        subprocess.run("sudo find /home -type f -perm /6000 -exec chmod u-s,g-s {} \\; 2>/dev/null", shell=True)
        print("  [✓] SUID/SGID remediation applied")
        return True
    else:
        print("  [✗] Skipped SUID/SGID remediation")
        return False

def remediate_world_writable():
    """Fix world-writable directories"""
    print("\n[REMEDIATION] Fixing world-writable directories...")
    answer = input("  Do you want to restrict world-writable directories? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Restricting permissions on world-writable directories (except /tmp, /dev/shm)")
        subprocess.run("sudo find / -type d -perm -o+w ! -path '/tmp*' ! -path '/dev/shm*' -exec chmod o-w {} \\; 2>/dev/null", shell=True)
        print("  [✓] World-writable remediation applied")
        return True
    else:
        print("  [✗] Skipped world-writable remediation")
        return False

def remediate_sudoers():
    """Fix weak sudoers rules"""
    print("\n[REMEDIATION] Fixing weak sudoers rules...")
    answer = input("  Do you want to run sudo visudo to review rules? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Opening sudoers file for manual review...")
        subprocess.run("sudo visudo", shell=True)
        return True
    else:
        print("  [✗] Skipped sudoers remediation")
        return False

def remediate_cron():
    """Fix insecure cron jobs"""
    print("\n[REMEDIATION] Fixing insecure cron jobs...")
    answer = input("  Do you want to list all cron jobs for manual review? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Listing all cron jobs:")
        subprocess.run("ls -la /etc/cron* 2>/dev/null", shell=True)
        subprocess.run("crontab -l 2>/dev/null", shell=True)
        return True
    else:
        print("  [✗] Skipped cron remediation")
        return False

def remediate_ports():
    """Fix open ports by identifying services"""
    print("\n[REMEDIATION] Checking open ports...")
    answer = input("  Do you want to see which services are listening on ports? (yes/no): ").lower()
    
    if answer == "yes":
        print("  [*] Showing services with open ports:")
        subprocess.run("ss -tulnp 2>/dev/null | head -20", shell=True)
        return True
    else:
        print("  [✗] Skipped port investigation")
        return False

def run_remediation(results, check_names):
    """Run remediation for each check that found issues"""
    print("\n" + "=" * 60)
    print("   REMEDIATION MODULE")
    print("=" * 60)
    print("\n[*] The following issues can be fixed automatically:")
    
    remediation_functions = [
        remediate_suid_sgid,
        remediate_world_writable,
        remediate_sudoers,
        remediate_ports,
        remediate_cron,
        remediate_outdated_packages
    ]
    
    for i, result in enumerate(results):
        if result.get("score_deduction", 0) > 0:
            print(f"\n--- Issue: {check_names[i]} (Severity: {result.get('severity', 'unknown')}) ---")
            remediation_functions[i]()
    
    print("\n[✓] Remediation complete. Run the audit again to see new score.")

def main():
    print_banner()
    print("[*] Starting security audit...\n")
    
    # Run all checks and store results
    results = []
    
    suid_result = check_suid_sgid()
    results.append(suid_result)
    
    world_result = check_world_writable()
    results.append(world_result)
    
    sudoers_result = check_sudoers()
    results.append(sudoers_result)
    
    ports_result = check_open_ports()
    results.append(ports_result)
    
    cron_result = check_cron_jobs()
    results.append(cron_result)
    
    packages_result = check_outdated_packages()
    results.append(packages_result)
    
    # Calculate and display score
    final_score, total_deduction = calculate_score(results)
    print_score_summary(final_score, total_deduction, results)
    
    # Generate HTML report
    print("\n" + "=" * 60)
    print("   GENERATING HTML REPORT")
    print("=" * 60)
    report_file = generate_html_report(results, final_score, total_deduction)
    
    # Ask if user wants remediation
    print("\n" + "=" * 60)
    answer = input("\nDo you want to run remediation to fix these issues? (yes/no): ").lower()
    
    if answer == "yes":
        check_names = ["SUID/SGID files", "World-writable dirs", "Sudoers rules", 
                       "Open ports", "Cron jobs", "Outdated packages"]
        run_remediation(results, check_names)
    else:
        print("\n[*] Remediation skipped.")
    
    print("\n" + "=" * 60)
    print("[*] Audit complete.")
    print(f"[*] Open {report_file} in a browser to view the report.")

if __name__ == "__main__":
    main()