# T1505.003 — Web Shell File Created by Web Server Process

| Field | Value |
|-------|-------|
| **Technique** | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) |
| **Tactic** | Persistence |
| **Severity** | Critical |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 11 (file_event) |

## Detection Logic

This rule detects the creation of web-accessible script files (.asp, .aspx, .php, .jsp, .cfm, .ashx, .asmx) by web server worker processes (w3wp.exe for IIS, httpd.exe for Apache, nginx.exe, php-cgi.exe). Under normal operation, web server processes write log files and cache data but should not create new server-side script files in the web root. File creation of executable web scripts by the server process indicates a web shell upload or server-side code execution exploitation.

Requires Sysmon with file creation logging (EventID 11) targeting web root directories.

## Attack Scenario

An attacker exploits an unrestricted file upload vulnerability in a web application to upload a PHP web shell (`cmd.php`). The upload is processed by the web server worker process (w3wp.exe), which writes the file to the web root. The attacker can then access `https://target.corp.com/uploads/cmd.php?cmd=whoami` to execute arbitrary OS commands with the web server's identity.

Commonly observed web shell file names: `error_handler.aspx`, `jquery.aspx`, `test.php`, `upload.php`, `cmd.aspx`.

## False Positives

- **CMS auto-updates**: WordPress, Drupal, or Joomla updating their own plugin/theme PHP files via the web interface. Consider monitoring for file creation outside expected CMS directories.
- **Web application deployments**: CI/CD pipelines that deploy web application files via the web server process itself. Whitelist specific deployment paths and CI/CD service accounts.
- **Legitimate upload processing**: Applications that process and store uploaded content as server-side files. Whitelist specific upload directories if they are non-executable.

## Response Actions

1. **Immediately quarantine the web server** or block external access while investigating.
2. **Identify and delete the web shell** file from the web root.
3. **Review IIS/Apache access logs** for requests to the web shell path — identify all attacker IP addresses and commands executed.
4. **Check what commands were executed** via the web shell by reviewing process creation events (Sysmon EventID 1) with `ParentImage` = `w3wp.exe`.
5. **Identify the upload vector** — review HTTP POST requests in access logs before the file creation timestamp.
6. **Patch the upload vulnerability** before bringing the server back online.
7. **Reset all credentials** accessible from the web server (database passwords, API keys in web.config).

## References

- [MITRE ATT&CK T1505.003](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft Security: Web shell attacks](https://www.microsoft.com/en-us/security/blog/2021/02/11/web-shell-attacks-continue-to-rise/)
- [SigmaHQ: Web shell creation detection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_webshell_creation_detect.yml)
