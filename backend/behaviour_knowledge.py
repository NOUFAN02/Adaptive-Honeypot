"""What attacker commands mean.

Each behaviour has:
  name        human readable name
  category    the ATT&CK tactic it belongs to (used for kill-chain stage)
  mitre       ATT&CK technique IDs (checked against the bundled dataset,
              which uses the newer Stealth / Defense Impairment tactics)
  weight      contribution to the threat score
  indicators  regular expressions matched against one simple command,
              lower-cased, after sudo/nohup/... prefixes were removed

Evidence: strong = the command alone shows the intent; medium = likely;
weak = common harmless command, the target decides the meaning.

Standard library only: this module is also imported inside Cowrie.
"""


def ind(pattern, description, evidence="strong"):
    return {"pattern": pattern, "description": description, "evidence": evidence}


READERS = r"^(cat|less|more|head|tail|grep|egrep|awk|sed|cut|strings|xxd|nl|vi|vim|nano|cp|scp|base64|tac)\b"
WRITES = r"(>|\btee\b|\bcp\b|\bmv\b|\bsed\s+-i|\bwget\b|\bcurl\b)"


BEHAVIOUR_KNOWLEDGE = {

    # ------------------------------------------------------------------
    # DISCOVERY
    # ------------------------------------------------------------------

    "system_information_discovery": {
        "name": "System Information Discovery",
        "category": "Discovery",
        "mitre": ["T1082"],
        "weight": 4,
        "indicators": [
            ind(r"^uname\b", "Operating system / kernel query"),
            ind(r"^hostnamectl\b", "Host and OS details query"),
            ind(r"^hostname$|^hostname\s+-", "Hostname discovery", "medium"),
            ind(r"^lscpu\b", "CPU information discovery"),
            ind(r"^lsb_release\b", "Linux distribution discovery"),
            ind(r"^(nproc|lsblk|lspci|lsusb|dmidecode|arch|getconf)\b", "Hardware discovery"),
            ind(r"^(free|df|uptime|vmstat)\b", "Resource discovery", "medium"),
            ind(READERS + r".*(/etc/[\w.-]*release|/etc/issue|/proc/(cpuinfo|meminfo|version))",
                "Reading OS / hardware description files"),
        ],
    },

    "virtualisation_check": {
        "name": "Virtualisation / Honeypot Check",
        "category": "Discovery",
        "mitre": ["T1497.001"],
        "weight": 10,
        "indicators": [
            ind(r"/proc/1/cgroup|/\.dockerenv|/sys/class/dmi|/proc/scsi|/sys/hypervisor",
                "Checking for containers, VMs or honeypots"),
            ind(r"^(systemd-detect-virt|virt-what|imvirt)\b", "Detecting virtualisation"),
            ind(r"cowrie|honeypot|kippo", "Looking for honeypot artefacts"),
        ],
    },

    "user_identity_discovery": {
        "name": "User Identity Discovery",
        "category": "Discovery",
        "mitre": ["T1033"],
        "weight": 3,
        "indicators": [
            ind(r"^whoami\b", "Discovering the current username"),
            ind(r"^id\b", "Discovering user ID and group membership"),
            ind(r"^(w|who|users|last|lastlog|finger)\b", "Discovering logged-in users", "medium"),
            ind(r"^echo\s+\$\{?(user|logname|uid)\b", "Printing the current user"),
        ],
    },

    "account_enumeration": {
        "name": "Account Enumeration",
        "category": "Discovery",
        "mitre": ["T1087.001"],
        "weight": 5,
        "indicators": [
            ind(READERS + r".*/etc/passwd\b", "Reading the local user account database"),
            ind(r"^getent\s+passwd\b", "Querying user accounts"),
            ind(r"^compgen\s+-u\b", "Listing user accounts"),
            ind(r"^ls\b.*\s/home/?$|^ls\s+/home\b", "Listing home directories", "medium"),
        ],
    },

    "group_discovery": {
        "name": "Group Discovery",
        "category": "Discovery",
        "mitre": ["T1069.001"],
        "weight": 3,
        "indicators": [
            ind(READERS + r".*/etc/group\b", "Reading local group information"),
            ind(r"^getent\s+group\b", "Querying local groups"),
            ind(r"^groups\b", "Listing group membership", "medium"),
        ],
    },

    "password_policy_discovery": {
        "name": "Password Policy Discovery",
        "category": "Discovery",
        "mitre": ["T1201"],
        "weight": 4,
        "indicators": [
            ind(READERS + r".*(/etc/login\.defs|/etc/pam\.d|/etc/security/pwquality)", "Reading password policy"),
            ind(r"^chage\s+-l\b", "Querying password ageing"),
        ],
    },

    "network_configuration_discovery": {
        "name": "Network Configuration Discovery",
        "category": "Discovery",
        "mitre": ["T1016"],
        "weight": 4,
        "indicators": [
            ind(r"^ip\s+(a|addr|address|r|route|link|neigh|-\d|-br)\b", "Inspecting network configuration"),
            ind(r"^(ifconfig|route|iwconfig|nmcli|netplan)\b", "Inspecting network interfaces"),
            ind(r"^arp\b", "Inspecting ARP table", "medium"),
            ind(READERS + r".*(/etc/resolv\.conf|/etc/network/|/etc/sysconfig/network)", "Reading network settings"),
            ind(r"(ifconfig\.me|ipinfo\.io|icanhazip|api\.ipify|checkip\.|ip-api\.com|myip)",
                "Looking up the public IP address"),
        ],
    },

    "network_connection_discovery": {
        "name": "Network Connection Discovery",
        "category": "Discovery",
        "mitre": ["T1049"],
        "weight": 4,
        "indicators": [
            ind(r"^netstat\b", "Inspecting network connections"),
            ind(r"^ss\b", "Inspecting sockets"),
            ind(r"^lsof\b.*-i", "Listing open network files"),
        ],
    },

    "remote_system_discovery": {
        "name": "Remote System Discovery",
        "category": "Discovery",
        "mitre": ["T1018"],
        "weight": 8,
        "indicators": [
            ind(r"^(ping|fping|nmap|masscan|zmap|arp-scan|nbtscan|traceroute)\b", "Probing other hosts"),
            ind(READERS + r".*(/etc/hosts\b|known_hosts)", "Reading lists of known hosts"),
            ind(r"^nc\b.*\s-[a-z]*z", "Port scanning with netcat"),
        ],
    },

    "process_discovery": {
        "name": "Process Discovery",
        "category": "Discovery",
        "mitre": ["T1057"],
        "weight": 3,
        "indicators": [
            ind(r"^(ps|top|htop|pgrep|pstree|pidof)\b", "Listing running processes"),
            ind(r"^ls\b.*/proc\b", "Listing /proc", "medium"),
        ],
    },

    "software_discovery": {
        "name": "Software Discovery",
        "category": "Discovery",
        "mitre": ["T1518"],
        "weight": 3,
        "indicators": [
            ind(r"^(dpkg\s+-l|rpm\s+-qa|apt\s+list|yum\s+list|pip3?\s+list|snap\s+list)", "Listing installed packages"),
            ind(r"^(which|whereis|type)\b|^command\s+-v\b", "Checking whether tools are installed", "medium"),
        ],
    },

    "security_software_discovery": {
        "name": "Security Software Discovery",
        "category": "Discovery",
        "mitre": ["T1518.001"],
        "weight": 8,
        "indicators": [
            ind(r"(clamav|ossec|wazuh|falco|auditd|snort|suricata|crowdstrike|falcon-sensor|sentinel|aliyun|aegis|qcloud|yunjing|bcm-agent|selinux|apparmor)",
                "Looking for security tools"),
            ind(r"^getenforce\b|^sestatus\b", "Checking SELinux"),
        ],
    },

    "system_service_discovery": {
        "name": "System Service Discovery",
        "category": "Discovery",
        "mitre": ["T1007"],
        "weight": 3,
        "indicators": [
            ind(r"^systemctl\s+(list-units|list-unit-files|status)\b|^systemctl$", "Listing services"),
            ind(r"^service\s+--status-all|^chkconfig\s+--list", "Listing services"),
        ],
    },

    "system_time_discovery": {
        "name": "System Time Discovery",
        "category": "Discovery",
        "mitre": ["T1124"],
        "weight": 1,
        "indicators": [
            ind(r"^(date|timedatectl)\b", "Checking system time", "medium"),
        ],
    },

    "file_and_directory_discovery": {
        "name": "File and Directory Discovery",
        "category": "Discovery",
        "mitre": ["T1083"],
        "weight": 2,
        "indicators": [
            ind(r"^ls\b|^dir\b", "Listing directory contents", "medium"),
            ind(r"^(find|locate|mlocate)\b", "Searching the filesystem"),
            ind(r"^(tree|du|stat|file)\b", "Exploring files and directories", "medium"),
            ind(r"^pwd\b", "Discovering the current directory", "weak"),
        ],
    },

    "file_inspection": {
        "name": "File Inspection",
        "category": "Discovery",
        "mitre": [],
        "weight": 1,
        "indicators": [
            ind(r"^(cat|less|more|head|tail|strings|xxd|od|nl|tac)\b", "Reading file contents", "weak"),
        ],
    },

    # ------------------------------------------------------------------
    # CREDENTIAL ACCESS
    # ------------------------------------------------------------------

    "os_credential_dumping": {
        "name": "Password Hash Dumping",
        "category": "Credential Access",
        "mitre": ["T1003.008"],
        "weight": 15,
        "indicators": [
            ind(r"/etc/g?shadow\b", "Attempting to read password hashes"),
            ind(r"^unshadow\b", "Preparing hashes for cracking"),
        ],
    },

    "credential_hunting": {
        "name": "Credential Hunting",
        "category": "Credential Access",
        "mitre": ["T1552.001"],
        "weight": 15,
        "indicators": [
            ind(r"(\.aws/credentials|\.env\b|wp-config\.php|\.git-credentials|\.netrc|\.pgpass|\.my\.cnf|\.docker/config\.json|\.kube/config|credentials\.(json|xml|ya?ml))",
                "Reading files that usually hold passwords or API keys"),
            ind(r"^(grep|egrep|rg|ack)\b.*(-r|-R|--recursive).*(pass|pwd|secret|token|api_?key|credential)",
                "Searching files for passwords"),
            ind(r"^find\b.*(pass|cred|secret|\.env|\.kdbx|\.config|backup|\.sql)",
                "Searching for credential or backup files"),
        ],
    },

    "private_key_hunting": {
        "name": "Private Key Hunting",
        "category": "Credential Access",
        "mitre": ["T1552.004"],
        "weight": 15,
        "indicators": [
            ind(r"(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem\b|\.ppk\b|\.key\b|private[_-]?key)",
                "Looking for private keys"),
            ind(r"^ls\b.*\.ssh", "Listing SSH key directory", "medium"),
            ind(READERS + r".*(authorized_keys|\.ssh/config)", "Inspecting SSH configuration", "medium"),
        ],
    },

    "history_hunting": {
        "name": "Shell History Hunting",
        "category": "Credential Access",
        "mitre": ["T1552.003"],
        "weight": 12,
        "indicators": [
            ind(READERS + r".*\.(bash|zsh|sh|ash|mysql|psql|python)_history", "Reading shell history for secrets"),
            ind(r"^history(\s+\d+)?$", "Viewing command history", "medium"),
        ],
    },

    # ------------------------------------------------------------------
    # EXECUTION / COMMAND AND CONTROL
    # ------------------------------------------------------------------

    "ingress_tool_transfer": {
        "name": "Tool / Malware Download",
        "category": "Command and Control",
        "mitre": ["T1105"],
        "weight": 20,
        "indicators": [
            ind(r"^(wget|curl|fetch|aria2c)\b.*(https?|ftp)://", "Downloading a file from the internet"),
            ind(r"^(tftp|ftpget|ftp|lftp)\b", "Downloading with TFTP / FTP"),
            ind(r"^git\s+clone\b", "Cloning a code repository"),
            ind(r"^(python[23]?|perl|php|ruby)\b.*(urllib|requests|lwp|http://|https://|file_get_contents)",
                "Downloading with a script interpreter"),
            ind(r"^(wget|curl)\b", "Using a download tool", "medium"),
        ],
    },

    "command_execution": {
        "name": "Script / Binary Execution",
        "category": "Execution",
        "mitre": ["T1059.004"],
        "weight": 15,
        "indicators": [
            ind(r"^\./\S+", "Running a file from the current directory"),
            ind(r"^(sh|bash|dash|zsh|ash|ksh|source|\.)\s+\S+", "Running a shell script"),
            ind(r"^/(tmp|var/tmp|dev/shm|run)/\S+", "Running a file from a temporary directory"),
            ind(r"^perl\s+(-e|\S+\.pl)", "Running a Perl script"),
        ],
    },

    "python_execution": {
        "name": "Python Execution",
        "category": "Execution",
        "mitre": ["T1059.006"],
        "weight": 12,
        "indicators": [
            ind(r"^python[23]?(\.\d+)?\s+(-c|\S+\.py)", "Running Python code"),
        ],
    },

    "permission_modification": {
        "name": "File Permission Modification",
        "category": "Defense Impairment",
        "mitre": ["T1222.002"],
        "weight": 8,
        "indicators": [
            ind(r"^chmod\s+.*(\+x|[0-7]?7[0-7][0-7]|\+s|u\+s)", "Making a file executable or setuid"),
            ind(r"^chattr\b", "Changing immutable file attributes"),
            ind(r"^(chmod|chown)\b", "Changing file permissions", "medium"),
        ],
    },

    # ------------------------------------------------------------------
    # PERSISTENCE
    # ------------------------------------------------------------------

    "ssh_key_persistence": {
        "name": "SSH Key Backdoor",
        "category": "Persistence",
        "mitre": ["T1098.004"],
        "weight": 25,
        "indicators": [
            ind(WRITES + r".*authorized_keys", "Adding an SSH key to keep access"),
            ind(r"authorized_keys.*>", "Adding an SSH key to keep access"),
        ],
    },

    "cron_persistence": {
        "name": "Cron Job Persistence",
        "category": "Persistence",
        "mitre": ["T1053.003"],
        "weight": 20,
        "indicators": [
            ind(r"^crontab\s+(?!-l\b)\S+", "Installing a cron job"),
            ind(WRITES + r".*(/etc/cron|/var/spool/cron)", "Writing a cron job file"),
            ind(r"^crontab\s+-l\b", "Listing cron jobs", "medium"),
            ind(READERS + r".*(/etc/cron|/var/spool/cron)", "Reading scheduled jobs", "medium"),
        ],
    },

    "service_persistence": {
        "name": "Systemd Service Persistence",
        "category": "Persistence",
        "mitre": ["T1543.002"],
        "weight": 20,
        "indicators": [
            ind(r"^systemctl\s+(enable|daemon-reload)\b", "Enabling a service at boot"),
            ind(WRITES + r".*/(etc|lib)/systemd/system/", "Writing a systemd unit"),
            ind(r"^update-rc\.d\b|^chkconfig\s+\S+\s+on", "Enabling an init script"),
        ],
    },

    "rc_script_persistence": {
        "name": "RC Script Persistence",
        "category": "Persistence",
        "mitre": ["T1037.004"],
        "weight": 20,
        "indicators": [
            ind(WRITES + r".*(/etc/rc\.local|/etc/init\.d/)", "Adding a boot script"),
        ],
    },

    "shell_config_persistence": {
        "name": "Shell Profile Persistence",
        "category": "Persistence",
        "mitre": ["T1546.004"],
        "weight": 18,
        "indicators": [
            ind(WRITES + r".*(\.bashrc|\.bash_profile|\.profile|\.zshrc|/etc/profile|/etc/bash\.bashrc)",
                "Adding commands that run at every login"),
        ],
    },

    "account_creation": {
        "name": "Account Creation",
        "category": "Persistence",
        "mitre": ["T1136.001"],
        "weight": 20,
        "indicators": [
            ind(r"^(useradd|adduser)\b", "Creating a new local account"),
            ind(WRITES + r".*/etc/passwd", "Writing directly to /etc/passwd"),
        ],
    },

    "account_manipulation": {
        "name": "Account Manipulation",
        "category": "Persistence",
        "mitre": ["T1098"],
        "weight": 20,
        "indicators": [
            ind(r"^(passwd|chpasswd|usermod|gpasswd)\b", "Changing account passwords or groups"),
        ],
    },

    # ------------------------------------------------------------------
    # PRIVILEGE ESCALATION
    # ------------------------------------------------------------------

    "sudo_abuse": {
        "name": "Sudo Privilege Check",
        "category": "Privilege Escalation",
        "mitre": ["T1548.003"],
        "weight": 10,
        "indicators": [
            ind(r"^sudo\s+-[lv]", "Checking sudo rights"),
            ind(r"/etc/sudoers", "Inspecting sudo configuration"),
        ],
    },

    "setuid_discovery": {
        "name": "Setuid Binary Search",
        "category": "Privilege Escalation",
        "mitre": ["T1548.001"],
        "weight": 12,
        "indicators": [
            ind(r"^find\b.*-perm\s+[-/]?(4000|2000|6000|u=s|g=s)", "Searching for setuid binaries"),
            ind(r"^getcap\b", "Searching for file capabilities"),
        ],
    },

    "container_escape": {
        "name": "Container Escape Attempt",
        "category": "Privilege Escalation",
        "mitre": ["T1611"],
        "weight": 20,
        "indicators": [
            ind(r"docker\.sock|^nsenter\b|/proc/1/root|release_agent", "Trying to break out of a container"),
        ],
    },

    # ------------------------------------------------------------------
    # STEALTH / DEFENSE IMPAIRMENT
    # ------------------------------------------------------------------

    "prevent_history_logging": {
        "name": "Disable History Logging",
        "category": "Stealth",
        "mitre": ["T1690"],
        "weight": 15,
        "indicators": [
            ind(r"(unset\s+histfile|histfile=/dev/null|histsize=0|histfilesize=0|set\s+\+o\s+history)",
                "Stopping the shell from recording commands"),
        ],
    },

    "clear_history": {
        "name": "Clear Command History",
        "category": "Stealth",
        "mitre": ["T1070.003"],
        "weight": 15,
        "indicators": [
            ind(r"^history\s+-[cw]", "Clearing shell history"),
            ind(r"(^rm|^shred|>|^truncate|^ln\s+-sf?\s+/dev/null).*_history", "Deleting shell history files"),
        ],
    },

    "clear_logs": {
        "name": "Clear System Logs",
        "category": "Stealth",
        "mitre": ["T1685.006"],
        "weight": 20,
        "indicators": [
            ind(r"(^rm|^shred|^truncate|>).*/var/log", "Deleting or emptying system logs"),
            ind(r"(^rm|^shred|^truncate|>).*(wtmp|btmp|utmp|/lastlog)\b|^journalctl\s+--(vacuum|rotate)",
                "Erasing login records"),
        ],
    },

    "file_deletion": {
        "name": "File Deletion",
        "category": "Stealth",
        "mitre": ["T1070.004"],
        "weight": 5,
        "indicators": [
            ind(r"^shred\b", "Securely deleting files"),
            ind(r"^rm\b", "Deleting files", "medium"),
        ],
    },

    "hidden_artifacts": {
        "name": "Hidden Files and Directories",
        "category": "Stealth",
        "mitre": ["T1564.001"],
        "weight": 8,
        "indicators": [
            ind(r"^mkdir\b(?!.*\.ssh)(.*\s|.*/)\.[a-z0-9]", "Creating a hidden directory", "medium"),
            ind(r"^(cp|mv)\b(?!.*\.ssh).*\s\S*/\.[a-z0-9][^/\s]*$", "Moving a file to a hidden name", "medium"),
        ],
    },

    "disable_firewall": {
        "name": "Disable Firewall",
        "category": "Defense Impairment",
        "mitre": ["T1686"],
        "weight": 18,
        "indicators": [
            ind(r"^iptables\s+(-f|--flush|-x|-p\s+\w+\s+accept)|^ufw\s+disable|^(systemctl|service)\s+.*(stop|disable).*(firewalld|ufw|iptables)|^(firewalld|iptables|ufw)\s+stop",
                "Turning off the firewall"),
        ],
    },

    "disable_security_tools": {
        "name": "Disable Security Tools",
        "category": "Defense Impairment",
        "mitre": ["T1685"],
        "weight": 20,
        "indicators": [
            ind(r"^setenforce\s+0|selinux=disabled", "Disabling SELinux"),
            ind(r"^(systemctl|service|pkill|killall|kill)\b.*(auditd|apparmor|aliyun|aegis|qcloud|bcm-agent|wazuh|ossec|falco|clamav|cloudmonitor)",
                "Stopping security software"),
        ],
    },

    # ------------------------------------------------------------------
    # LATERAL MOVEMENT / COLLECTION / EXFILTRATION / IMPACT
    # ------------------------------------------------------------------

    "lateral_movement_ssh": {
        "name": "Lateral Movement over SSH",
        "category": "Lateral Movement",
        "mitre": ["T1021.004"],
        "weight": 22,
        "indicators": [
            ind(r"^sshpass\b", "Scripted SSH login to another host"),
            ind(r"^ssh\b.*(@|\s\d{1,3}(\.\d{1,3}){3}\b|\s[a-z][\w.-]+$)", "Connecting to another host over SSH"),
            ind(r"^(scp|rsync)\b.*\S+@\S+:", "Copying files to or from another host", "medium"),
        ],
    },

    "proxy_tunnel": {
        "name": "Proxy / Tunnel",
        "category": "Command and Control",
        "mitre": ["T1090"],
        "weight": 24,
        "indicators": [
            ind(r"^ssh\b.*\s-[a-z]*[dlr]\s|^socat\b|^(ngrok|frpc|chisel|gost|proxychains)\b", "Setting up a tunnel or proxy"),
        ],
    },

    "archive_collection": {
        "name": "Archiving Collected Data",
        "category": "Collection",
        "mitre": ["T1560.001"],
        "weight": 10,
        "indicators": [
            ind(r"^tar\s+-?[a-z]*c[a-z]*\b|^zip\b|^7z\s+a\b|^rar\s+a\b", "Packing files into an archive"),
            ind(r"^(gzip|bzip2|xz)\b", "Compressing files", "medium"),
        ],
    },

    "exfiltration": {
        "name": "Data Exfiltration",
        "category": "Exfiltration",
        "mitre": ["T1048"],
        "weight": 22,
        "indicators": [
            ind(r"^curl\b.*(\s-t\s|--upload-file|\s-f\s+\S*=@|--data-binary\s+@|\s-d\s+@)", "Uploading a file with curl"),
            ind(r"^(nc|ncat|netcat)\b.*<\s*\S+", "Sending a file with netcat"),
            ind(r"^(ncftpput|ftp-upload)\b", "Uploading a file over FTP"),
        ],
    },

    "cryptomining": {
        "name": "Crypto-mining",
        "category": "Impact",
        "mitre": ["T1496"],
        "weight": 25,
        "indicators": [
            ind(r"(xmrig|minerd|cpuminer|xmr-stak|stratum\+tcp|nicehash|monero|cryptonight|randomx|--donate-level|supportxmr|minexmr|c3pool|kdevtmpfsi|kinsing|nanopool)",
                "Running or configuring a crypto-currency miner"),
        ],
    },

    "data_destruction": {
        "name": "Data Destruction",
        "category": "Impact",
        "mitre": ["T1485"],
        "weight": 30,
        "indicators": [
            ind(r"^rm\s+-[a-z]*r[a-z]*\s+(--no-preserve-root\s+)?/(\*)?$", "Deleting the entire filesystem"),
            ind(r"^dd\b.*of=/dev/(sd|hd|vd|nvme)|^mkfs\b|^shred\b.*/dev/", "Overwriting a disk"),
        ],
    },

    "service_stop": {
        "name": "Service Stop",
        "category": "Impact",
        "mitre": ["T1489"],
        "weight": 12,
        "indicators": [
            ind(r"^kill\s+-9\s+-1\b", "Killing every process"),
            ind(r"^(systemctl|service)\s+(stop|kill)\b|^(pkill|killall)\b", "Stopping services or processes", "medium"),
        ],
    },
}


# Tactics in rough kill-chain order, used to describe how far an attack got.
STAGE_ORDER = [
    "Discovery",
    "Credential Access",
    "Stealth",
    "Defense Impairment",
    "Command and Control",
    "Execution",
    "Privilege Escalation",
    "Persistence",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
]
