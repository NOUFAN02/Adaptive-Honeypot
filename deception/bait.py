"""Bait content: fake credentials, keys, backups and breadcrumbs.

Every secret is generated fresh for each session (a *honeytoken*) and
registered, so if it is ever read, typed or used to log in we know exactly
which session it was stolen from. The fake internal network addresses are
random per session too, so even following a breadcrumb identifies the source.

All organisation, host and person names are invented.
"""

import base64
import datetime
import random
import secrets
import string

DOMAIN = "corp.local"


def _rand(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _password():
    words = ["Winter", "Summer", "Spring", "Autumn", "Backup", "Prod", "Deploy", "Admin"]
    return f"{random.choice(words)}{random.randint(2019, 2026)}!{_rand(string.ascii_letters + string.digits, 4)}"


class BaitKit:
    """All bait for one session. Values are created once and reused, so the
    story stays consistent: the password in .bash_history is the same one
    as in the .env file and in the database backup."""

    def __init__(self, session_id, hostname):
        self.session_id = session_id
        self.hostname = hostname
        self.tokens = []                 # [{token_id, token_type, value, location}]

        # Private network the server pretends to belong to.
        third = random.randint(10, 250)
        self.db_ip = f"10.20.{third}.{random.randint(10, 60)}"
        self.backup_ip = f"10.20.{third}.{random.randint(61, 120)}"
        self.git_ip = f"10.20.{third}.{random.randint(121, 200)}"

        self.db_user = "app_prod"
        self.db_password = _password()
        self.backup_user = "backup"
        self.aws_key_id = "AKIA" + _rand(string.ascii_uppercase + "234567", 16)
        self.aws_secret = _rand(string.ascii_letters + string.digits + "/+", 40)
        self.s3_bucket = f"corp-db-backups-{_rand(string.ascii_lowercase + string.digits, 6)}"
        self.api_token = "tok_" + _rand(string.ascii_lowercase + string.digits, 28)
        self.admin_password = _password()
        self.root_mysql_password = _password()

        now = datetime.datetime.now()
        self.backup_date = (now - datetime.timedelta(days=random.randint(1, 4))).strftime("%Y-%m-%d")

    # ------------------------------------------------------------------

    def register(self, token_type, value, location):
        """One honeytoken per unique value; a value planted in several files
        keeps one identity and lists every location."""
        for token in self.tokens:
            if token["value"] == value:
                if location not in token["locations"]:
                    token["locations"].append(location)
                    token["location"] = ", ".join(token["locations"])
                return token
        token = {
            "token_id": secrets.token_hex(6),
            "token_type": token_type,
            "value": value,
            "location": location,
            "locations": [location],
        }
        self.tokens.append(token)
        return token

    # ------------------------------------------------------------------
    # File contents. Each returns (bytes, [tokens registered]).
    # ------------------------------------------------------------------

    def aws_credentials(self, location):
        t1 = self.register("aws_access_key", self.aws_key_id, location)
        t2 = self.register("aws_secret_key", self.aws_secret, location)
        text = (
            "[default]\n"
            f"aws_access_key_id = {self.aws_key_id}\n"
            f"aws_secret_access_key = {self.aws_secret}\n"
            "region = eu-west-1\n\n"
            "[backup]\n"
            f"aws_access_key_id = {self.aws_key_id}\n"
            f"aws_secret_access_key = {self.aws_secret}\n"
            "region = eu-west-1\n"
        )
        return text.encode(), [t1, t2]

    def dotenv(self, location):
        t1 = self.register("db_password", self.db_password, location)
        t2 = self.register("api_token", self.api_token, location)
        t3 = self.register("internal_host", self.db_ip, location)
        text = (
            "APP_NAME=corp-portal\n"
            "APP_ENV=production\n"
            "APP_DEBUG=false\n"
            f"APP_URL=https://portal.{DOMAIN}\n\n"
            "DB_CONNECTION=mysql\n"
            f"DB_HOST={self.db_ip}\n"
            "DB_PORT=3306\n"
            "DB_DATABASE=portal_prod\n"
            f"DB_USERNAME={self.db_user}\n"
            f"DB_PASSWORD={self.db_password}\n\n"
            "REDIS_HOST=127.0.0.1\n"
            f"INTERNAL_API_TOKEN={self.api_token}\n"
            f"BACKUP_BUCKET=s3://{self.s3_bucket}\n"
        )
        return text.encode(), [t1, t2, t3]

    def ssh_private_key(self, location):
        token = self.register("ssh_key", location.rsplit("/", 1)[-1], location)
        body = base64.b64encode(
            b"openssh-key-v1\x00" + secrets.token_bytes(1650)
        ).decode()
        lines = [body[i : i + 70] for i in range(0, len(body), 70)]
        text = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + "\n".join(lines)
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        return text.encode(), [token]

    def ssh_config(self, location, key_path):
        t1 = self.register("internal_host", self.backup_ip, location)
        t2 = self.register("internal_host", self.git_ip, location)
        text = (
            "Host backup-srv\n"
            f"    HostName {self.backup_ip}\n"
            f"    User {self.backup_user}\n"
            f"    IdentityFile {key_path}\n\n"
            f"Host git.{DOMAIN}\n"
            f"    HostName {self.git_ip}\n"
            "    User git\n"
            f"    IdentityFile {key_path}\n"
        )
        return text.encode(), [t1, t2]

    def known_hosts(self, location):
        t = self.register("internal_host", self.db_ip, location)
        lines = []
        for ip in (self.db_ip, self.backup_ip, self.git_ip):
            key = base64.b64encode(secrets.token_bytes(51)).decode()
            lines.append(f"{ip} ecdsa-sha2-nistp256 {key}")
        return ("\n".join(lines) + "\n").encode(), [t]

    def bash_history(self, location, key_path):
        t1 = self.register("db_password", self.db_password, location)
        t2 = self.register("internal_host", self.backup_ip, location)
        t3 = self.register("s3_bucket", self.s3_bucket, location)
        lines = [
            "cd /var/www/html",
            "git pull origin main",
            "vim .env",
            "systemctl restart php8.1-fpm",
            f"mysql -h {self.db_ip} -u {self.db_user} -p'{self.db_password}' portal_prod",
            f"mysqldump -h {self.db_ip} -u {self.db_user} -p'{self.db_password}' portal_prod > /var/backups/db_backup_{self.backup_date}.sql",
            f"ssh -i {key_path} {self.backup_user}@{self.backup_ip}",
            f"aws s3 cp /var/backups/db_backup_{self.backup_date}.sql s3://{self.s3_bucket}/",
            "df -h",
            "tail -f /var/log/nginx/error.log",
            "crontab -l",
            "exit",
        ]
        return ("\n".join(lines) + "\n").encode(), [t1, t2, t3]

    def db_backup(self, location):
        t1 = self.register("web_admin_password", self.admin_password, location)
        t2 = self.register("api_token", self.api_token, location)
        rows = []
        first = ["james", "maria", "liam", "sofia", "noah", "ava", "omar", "chen"]
        for i, name in enumerate(first, start=2):
            rows.append(
                f"({i},'{name}.{random.choice(['k', 'r', 's', 't'])}@{DOMAIN}',"
                f"'$2y$10${_rand(string.ascii_letters + string.digits + './', 53)}','user')"
            )
        text = (
            f"-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: {self.db_ip}    Database: portal_prod\n"
            "-- ------------------------------------------------------\n\n"
            "CREATE TABLE `users` (\n  `id` int NOT NULL AUTO_INCREMENT,\n  `email` varchar(255),\n"
            "  `password` varchar(255),\n  `role` varchar(32),\n  PRIMARY KEY (`id`)\n);\n\n"
            "INSERT INTO `users` VALUES "
            f"(1,'admin@{DOMAIN}','$2y$10${_rand(string.ascii_letters + string.digits + './', 53)}','admin'),"
            + ",".join(rows)
            + ";\n\n"
            "-- temporary: plain password for the migration script, remove after release\n"
            f"-- admin@{DOMAIN} / {self.admin_password}\n\n"
            "CREATE TABLE `api_tokens` (\n  `id` int NOT NULL,\n  `token` varchar(64),\n  `scope` varchar(64)\n);\n"
            f"INSERT INTO `api_tokens` VALUES (1,'{self.api_token}','internal:full');\n"
        )
        return text.encode(), [t1, t2]

    def customers_csv(self, location):
        header = "customer_id,name,email,country,lifetime_value\n"
        names = ["A. Novak", "B. Okafor", "C. Lindqvist", "D. Moreau", "E. Tanaka", "F. Rossi"]
        rows = "".join(
            f"{1000 + i},{n},{n.split()[-1].lower()}{i}@example.com,{random.choice(['DE', 'FR', 'NL', 'SE', 'IT'])},{random.randint(200, 9000)}\n"
            for i, n in enumerate(names)
        )
        return (header + rows).encode(), []

    def admin_notes(self, location):
        t = self.register("web_admin_password", self.admin_password, location)
        text = (
            "TODO before go-live\n"
            "-------------------\n"
            "- rotate DB password (still the one from staging!)\n"
            f"- portal admin login: admin@{DOMAIN} / {self.admin_password}\n"
            f"- backups go to backup-srv ({self.backup_ip}) every night, key in /root/.ssh\n"
            "- remove old deploy user\n"
        )
        return text.encode(), [t]

    def backup_script(self, location):
        t = self.register("db_password", self.root_mysql_password, location)
        text = (
            "#!/bin/bash\n"
            "# Nightly database backup - runs as root from /etc/cron.d/db-backup\n"
            f"export MYSQL_PWD='{self.root_mysql_password}'\n"
            f"mysqldump -h {self.db_ip} -u root --all-databases | gzip > /var/backups/full_$(date +%F).sql.gz\n"
            f"scp /var/backups/full_$(date +%F).sql.gz {self.backup_user}@{self.backup_ip}:/srv/backups/\n"
        )
        return text.encode(), [t]

    def cron_entry(self, location, script_path):
        text = f"# nightly DB backup\n15 2 * * * root {script_path} >/dev/null 2>&1\n"
        return text.encode(), []

    def hosts_lines(self, location):
        t = self.register("internal_host", self.db_ip, location)
        text = (
            f"\n# internal services\n{self.db_ip}\tdb-prod-01.{DOMAIN} db-prod-01\n"
            f"{self.backup_ip}\tbackup-srv.{DOMAIN} backup-srv\n"
            f"{self.git_ip}\tgit.{DOMAIN}\n"
        )
        return text.encode(), [t]
