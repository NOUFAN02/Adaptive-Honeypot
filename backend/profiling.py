"""Attacker profiling: intent, kill-chain stage, threat score, engagement level.

The same SessionProfile is used live inside Cowrie (to choose how much
deception to deploy) and by the backend (to fill the sessions table), so
both sides always agree on how an attacker is judged.

Standard library only: this module is also imported inside Cowrie.
"""

from backend.behaviour_knowledge import BEHAVIOUR_KNOWLEDGE, STAGE_ORDER

# Engagement levels used by the deception policy.
LEVEL_OBSERVE = 0   # nothing typed yet
LEVEL_BASIC = 1     # consistency fixes only (e.g. hide container artefacts)
LEVEL_BAIT = 2      # credential bait and tempting files
LEVEL_DEEP = 3      # internal-network breadcrumbs and pivot lures

LEVEL_NAMES = {0: "Observe", 1: "Basic", 2: "Bait", 3: "Deep"}


class SessionProfile:

    def __init__(self, session_id=None, src_ip=None):
        self.session_id = session_id
        self.src_ip = src_ip
        self.client_version = None
        self.login_success = False
        self.failed_logins = 0
        self.command_lines = []
        self.behaviours = {}            # behaviour_key -> count
        self.categories = set()
        self.downloads = 0
        self.baits_accessed = 0
        self.tokens_used = 0
        self.direct_tcpip = 0
        self.previous_sessions = 0      # sessions seen earlier from this IP
        self.previous_max_level = 0

    # ------------------------------------------------------------------
    # Feeding observations
    # ------------------------------------------------------------------

    def add_command(self, timestamp, line, classifications):
        self.command_lines.append(line)
        for c in classifications:
            key = c["behaviour_key"]
            if key == "unclassified":
                continue
            self.behaviours[key] = self.behaviours.get(key, 0) + 1
            if c.get("category"):
                self.categories.add(c["category"])

    # ------------------------------------------------------------------
    # Judgements
    # ------------------------------------------------------------------

    def intent(self):
        b = self.behaviours
        c = self.categories

        if "cryptomining" in b:
            return "Crypto-mining"
        if "data_destruction" in b:
            return "Destruction / sabotage"
        if "ingress_tool_transfer" in b and ("command_execution" in b or "permission_modification" in b):
            return "Malware deployment"
        if "Persistence" in c:
            return "Persistent access (backdoor)"
        if "Lateral Movement" in c or "proxy_tunnel" in b or self.direct_tcpip:
            return "Pivoting to other systems"
        if "Exfiltration" in c or "Collection" in c:
            return "Data theft"
        if "Credential Access" in c:
            return "Credential theft"
        if "ingress_tool_transfer" in b:
            return "Tool download"
        if "Discovery" in c:
            return "Reconnaissance"
        if self.failed_logins >= 3 and not self.login_success:
            return "Brute force"
        if self.failed_logins and not self.login_success:
            return "Failed login attempt"
        if self.login_success:
            return "Logged in, no activity"
        return "Connection only"

    def stage(self):
        reached = [s for s in STAGE_ORDER if s in self.categories]
        if reached:
            return reached[-1]
        if self.login_success:
            return "Initial Access"
        if self.failed_logins:
            return "Brute Force"
        return "Connection"

    def threat_score(self):
        score = 0
        for key in self.behaviours:
            score += BEHAVIOUR_KNOWLEDGE[key]["weight"]
        if self.login_success:
            score += 5
        score += min(self.failed_logins // 5, 5)
        score += min(self.baits_accessed * 10, 20)
        score += 25 if self.tokens_used else 0
        score += min(self.downloads * 5, 10)
        if self.previous_sessions:
            score += 5
        return min(score, 100)

    def engagement_level(self, max_level=LEVEL_DEEP):
        """How much deception this attacker should get right now."""

        if not self.command_lines:
            return max(LEVEL_OBSERVE, min(self.previous_max_level, max_level))

        score = self.threat_score()

        level = LEVEL_BASIC
        if score >= 15:
            level = LEVEL_BAIT
        if score >= 40 or self.baits_accessed or self.previous_max_level >= LEVEL_DEEP:
            level = LEVEL_DEEP

        # A returning attacker starts where they left off (up to Bait).
        level = max(level, min(self.previous_max_level, LEVEL_BAIT))
        return min(level, max_level)

    def summary(self):
        return {
            "intent": self.intent(),
            "stage": self.stage(),
            "threat_score": self.threat_score(),
            "engagement_level": self.engagement_level(),
        }
