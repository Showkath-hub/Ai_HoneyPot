"""
Gemini 1.5 Flash powered AI Attack Analysis Engine.
Analyzes attack payloads, maps to MITRE ATT&CK TTPs, and generates threat intelligence.
"""
import logging
import json
import re
import asyncio
from datetime import datetime, timedelta
from typing import Optional, Dict

logger = logging.getLogger("ai_analysis")

# ── MITRE ATT&CK Quick Reference ──────────────────────────────────────────────
MITRE_PATTERNS = {
    # Reconnaissance
    r"nmap|masscan|zmap|scan|port scan": ("T1046", "Network Service Discovery"),
    r"whoami|id |uname|hostname|systeminfo": ("T1082", "System Information Discovery"),
    r"ls|dir |find |locate ": ("T1083", "File and Directory Discovery"),
    r"/etc/passwd|/etc/shadow|sam ": ("T1003", "OS Credential Dumping"),
    r"ps aux|tasklist|netstat": ("T1057", "Process Discovery"),
    r"ifconfig|ipconfig|arp -": ("T1016", "System Network Configuration Discovery"),

    # Credential Access
    r"login|password|passwd|credential|auth": ("T1110", "Brute Force"),
    r"hydra|medusa|john |hashcat": ("T1110.001", "Brute Force: Password Guessing"),
    r"ssh-keyscan|authorized_keys": ("T1098.004", "SSH Authorized Keys"),

    # Execution
    r"wget |curl |fetch ": ("T1105", "Ingress Tool Transfer"),
    r"chmod \+x|chmod 777": ("T1222", "File and Directory Permissions Modification"),
    r"bash -i|/bin/sh|nc -e|ncat ": ("T1059", "Command and Scripting Interpreter"),
    r"python -c|perl -e|ruby -e": ("T1059.006", "Python Execution"),

    # Persistence
    r"crontab|\.bashrc|\.profile|rc\.local": ("T1053.005", "Scheduled Task: Cron"),
    r"useradd|adduser|net user": ("T1136", "Create Account"),
    r"ssh-keygen|id_rsa": ("T1098", "Account Manipulation"),

    # Lateral Movement
    r"ssh |scp |sftp ": ("T1021.004", "Remote Services: SSH"),
    r"rdp|xfreerdp|rdesktop": ("T1021.001", "Remote Services: RDP"),

    # C2 / Exfiltration
    r"curl.*http|wget.*http": ("T1071.001", "Web Protocols C2"),
    r"base64|xxd |hexdump": ("T1132", "Data Encoding"),
    r"tar czf|zip -r|rar ": ("T1560", "Archive Collected Data"),

    # Impact
    r"rm -rf|del /f|format": ("T1485", "Data Destruction"),
    r"cryptolocker|ransomware|encrypt": ("T1486", "Data Encrypted for Impact"),
    r"dd if=|shred ": ("T1561", "Disk Wipe"),

    # SQL Injection
    r"select.*from|union.*select|drop table|insert into": ("T1190", "Exploit Public-Facing Application"),
    r"' or '1'='1|\" or \"1\"=\"1|sqlmap": ("T1190", "SQL Injection"),
}

TOOL_PATTERNS = {
    "nmap": r"nmap|nmap scan",
    "masscan": r"masscan",
    "hydra": r"hydra",
    "metasploit": r"msf|msfconsole|meterpreter|exploit/",
    "sqlmap": r"sqlmap",
    "nikto": r"nikto",
    "burpsuite": r"burp|intruder|repeater",
    "hashcat": r"hashcat",
    "john": r"\bjohn\b.*hash|\bjohn\b.*crack",
    "wget/curl": r"wget |curl ",
    "netcat": r"\bnc\b -|ncat |netcat",
    "python": r"python -c|python3 -c",
}

class GeminiAIAnalyzer:
    """Real Gemini 1.5 Flash AI-powered attack analyzer."""

    def __init__(self):
        self._client = None
        self._available = False
        self._exhausted_until: Dict[str, datetime] = {}
        self._init_gemini()

    def _init_gemini(self):
        try:
            import google.genai as genai
            from app.core.config import settings
            key = settings.GEMINI_API_KEY
            if not key or key == "YOUR_GEMINI_API_KEY_HERE":
                logger.warning("GEMINI_API_KEY not set - falling back to Local Sentinel only")
                self._available = False
                return
            self._client = genai.Client(api_key=key)
            self._primary_model = settings.GEMINI_MODEL
            self._fallback_model = settings.GEMINI_FALLBACK_MODEL
            self._available = True
            logger.info(f"Gemini AI Engine initialized: Primary={self._primary_model}, Fallback={self._fallback_model}")
        except Exception as e:
            logger.error(f"Gemini init failed: {e}")
            self._available = False

    def _is_exhausted(self, model: str) -> bool:
        until = self._exhausted_until.get(model)
        if until and datetime.now() < until:
            return True
        return False

    def _mark_exhausted(self, model: str):
        # Cooldown for 10 minutes on 429 errors
        self._exhausted_until[model] = datetime.now() + timedelta(minutes=10)
        logger.warning(f"🚨 Model {model} marked as EXHAUSTED for 10 minutes.")

    # ── Local Heuristic Analysis (runs always, Gemini enhances it) ────────────
    def _heuristic_analyze(self, payload: str, protocol: str) -> dict:
        payload_lower = payload.lower()

        ttps = {}
        for pattern, (tid, tname) in MITRE_PATTERNS.items():
            if re.search(pattern, payload_lower):
                ttps[tid] = tname

        tool = "Unknown"
        for tname, tpattern in TOOL_PATTERNS.items():
            if re.search(tpattern, payload_lower):
                tool = tname
                break

        # Determine intent
        intent = "Unknown"
        risk = 0.3
        if any(t.startswith("T11") for t in ttps):
            intent = "Brute Force / Credential Access"
            risk = 0.85
        elif any(t in ["T1046", "T1082", "T1083", "T1057", "T1016"] for t in ttps):
            intent = "Reconnaissance"
            risk = 0.55
        elif any(t in ["T1059", "T1105", "T1222"] for t in ttps):
            intent = "Exploitation / Execution"
            risk = 0.90
        elif any(t in ["T1053.005", "T1136", "T1098"] for t in ttps):
            intent = "Persistence"
            risk = 0.88
        elif any(t in ["T1485", "T1486", "T1561"] for t in ttps):
            intent = "Impact / Destruction"
            risk = 0.99
        elif "T1190" in ttps:
            intent = "SQL Injection / Web Exploitation"
            risk = 0.80
        elif protocol in ["HTTP_ERP", "HTTP_WORDPRESS", "HTTP_PHPMYADMIN"]:
            intent = "Web Application Attack"
            risk = 0.70
        elif protocol == "MYSQL":
            intent = "Database Attack"
            risk = 0.75
        elif protocol == "RDP":
            intent = "Remote Desktop Attack"
            risk = 0.70
        elif protocol in ["SSH", "TELNET", "FTP"]:
            if not ttps:
                intent = "Credential Brute Force"
                risk = 0.65
        elif protocol == "SMTP":
            intent = "Email System Probe"
            risk = 0.50
        elif protocol == "DNS":
            intent = "DNS Reconnaissance"
            risk = 0.40

        summary = f"[Heuristic] Protocol: {protocol}. Detected intent: {intent}. "
        if ttps:
            summary += f"TTPs: {', '.join(f'{k} ({v})' for k, v in ttps.items())}. "
        if tool != "Unknown":
            summary += f"Likely tool: {tool}."

        return {
            "intent": intent,
            "risk_score": risk,
            "ttps": ttps,
            "tool": tool,
            "summary": summary,
            "confidence": 0.65,
        }

    # ── Gemini Analysis ────────────────────────────────────────────────────────
    async def _gemini_analyze(self, payload: str, protocol: str, src_ip: str, heuristic: dict) -> dict:
        if not self._available:
            return None

        # Determine which model to use
        models_to_try = [self._primary_model, self._fallback_model]
        
        prompt = f"""You are a cybersecurity SOC analyst AI. Analyze this honeypot attack event and return ONLY valid JSON.

ATTACK EVENT:
- Source IP: {src_ip}
- Protocol: {protocol}
- Payload/Command: {payload[:800]}
- Heuristic Pre-analysis: Intent={heuristic['intent']}, TTPs={list(heuristic['ttps'].keys())}

Respond with exactly this JSON structure (no markdown, no code blocks):
{{
  "intent": "one of: Reconnaissance|Brute Force|SQL Injection|Exploitation|Persistence|Lateral Movement|Exfiltration|Impact|Credential Access|Web Attack|Database Attack|Unknown",
  "summary": "2-3 sentence plain English technical summary of what the attacker is doing",
  "confidence": 0.0 to 1.0,
  "threat_level": "LOW|MEDIUM|HIGH|CRITICAL",
  "tool_guess": "most likely tool used or Unknown",
  "actor_type": "Script Kiddie|APT|Botnet|Pen Tester|Insider Threat|Unknown",
  "ttps": ["T1046 - Network Service Discovery", "T1110 - Brute Force"],
  "recommendations": ["Block IP at firewall", "Enable account lockout policy"]
}}"""

        for current_model in models_to_try:
            if self._is_exhausted(current_model):
                continue

            try:
                response = self._client.models.generate_content(
                    model=current_model,
                    contents=prompt,
                    config={"temperature": 0.2, "max_output_tokens": 512},
                )
                raw = response.text.strip()
                if raw.startswith("```"):
                    raw = re.sub(r"```(?:json)?\n?", "", raw).strip("`").strip()

                result = json.loads(raw)
                result["source"] = f"gemini-{current_model}"
                return result

            except Exception as e:
                err_str = str(e)
                if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                    logger.warning(f"⚠️ {current_model} Quota Exhausted (429).")
                    self._mark_exhausted(current_model)
                else:
                    logger.error(f"Gemini API error ({current_model}): {e}")
                
                # Move to next model
                continue

        return None

    # ── Public Interface ───────────────────────────────────────────────────────
    async def analyze_attack(self, attack, db=None):
        """
        Main entry point. Returns enriched analysis dict and updates the Attack record.
        """
        payload = str(attack.payload or "")
        protocol = str(attack.protocol or "UNKNOWN")
        src_ip = str(attack.src_ip or "0.0.0.0")

        # Always run fast heuristics first
        heuristic = self._heuristic_analyze(payload, protocol)

        # Try Gemini for richer analysis
        gemini_result = None
        if self._available:
            gemini_result = await self._gemini_analyze(payload, protocol, src_ip, heuristic)

        # Merge Logic
        if gemini_result:
            intent = gemini_result.get("intent", heuristic["intent"])
            summary = gemini_result.get("summary", heuristic["summary"])
            confidence = float(gemini_result.get("confidence", heuristic["confidence"]))
            tool = gemini_result.get("tool_guess", heuristic["tool"])
            raw_ttps = gemini_result.get("ttps", [])
            # Parse TTPs
            ttp_dict = {}
            for ttp in raw_ttps:
                if " - " in ttp:
                    tid, tname = ttp.split(" - ", 1)
                    ttp_dict[tid.strip()] = tname.strip()
                else:
                    ttp_dict[ttp.strip()] = ""
            ttp_dict.update(heuristic["ttps"])

            risk = heuristic["risk_score"]
            tl = gemini_result.get("threat_level", "MEDIUM")
            if tl == "CRITICAL": risk = max(risk, 0.95)
            elif tl == "HIGH": risk = max(risk, 0.80)
            elif tl == "MEDIUM": risk = max(risk, 0.50)

            source = gemini_result.get("source", "gemini-cloud")
        else:
            # TRY LOCAL SENTINEL ENGINE (Vector Analysis)
            try:
                from app.services.local_intel import local_sentinel
                sentinel_result = local_sentinel.analyze(payload, protocol)
                
                intent = sentinel_result["intent"]
                summary = sentinel_result["summary"]
                confidence = sentinel_result["confidence"]
                tool = sentinel_result["tool_guess"]
                ttp_dict = heuristic["ttps"]  # merge basic TTPs
                risk = max(heuristic["risk_score"], 0.6 if sentinel_result["threat_level"] in ["HIGH", "CRITICAL"] else 0.3)
                source = "local-sentinel"
            except Exception as e:
                logger.error(f"Local Sentinel fallback failed: {e}")
                intent = heuristic["intent"]
                summary = heuristic["summary"]
                confidence = heuristic["confidence"]
                tool = heuristic["tool"]
                ttp_dict = heuristic["ttps"]
                risk = heuristic["risk_score"]
                source = "heuristic"

        # Update the Attack record in-place
        attack.ai_intent = intent
        attack.ai_summary = summary
        attack.ai_confidence = confidence
        attack.tool_guess = tool
        attack.ttp_tags = ttp_dict
        attack.risk_score = risk

        if db:
            try:
                db.add(attack)
                await db.commit()
            except Exception as e:
                logger.error(f"Failed to save AI results to DB: {e}")
                await db.rollback()

        icon_map = {
            "gemini-2.5-flash": "🚀",
            "gemini-1.5-flash": "🛟",
            "local-sentinel": "🛡️",
            "heuristic": "🔍"
        }
        icon = icon_map.get(source, "🤖")
        logger.info(
            f"{icon} AI [{source}] Attack #{attack.id} | {protocol} from {src_ip} | "
            f"Intent: {intent} ({confidence*100:.0f}%) | Risk: {risk:.2f} | TTPs: {list(ttp_dict.keys())}"
        )

        return {
            "intent": intent,
            "summary": summary,
            "confidence": confidence,
            "risk_score": risk,
            "ttps": ttp_dict,
            "tool": tool,
            "source": source,
        }

    async def generate_attacker_report(self, ip: str, attacks: list, profile) -> str:
        """Generate a comprehensive Gemini-written attacker narrative."""
        if not self._available or not attacks:
            protocols = list(set(a.protocol for a in attacks))
            ttps_seen = []
            for a in attacks:
                if a.ttp_tags:
                    ttps_seen.extend(a.ttp_tags.keys() if isinstance(a.ttp_tags, dict) else [])
            return (
                f"Attacker {ip} conducted {len(attacks)} attack(s) targeting "
                f"{', '.join(protocols)} services. "
                f"MITRE TTPs observed: {', '.join(set(ttps_seen)) or 'None detected'}. "
                f"Manual review recommended."
            )

        # Build context for Gemini
        attack_samples = []
        for a in attacks[-20:]:  # Last 20 attacks
            attack_samples.append({
                "ts": str(a.timestamp),
                "protocol": a.protocol,
                "payload": str(a.payload or "")[:200],
                "intent": a.ai_intent or "Unknown",
                "ttps": list((a.ttp_tags or {}).keys()),
            })

        try:
            # Determine best model not exhausted
            models_to_try = [self._primary_model, self._fallback_model]
            best_model = None
            for m in models_to_try:
                if not self._is_exhausted(m):
                    best_model = m
                    break
            
            if not best_model:
                raise Exception("All Gemini models exhausted for narrative report.")

            prompt = f"""You are a threat intelligence analyst. Write a comprehensive threat report for this attacker.

ATTACKER IP: {ip}
COUNTRY: {getattr(profile, 'country', 'Unknown')}
TOTAL ATTACKS: {len(attacks)}
FIRST SEEN: {getattr(profile, 'first_seen', 'Unknown')}
LAST SEEN: {getattr(profile, 'last_seen', 'Unknown')}
PROTOCOLS TARGETED: {getattr(profile, 'protocols_used', [])}
ATTACK SAMPLES (last 20): {json.dumps(attack_samples, indent=2)}

Write a 3-4 paragraph threat intelligence report covering:
1. Attacker profile and likely motivation
2. TTPs and attack methodology (reference MITRE ATT&CK)
3. Tools and techniques identified
4. Risk assessment and defender recommendations

Be specific, professional, and actionable. Plain text paragraphs only."""

            response = self._client.models.generate_content(
                model=best_model,
                contents=prompt,
                config={"temperature": 0.3, "max_output_tokens": 800},
            )
            return response.text.strip()
        except Exception as e:
            err_str = str(e)
            if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                if best_model: self._mark_exhausted(best_model)
            
            logger.error(f"Gemini report generation failed: {e}")
            
            # LOCAL SENTINEL NARRATIVE (Offline fallback for report)
            try:
                from app.services.local_intel import local_sentinel
                # We use the median analysis of the last few attacks to build the report
                last_attack = attacks[-1] if attacks else None
                if last_attack:
                    res = local_sentinel.analyze(str(last_attack.payload or ""), last_attack.protocol)
                    return (
                        f"INTEL REPORT (LOCAL SENTINEL FALLBACK)\n\n"
                        f"Overview: Attacker {ip} has targeted your system {len(attacks)} times, primarily via "
                        f"{', '.join(set(a.protocol for a in attacks))} protocols. \n\n"
                        f"Analysis: {res['summary']}\n\n"
                        f"Risk Assessment: This actor exhibits behaviors consistent with a '{res['actor_type']}'. "
                        f"The threat level is categorized as {res['threat_level']}. "
                        f"The methodology suggests a {int(res['confidence']*100)}% similarity to '{res['intent'].lower()}' patterns. "
                        f"Potential tools identified include {res['tool_guess']}.\n\n"
                        f"Manual security review is advised as cloud-based AI reasoning is currently throttled by API quotas."
                    )
            except:
                pass
                
            return f"AI report generation offline. Manual analysis required for {ip} due to API quota limits."


# Singleton instance
ai_analyzer = GeminiAIAnalyzer()
