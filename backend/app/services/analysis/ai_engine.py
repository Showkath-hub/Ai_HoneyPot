import random

class AIEngine:
    def analyze_session(self, commands: list[str]) -> dict:
        """
        Analyzes a list of commands and returns a threat score and summary.
        """
        score = 0
        summary = "Normal activity."
        
        suspicious_keywords = ["rm", "wget", "curl", "chmod", "mv", "cat /etc/passwd"]
        
        hit_keywords = [kw for kw in suspicious_keywords if any(kw in cmd for cmd in commands)]
        
        if hit_keywords:
            score = 50 + (len(hit_keywords) * 10)
            summary = f"Detected suspicious commands: {', '.join(hit_keywords)}. Potential recon or exploitation."
        
        if score > 90:
            summary = "CRITICAL: High confidence malicious activity detected. Ransomware/Wiper behavior."
            
        return {
            "risk_score": min(score, 100),
            "summary": summary,
            "tags": ["malicious"] if score > 50 else ["benign"]
        }

ai_engine = AIEngine()
