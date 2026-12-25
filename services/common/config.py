import os

MODE = os.getenv("MODE", "standalone")                    # standalone = mock GRC, integrated = the real one
GRC_URL = os.getenv("GRC_URL") or "http://mock-grc:8000"
API_TOKEN = os.getenv("SERVICE_TOKEN", "")
COLLECTOR, SOAR, LAB, REPLAY = "http://collector:8000", "http://soar:8000", "http://devices:8000", "http://replay:8000"
HEADERS = {"X-Service-Token": API_TOKEN}
ML_THRESHOLD = float(os.getenv("ML_THRESHOLD", "0.7"))    # score needed before a model "votes" attack
BLAST_LIMIT = int(os.getenv("BLAST_LIMIT", "3"))          # more legitimate users than this -> ask a human
BLOCK_MINUTES = int(os.getenv("BLOCK_MINUTES", "60"))     # automatic blocks expire
TOKEN_BUDGET = int(os.getenv("DAILY_TOKEN_BUDGET", "200000"))
# M07-03: these are NEVER contained automatically or manually
PROTECTED = {"10.10.0.1": "gateway", "10.10.0.10": "domain controller DC01", "DC01": "domain controller",
             "10.10.0.20": "SIEM server", "10.10.0.30": "GRC server", "WIN-DC-MVELAZCO-02713-392": "domain controller",
             "WIN-DC-128": "domain controller", "MORDORDC": "domain controller", "krbtgt": "Kerberos account", "administrator": "break-glass account"}
