"""Print the demo administrator's current two-factor code (for the demo, instead of a phone app).
    python -m tools.admin_code
Each code works once and for about 30 seconds. Reads data/demo_admin_totp.txt, made by tools.seed_demo."""
import re
import time
from pathlib import Path

import pyotp

secret_file = Path(__file__).resolve().parent.parent / "data" / "demo_admin_totp.txt"
secret = re.search(r"secret: (\w+)", secret_file.read_text(encoding="utf-8"))[1]
totp = pyotp.TOTP(secret)
print(f"Code now:  {totp.now()}   (valid for about {30 - int(time.time()) % 30 + 30} more seconds)")
print(f"Next code: {totp.at(time.time() + 30)}")
