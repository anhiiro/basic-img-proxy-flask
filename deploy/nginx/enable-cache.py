"""Print img-proxy.conf with the optional nginx cache lines uncommented.

Used by CI to check that the commented cache configuration is valid:
    python3 deploy/nginx/enable-cache.py > /tmp/img-proxy-cached.conf
"""

import re
import sys
from pathlib import Path

source = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("img-proxy.conf"))
text = source.read_text(encoding="utf-8")
# "# proxy_cache..." / "# add_header ..." directives, at any indentation.
text = re.sub(r"(?m)^(\s*)# ((?:proxy_cache\w*|add_header) .*)$", r"\1\2", text)
# Continuation line of proxy_cache_path.
text = re.sub(r"(?m)^#(\s+max_size=.*)$", r"\1", text)
sys.stdout.write(text)
