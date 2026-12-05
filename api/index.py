import os
import sys

# Ensure parent project root is importable on Vercel
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from server import Handler, ensure_db  # noqa: E402

ensure_db()


class handler(Handler):
    """Vercel Python serverless entrypoint."""
    pass
