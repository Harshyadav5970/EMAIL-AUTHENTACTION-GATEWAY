"""Allow running `python -m email_auth_gateway`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
