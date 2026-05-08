#!/usr/bin/env python3
"""Salesforce Security Audit — entry point.

Delegates to sf_audit.cli which auto-discovers all checker modules.
Add new audit categories by dropping a BaseChecker subclass into sf_audit/checkers/.

Usage:
  python sf_security_audit.py --org <alias>
  python sf_security_audit.py --metadata-dir ./force-app
  python sf_security_audit.py --org <alias> --metadata-dir ./force-app
  python sf_security_audit.py --list-categories
  python sf_security_audit.py --org <alias> --categories user_permissions,api_login

Run a single checker standalone:
  python -m sf_audit.checkers.sharing --org <alias> --format json
"""

from sf_audit.cli import main

if __name__ == "__main__":
    main()
