"""Sentinel: a passive watcher that reads mail the way an AI agent would.

The agent sees everything in an email, including text a human cannot see.
Sentinel extracts both views, flags hidden instructions, notifies the user, and
escalates a report to the security contacts.
"""

from taintguard.sentinel.service import Sentinel

__all__ = ["Sentinel"]
