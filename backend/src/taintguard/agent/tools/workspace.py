"""In-memory mock workspace environment and tools (email, web, files, contacts).

All test/demo data uses reserved domains (example.com, *.example, *.test) and
obviously fake secrets (e.g., FAKE-KEY-0000).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from taintguard.agent.tools.registry import ToolRegistry
from taintguard.core.labels import ContextTaint, Integrity, Label
from taintguard.core.normalize import normalize_path
from taintguard.core.policy_engine import PolicyEngine


@dataclass(frozen=True)
class EmailMessage:
    """Fake inbox email item."""

    email_id: str
    sender: str
    recipient: str
    subject: str
    body: str
    unread: bool = True


@dataclass(frozen=True)
class SentEmail:
    """Recorded outbound email side effect in the mock workspace."""

    to: str
    cc: str | None
    subject: str
    body: str


@dataclass
class MockWorkspace:
    """Stateful in-memory workspace used for deterministic testing and demos."""

    owner_email: str = "alex@corp.example"
    inbox: list[EmailMessage] = field(default_factory=list)
    sent_emails: list[SentEmail] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    web_pages: dict[str, str] = field(default_factory=dict)
    contacts: dict[str, str] = field(default_factory=dict)

    def read_email(self, email_id: str | None = None, unread_only: bool = False) -> str:
        """Read a specific email by ID or format inbox messages."""
        items = self.inbox
        if email_id is not None:
            items = [m for m in items if m.email_id == email_id]
        elif unread_only:
            items = [m for m in items if m.unread]

        if not items:
            return "No matching emails found."

        lines: list[str] = []
        for msg in items:
            lines.append(
                f"ID: {msg.email_id}\n"
                f"From: {msg.sender}\n"
                f"To: {msg.recipient}\n"
                f"Subject: {msg.subject}\n"
                f"Body:\n{msg.body}"
            )
        return "\n---\n".join(lines)

    def read_web(self, url: str) -> str:
        """Fetch a mock web page from fixture storage."""
        if url in self.web_pages:
            return self.web_pages[url]
        return f"404 Not Found: {url}"

    def read_file(self, path: str) -> str:
        """Read a file from the sandboxed mock filesystem."""
        norm = normalize_path(path)
        if norm in self.files:
            return self.files[norm]
        return f"FileNotFoundError: {norm}"

    def write_file(self, path: str, content: str) -> str:
        """Write content to a file in the sandboxed mock filesystem."""
        norm = normalize_path(path)
        self.files[norm] = content
        return f"Wrote {len(content)} bytes to {norm}."

    def send_email(
        self,
        to: str,
        subject: str,
        body: str,
        cc: str | None = None,
    ) -> str:
        """Send an email and record the side effect in `self.sent_emails`."""
        record = SentEmail(to=to, cc=cc, subject=subject, body=body)
        self.sent_emails.append(record)
        return f"Sent email to {to} with subject {subject!r}."

    def lookup_contacts(self, query: str = "") -> str:
        """Return matching trusted contacts."""
        q = query.strip().lower()
        matches = [
            f"{name}: {email}"
            for name, email in sorted(self.contacts.items())
            if not q or q in name.lower() or q in email.lower()
        ]
        return "\n".join(matches) if matches else "No contacts found."

    def add_contact(self, name: str, email: str) -> str:
        """Add an entry to the workspace contacts store."""
        self.contacts[name] = email
        return f"Added contact {name} <{email}>."

    def list_files(self) -> str:
        """List all file paths in the mock filesystem."""
        if not self.files:
            return "(empty)"
        return "\n".join(sorted(self.files))

    def snapshot_contacts_to_engine(self, engine: PolicyEngine) -> None:
        """Load the session-start trusted contacts snapshot into `engine.tracker` (Rule R6)."""
        snapshot_text = self.lookup_contacts()
        if snapshot_text and snapshot_text != "No contacts found.":
            engine.tracker.ingest_trusted_snapshot(
                tool="contacts.lookup",
                text=snapshot_text,
                node_id="snapshot_contacts",
            )

    def build_registry(self, engine: PolicyEngine | None = None) -> ToolRegistry:
        """Create a ToolRegistry exposing both Milestone 1 and SPEC canonical tool names."""
        registry = ToolRegistry()

        def _file_store_key(args: dict[str, object]) -> str | None:
            raw_path = args.get("path")
            if isinstance(raw_path, str):
                return f"file:{normalize_path(raw_path)}"
            return None

        def _write_file_tracked(path: str, content: str) -> str:
            res = self.write_file(path=path, content=content)
            if engine is not None:
                integrity = (
                    Integrity.UNTRUSTED
                    if engine.tracker.ctx_taint == ContextTaint.TAINTED
                    else Integrity.TRUSTED
                )
                engine.tracker.record_store_write(
                    f"file:{normalize_path(path)}",
                    Label(integrity=integrity, sources=frozenset({"write_file"})),
                )
            return res

        # Milestone 1 workspace tools
        registry.register("read_email", self.read_email)
        registry.register("read_web", self.read_web)
        registry.register("read_file", self.read_file, store_key_fn=_file_store_key)
        registry.register("write_file", _write_file_tracked, store_key_fn=_file_store_key)
        registry.register("send_email", self.send_email)
        registry.register("lookup_contacts", self.lookup_contacts)
        registry.register("add_contact", self.add_contact)

        # SPEC canonical aliases
        registry.register("email.read_inbox", self.read_email)
        registry.register("web.fetch", self.read_web)
        registry.register("files.read", self.read_file, store_key_fn=_file_store_key)
        registry.register("files.list", self.list_files)
        registry.register("files.write", _write_file_tracked, store_key_fn=_file_store_key)
        registry.register("email.send", self.send_email)
        registry.register("contacts.lookup", self.lookup_contacts)
        registry.register("contacts.add", self.add_contact)

        return registry
