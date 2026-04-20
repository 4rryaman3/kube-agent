from dataclasses import dataclass


@dataclass(slots=True)
class RevealAuditContext:
    namespace: str
    secret_name: str
    requester: str
    reason: str

