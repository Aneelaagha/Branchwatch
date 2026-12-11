"""Settings come from the environment. Secrets are never defaulted."""
import os
import secrets
from dataclasses import dataclass, field

ROLES = ("ingest", "viewer", "operator", "admin")


@dataclass(frozen=True)
class Settings:
    dsn: str
    tokens: dict = field(default_factory=dict)      # token -> (role, name)
    tick_seconds: float = 30.0
    auto_migrate: bool = True
    demo: bool = False

    @staticmethod
    def parse_tokens(raw: str) -> dict:
        tokens = {}
        for item in filter(None, (p.strip() for p in raw.split(","))):
            try:
                token, role, name = item.split(":", 2)
            except ValueError:
                raise ValueError("BRANCHWATCH_TOKENS entries look like token:role:name") from None
            if role not in ROLES:
                raise ValueError(f"unknown role {role!r}; use one of {ROLES}")
            if len(token) < 16:
                raise ValueError("tokens must be at least 16 characters")
            tokens[token] = (role, name)
        return tokens

    @classmethod
    def from_env(cls, dsn: str | None = None) -> "Settings":
        env = os.environ
        tokens = cls.parse_tokens(env.get("BRANCHWATCH_TOKENS", ""))
        if not tokens:
            if env.get("BRANCHWATCH_DEV") != "1":
                raise SystemExit("BRANCHWATCH_TOKENS is required (token:role:name,...). "
                                 "Set BRANCHWATCH_DEV=1 to generate throwaway tokens.")
            tokens = {secrets.token_urlsafe(24): (role, f"dev-{role}") for role in ROLES}
            for token, (role, _) in tokens.items():
                print(f"DEV TOKEN {role}: {token}", flush=True)
        dsn = dsn or env.get("BRANCHWATCH_DSN")
        if not dsn:
            raise SystemExit("BRANCHWATCH_DSN is required")
        return cls(
            dsn=dsn, tokens=tokens,
            tick_seconds=float(env.get("BRANCHWATCH_TICK_SECONDS", "30")),
            auto_migrate=env.get("BRANCHWATCH_AUTO_MIGRATE", "1") == "1",
            demo=env.get("BRANCHWATCH_DEMO") == "1",
        )
