import os
from pathlib import Path


_ENV_LOADED = False


def _get_project_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def _normalize_value(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        return text[1:-1]
    return text


def load_local_env() -> None:
    global _ENV_LOADED

    if _ENV_LOADED:
        return

    project_root = _get_project_root()
    for filename in (".env", ".env.local"):
        env_file = project_root / filename
        if not env_file.exists():
            continue

        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            if not key:
                continue
            os.environ.setdefault(key, _normalize_value(value))

    _ENV_LOADED = True
