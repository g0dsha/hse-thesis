from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None


def prototype_root() -> Path:
    return Path(__file__).resolve().parent.parent


def env_file_path() -> Path:
    return prototype_root().parent / ".env"


def default_config_path() -> Path:
    return prototype_root() / "configs" / "runtime.yaml"


def example_config_path() -> Path:
    return prototype_root() / "configs" / "runtime.example.yaml"


def load_runtime_config(config_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    load_dotenv_if_present()
    env_config = os.environ.get("PROTO_CONFIG", "").strip()
    candidate = Path(config_path) if config_path else (Path(env_config) if env_config else default_config_path())
    if not candidate.exists():
        candidate = example_config_path()

    with candidate.open("r", encoding="utf-8") as fh:
        content = fh.read()
        if yaml is not None:
            return yaml.safe_load(content) or {}
        return _parse_simple_yaml(content)


def resolve_path(value: str | os.PathLike[str]) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    return prototype_root() / path


def display_path(value: str | os.PathLike[str]) -> str:
    path = Path(value)
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    try:
        return str(resolved.relative_to(prototype_root()))
    except ValueError:
        return str(path)


def ensure_runtime_dirs(config: dict[str, Any]) -> dict[str, Path]:
    env_cfg = config.get("environment", {})
    artifacts_dir = resolve_path(env_cfg.get("artifacts_dir", "artifacts"))
    logs_dir = resolve_path(env_cfg.get("logs_dir", "artifacts/logs"))
    reports_dir = resolve_path(env_cfg.get("reports_dir", "artifacts/reports"))
    raw_dir = resolve_path(env_cfg.get("raw_results_dir", "artifacts/raw"))
    raw_graph_dir = resolve_path(env_cfg.get("raw_graph_dir", "artifacts/raw/graphs"))

    for path in (artifacts_dir, logs_dir, reports_dir, raw_dir, raw_graph_dir):
        path.mkdir(parents=True, exist_ok=True)

    return {
        "artifacts_dir": artifacts_dir,
        "logs_dir": logs_dir,
        "reports_dir": reports_dir,
        "raw_results_dir": raw_dir,
        "raw_graph_dir": raw_graph_dir,
    }


def macro_trigger_url(config: dict[str, Any]) -> str:
    macro_cfg = config.get("macro_engine", {})
    host = macro_cfg.get("bind_host", "127.0.0.1")
    if host == "0.0.0.0":
        host = "127.0.0.1"
    port = macro_cfg.get("bind_port", 8005)
    path = macro_cfg.get("trigger_path", "/api/v1/trigger")
    return f"http://{host}:{port}{path}"


def load_dotenv_if_present() -> None:
    env_path = env_file_path()
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _parse_scalar(value: str) -> Any:
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none"}:
        return None
    if value.startswith(("'", '"')) and value.endswith(("'", '"')):
        return value[1:-1]
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return value


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    processed: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        processed.append((indent, raw_line.strip()))

    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    for idx, (indent, line) in enumerate(processed):
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()

        parent = stack[-1][1]
        next_line = processed[idx + 1][1] if idx + 1 < len(processed) else None
        next_indent = processed[idx + 1][0] if idx + 1 < len(processed) else -1

        if line.startswith("- "):
            if not isinstance(parent, list):
                raise ValueError(f"Unsupported YAML structure near: {line}")
            parent.append(_parse_scalar(line[2:].strip()))
            continue

        if ":" not in line:
            raise ValueError(f"Unsupported YAML line: {line}")

        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()

        if value:
            if not isinstance(parent, dict):
                raise ValueError(f"Unsupported YAML mapping near: {line}")
            parent[key] = _parse_scalar(value)
            continue

        if not isinstance(parent, dict):
            raise ValueError(f"Unsupported YAML nesting near: {line}")

        container: Any = {}
        if next_line is not None and next_indent > indent and next_line.startswith("- "):
            container = []

        parent[key] = container
        stack.append((indent, container))

    return root
