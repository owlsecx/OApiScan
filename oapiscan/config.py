from .common import *  # noqa: F401,F403
from .ui import err



def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k not in cfg:
                        continue
                    if isinstance(cfg[k], bool):
                        if isinstance(v, bool):
                            cfg[k] = v
                    elif isinstance(cfg[k], float) and isinstance(v, (int, float)) \
                            and not isinstance(v, bool):
                        cfg[k] = float(v)
                    elif isinstance(v, type(cfg[k])):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg



def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False



CONFIG: Dict[str, Any] = load_config()
