import os
import copy
import yaml


ROOT_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

CFG_PATH = os.path.join(
    ROOT_DIR,
    'configs',
    'config.yaml'
)

ENV_PATH = os.path.join(
    ROOT_DIR,
    '.env'
)

DEFAULTS = {
    'llm': {
        'url': '',
        'model': '',
        'api_key': '',
        'timeout': 60,
        'temperature': 0.1
    },
    'detection': {
        'interface': 'eth0',
        'active_timeout': 1,
        'idle_timeout': 1,
        'high_conf': 0.95,
        'low_conf': 0.80,
        'high_entropy': 0.35,
        'iso_margin': 0.08,
        'flood_syn': 10,
        'flood_rst': 20,
        'flood_pps': 1500.0
    },
    'enforcement': {
        'ban_ttl': [300, 3600, 86400],
        'poll_interval': 2
    },
    'clustering': {
        'size_bucket': 50,
        'ttl': 600,
        'max_calls_min': 30
    },
    'distillation': {
        'min_samples': 50,
        'anchor_per_class': 200,
        'boost_rounds': 15,
        'min_delta_f1': -0.005
    },
    'security': {
        'allow_command': False,
        'dashboard_host': '127.0.0.1',
        'dashboard_port': 8080,
        'cors_origin': ''
    }
}


def merge(base, raw):
    out = copy.deepcopy(base)
    if not isinstance(raw, dict):
        return out
    for key, val in raw.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], val)
        else:
            out[key] = val
    return out


def dotenv(path=ENV_PATH):
    if not path or not os.path.exists(path):
        return
    with open(path, 'r', encoding='utf-8') as stream:
        for line in stream:
            text = line.strip()
            if text and '=' in text and not text.startswith('#'):
                key, val = text.split('=', 1)
                key = key.strip()
                if key and key not in os.environ:
                    os.environ[key] = val.strip().strip('"').strip("'")


def load(path=None, env=ENV_PATH):
    dotenv(env)
    target = path or CFG_PATH
    raw = {}
    if target and os.path.exists(target):
        try:
            with open(target, 'r', encoding='utf-8') as stream:
                raw = yaml.safe_load(stream) or {}
        except Exception:
            raw = {}

    cfg = merge(DEFAULTS, raw)

    # Support flat legacy keys in yaml
    llm = cfg['llm']
    if not llm.get('url') and raw.get('url'):
        llm['url'] = raw['url']
    if not llm.get('model') and raw.get('model'):
        llm['model'] = raw['model']
    if not llm.get('api_key') and raw.get('api_key'):
        llm['api_key'] = raw['api_key']

    # Env overrides (LLM_URL or LLM_API_BASE alias)
    env_url = os.environ.get('LLM_URL') or os.environ.get('LLM_API_BASE')
    env_model = os.environ.get('LLM_MODEL')
    env_key = os.environ.get('LLM_API_KEY')
    env_iface = os.environ.get('NETWORK_INTERFACE')

    if env_url:
        llm['url'] = env_url
    if env_model:
        llm['model'] = env_model
    if env_key:
        llm['api_key'] = env_key
    if env_iface:
        cfg['detection']['interface'] = env_iface

    return cfg
