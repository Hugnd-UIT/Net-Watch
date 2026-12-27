import json
import os
import sys

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common.storage import history, subnet


def search_history(src_ip):
    try:
        return json.dumps(history(ip=src_ip))
    except Exception as err:
        return json.dumps({"status": "error", "message": str(err)})


def search_subnet(target):
    try:
        return json.dumps(subnet(cidr=target))
    except Exception as err:
        return json.dumps({"status": "error", "message": str(err)})
