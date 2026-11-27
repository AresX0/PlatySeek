import json
import os

with open("/opt/policies.json", encoding="utf-8") as source:
    policies = json.load(source)
policies["ProxySettings"]["ProxyServer"] = "socks5://" + os.environ["TOR_IP"] + ":9050"
with open("/tmp/policies.json", "w", encoding="utf-8") as destination:
    json.dump(policies, destination)
