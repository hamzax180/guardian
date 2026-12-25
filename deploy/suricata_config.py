"""Write /etc/suricata/guardian.yaml from the packaged file, which stays untouched.

Usage: suricata_config.py INTERFACE [OWN_ADDRESS ...]
"""
import sys

import yaml

interface, own = sys.argv[1], sys.argv[2:]
with open("/etc/suricata/suricata.yaml") as f:
    conf = yaml.safe_load(f)
home = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"] + own
conf["vars"]["address-groups"]["HOME_NET"] = "[" + ",".join(home) + "]"
conf["af-packet"] = [{**conf["af-packet"][0], "interface": interface}]
# Alerts only: logging every connection fills the disk on a busy server.
conf["outputs"] = [{"eve-log": {"enabled": True, "filetype": "regular", "filename": "eve.json",
                                "types": [{"alert": {"tagged-packets": False}}]}}]
conf["stats"] = {"enabled": False}
# where suricata-update puts them; Ubuntu 22.04 looks in another folder
conf["default-rule-path"], conf["rule-files"] = "/var/lib/suricata/rules", ["suricata.rules"]
# Suricata reads "null" as a word, not as empty; as its log filter that hides every error message
yaml.SafeDumper.add_representer(type(None), lambda dumper, _: dumper.represent_scalar("tag:yaml.org,2002:null", ""))
with open("/etc/suricata/guardian.yaml", "w") as f:
    f.write("%YAML 1.1\n---\n")
    yaml.safe_dump(conf, f, sort_keys=False)
