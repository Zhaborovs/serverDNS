import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
AGH_MGR = REPO_ROOT / "scripts" / "py_helpers" / "agh_config_manager.py"
GEO_PRESET = REPO_ROOT / "config" / "presets" / "geo_domains.list"
SNIPROXY_SH = REPO_ROOT / "scripts" / "modules" / "04_sniproxy.sh"
NGINX_TPL = REPO_ROOT / "templates" / "nginx_site.conf.tpl"


def _find_git_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        shutil.which("bash") or "",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file() and "System32" not in cand:
            return cand
    return None


class TestAghConfigManager(unittest.TestCase):
    def test_init_config_enables_filtering_and_nodata_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "AdGuardHome.yaml"
            res = subprocess.run(
                [
                    sys.executable,
                    str(AGH_MGR),
                    "init-config",
                    "--config",
                    str(cfg_path),
                    "--preset",
                    str(GEO_PRESET),
                    "--ip",
                    "203.0.113.55",
                    "--dns-domain",
                    "dns.example.com",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))

            self.assertTrue(data["filtering"]["protection_enabled"])
            self.assertTrue(data["filtering"]["filtering_enabled"])
            self.assertEqual(data["filtering"]["blocking_mode"], "default")
            self.assertIn("127.0.0.0/8", data["dns"]["trusted_proxies"])
            self.assertFalse(data["dns"]["edns_client_subnet"]["enabled"])
            self.assertTrue(data["tls"]["strict_sni_check"])

            rules = data["user_rules"]
            for dom in (
                "clients6.google.com",
                "proactivebackend-pa.googleapis.com",
                "antigravity-unleash.goog",
                "openai.com",
                "ifconfig.me",
            ):
                self.assertIn(f"||{dom}^$dnsrewrite=NOERROR;A;203.0.113.55", rules)
                self.assertIn(f"||{dom}^$dnstype=AAAA,dnsrewrite=NOERROR;;", rules)
                self.assertIn(f"||{dom}^$dnstype=HTTPS,dnsrewrite=NOERROR;;", rules)

            # ifconfig.me входит в geo_domains.list и не должен блокироваться правилом ||ifconfig.me^
            self.assertNotIn("||ifconfig.me^", rules)
            self.assertIn("||api.ipify.org^", rules)

    def test_apply_preset_heals_missing_filtering_on_schema_31(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "AdGuardHome.yaml"
            broken = {
                "schema_version": 31,
                "dns": {"port": 53},
                "tls": {
                    "enabled": True,
                    "server_name": "dns.example.com",
                    "strict_sni_check": False,
                },
                "user_rules": ["||custom.local^$dnsrewrite=10.0.0.1"],
            }
            cfg_path.write_text(yaml.safe_dump(broken), encoding="utf-8")

            res = subprocess.run(
                [
                    sys.executable,
                    str(AGH_MGR),
                    "apply-preset",
                    "--config",
                    str(cfg_path),
                    "--preset",
                    str(GEO_PRESET),
                    "--ip",
                    "198.51.100.77",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            healed = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))

            self.assertTrue(healed["filtering"]["protection_enabled"])
            self.assertTrue(healed["filtering"]["filtering_enabled"])
            self.assertTrue(healed["filtering"]["rewrites_enabled"])
            self.assertTrue(healed["tls"]["strict_sni_check"])
            self.assertIn("||custom.local^$dnsrewrite=10.0.0.1", healed["user_rules"])
            self.assertIn("||openai.com^$dnsrewrite=NOERROR;A;198.51.100.77", healed["user_rules"])

    def test_nginx_template_contains_proxy_protocol_and_client_routes(self) -> None:
        tpl_text = NGINX_TPL.read_text(encoding="utf-8")
        self.assertIn("listen 127.0.0.1:${NGINX_INTERNAL_HTTPS_PORT} ssl;", tpl_text)
        self.assertIn("listen 127.0.0.1:${NGINX_INTERNAL_PP_PORT} ssl proxy_protocol;", tpl_text)
        self.assertIn("real_ip_header proxy_protocol;", tpl_text)
        self.assertIn("location = /api/v1/client/login {", tpl_text)
        self.assertIn("location ^~ /api/v1/client/ {", tpl_text)
        self.assertIn("location = /go {", tpl_text)
        self.assertIn("location ^~ /${USERS_ADMIN_PATH}/ {", tpl_text)
        self.assertIn('proxy_set_header X-Combain-Tls-Port "8443";', tpl_text)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", tpl_text)

    def test_sniproxy_synth_sni_proxy_protocol_and_ru_cascade(self) -> None:
        bash_bin = _find_git_bash()
        if not bash_bin:
            self.skipTest("Git Bash not available")

        expected_v4 = (
            "c-" + hashlib.sha256(b"combain-sni-v1:203.0.113.10").hexdigest()[:16] + ".net"
        )
        expected_v6 = (
            "c-" + hashlib.sha256(b"combain-sni-v1:2001:db8::1").hexdigest()[:16] + ".net"
        )

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cascade_path = td_path / "mesh_cascade_target.json"
            cascade_path.write_text(
                json.dumps(
                    {
                        "local_node_id": "ru-1",
                        "local_role": "ru_relay",
                        "cascade_exit": {"node_id": "de-1", "mesh_ip": "10.99.0.1"},
                    }
                ),
                encoding="utf-8",
            )
            out_pp = td_path / "sniproxy_pp.conf"
            out_plain = td_path / "sniproxy_plain.conf"

            script = f"""
set -euo pipefail
export PROJECT_ROOT={json.dumps(REPO_ROOT.as_posix())}
export STATE_DIR={json.dumps(td_path.as_posix())}
export MESH_ROLE="ru_relay"
export BASE_DOMAIN="vpn.example.com"
export DNS_DOMAIN="dns.vpn.example.com"
export NGINX_INTERNAL_HTTPS_PORT="8443"
export NGINX_IP_AUTH_PORT="8445"
export NGINX_INTERNAL_PP_PORT="8446"
export NGINX_IP_AUTH_PP_PORT="8447"
source {json.dumps(SNIPROXY_SH.as_posix())}

s4="$(_sniproxy_compute_synth_sni '203.0.113.10')"
s6="$(_sniproxy_compute_synth_sni '[2001:0DB8:0000:0000:0000:0000:0000:0001]')"
casc="$(_sniproxy_resolve_ru_cascade_upstream)"
echo "S4=$s4"
echo "S6=$s6"
echo "CASC=$casc"

_sniproxy_render_file {json.dumps(out_pp.as_posix())} "1" "vpn\\\\.example\\\\.com" "dns\\\\.vpn\\\\.example\\\\.com" "    # no wl" "    .*openai\\\\.com\\$ $casc" "# no v6" "$s4" "$s6"
_sniproxy_render_file {json.dumps(out_plain.as_posix())} "0" "vpn\\\\.example\\\\.com" "dns\\\\.vpn\\\\.example\\\\.com" "    # no wl" "    .*openai\\\\.com\\$ *:443" "# no v6" "$s4"
"""
            env = os.environ.copy()
            # Ensure Windows python is reachable inside Git Bash
            py_dir = str(Path(sys.executable).parent)
            env["PATH"] = py_dir + os.pathsep + env.get("PATH", "")
            # Alias python3 -> current python if python3 shim is absent on Windows
            wrapper = f"python3() {{ {json.dumps(Path(sys.executable).as_posix())} \"$@\"; }}\nexport -f python3\n" + script

            res = subprocess.run(
                [bash_bin, "-c", wrapper],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"S4={expected_v4}", res.stdout)
            self.assertIn(f"S6={expected_v6}", res.stdout)
            self.assertIn("CASC=10.99.0.1:443", res.stdout)

            pp_conf = out_pp.read_text(encoding="utf-8")
            self.assertIn("^dns\\.vpn\\.example\\.com$ 127.0.0.1:8446 proxy_protocol", pp_conf)
            self.assertIn("^vpn\\.example\\.com$ 127.0.0.1:8446 proxy_protocol", pp_conf)
            self.assertIn(
                f"^{expected_v4.replace('.', r'\.')}$ 127.0.0.1:8447 proxy_protocol",
                pp_conf,
            )
            self.assertIn(
                f"^{expected_v6.replace('.', r'\.')}$ 127.0.0.1:8447 proxy_protocol",
                pp_conf,
            )
            self.assertIn(".*openai\\.com$ 10.99.0.1:443", pp_conf)
            active_lines = [
                ln.strip()
                for ln in pp_conf.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            self.assertNotIn(".* *:443", active_lines)
            self.assertFalse(any(ln.startswith("fallback ") for ln in active_lines))

            plain_conf = out_plain.read_text(encoding="utf-8")
            self.assertIn("^vpn\\.example\\.com$ 127.0.0.1:8443", plain_conf)
            self.assertNotIn("proxy_protocol", plain_conf)
            self.assertIn(f"^{expected_v4.replace('.', r'\.')}$ 127.0.0.1:8445", plain_conf)


if __name__ == "__main__":
    unittest.main()
