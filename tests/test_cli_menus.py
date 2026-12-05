import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


def _find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ]
    for cand in candidates:
        if Path(cand).exists():
            return cand
    return shutil.which("bash")


class TestCliMenus(unittest.TestCase):
    def test_interactive_menus_do_not_exit_on_set_e(self) -> None:
        bash_bin = _find_bash()
        if not bash_bin:
            self.skipTest("Bash executable not found on this host.")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_dir = td_path / "state"
            backup_dir = td_path / "backups"
            bin_dir = td_path / "mockbin"
            state_dir.mkdir(parents=True)
            backup_dir.mkdir(parents=True)
            bin_dir.mkdir(parents=True)

            # Create a mock `python3` shim on Windows where python is named `python.exe`
            py_exe = Path(sys.executable).as_posix()
            (bin_dir / "python3").write_text(
                f'#!/usr/bin/env bash\nexec "{py_exe}" "$@"\n',
                encoding="utf-8",
            )
            # Mock systemctl / ip / ss / wg / iptables so Linux-only binaries don't fail lookup
            for mock_cmd in ("systemctl", "ip", "ss", "wg", "iptables", "docker", "clear"):
                (bin_dir / mock_cmd).write_text(
                    "#!/usr/bin/env bash\nexit 0\n",
                    encoding="utf-8",
                )

            # Pre-populate state.env with NGINX_IP_AUTH_PP_PORT ALREADY SET (reproducing the exact ubuntu24 state after `comb update`)
            (state_dir / "state.env").write_text(
                "\n".join(
                    [
                        'SERVER_IP="80.66.75.131"',
                        'BASE_DOMAIN="usa.danyaspace.ru"',
                        'DNS_DOMAIN="dns.usa.danyaspace.ru"',
                        'USERS_ADMIN_PATH="usr-testadminpath1"',
                        'NGINX_IP_AUTH_PORT="8445"',
                        'NGINX_INTERNAL_PP_PORT="8446"',
                        'NGINX_IP_AUTH_PP_PORT="8447"',
                        'SECRET_PANEL_PATH="adm-secret123"',
                        'SUB_TOKEN="subtok1234567890"',
                        'MESH_SECRET="0123456789abcdef0123456789abcdef"',
                        'MESH_ENABLED="0"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Initialize a local mesh.db with 1 user so menu 11 (`user-list` / pick user) exercises real Python code
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "mesh" / "combain_mesh.py"),
                    "init-node",
                    "--state-dir",
                    str(state_dir),
                    "--name",
                    "usa-1",
                    "--role",
                    "exit",
                    "--public-ip",
                    "80.66.75.131",
                    "--base-domain",
                    "usa.danyaspace.ru",
                    "--dns-domain",
                    "dns.usa.danyaspace.ru",
                ],
                env={**os.environ, "MESH_SECRET": "0123456789abcdef0123456789abcdef"},
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "mesh" / "combain_mesh.py"),
                    "user-add",
                    "--state-dir",
                    str(state_dir),
                    "--username",
                    "owner",
                ],
                env={**os.environ, "MESH_SECRET": "0123456789abcdef0123456789abcdef"},
                check=True,
                capture_output=True,
            )

            repo_posix = REPO_ROOT.as_posix()
            state_posix = state_dir.as_posix()
            bkp_posix = backup_dir.as_posix()
            bin_posix = bin_dir.as_posix()

            # Walk through menus:
            # 6 (Info) -> 1 (DNS) -> 5 (Users/comb://) -> 6 (All) -> 0 (Back)
            # 11 (Fast Users) -> 2 (List) -> 3 (Cancel empty pick) -> 0 (Back)
            # 9 (Mesh) -> 2 (Invite when MESH_ENABLED=0 -> warning, must NOT crash!) -> 6 (Status) -> 8 -> n -> 0 (Back)
            # 10 (Service) -> 4 (Health) -> 5 -> BADCODE (invalid ISO country -> must NOT crash!) -> 0 (Back)
            # 4 (Geo domains) -> 4 (List) -> 0 (Back)
            # 3 (Backup) -> 0 (Back)
            # 5 (VPN) -> 7 -> 2 -> 0 -> 0 (Back)
            # 7 (Credentials) -> 0 (Back)
            # 8 (QR) -> 1 -> "" -> 0 (Back)
            # 0 (Exit)
            menu_inputs = "\n".join(
                [
                    "6", "1", "5", "6", "0",
                    "11", "2", "3", "", "0",
                    "9", "2", "6", "8", "n", "0",
                    "10", "4", "5", "INVALID_COUNTRY", "0",
                    "4", "4", "0",
                    "3", "0",
                    "5", "7", "2", "0", "0",
                    "7", "0",
                    "8", "1", "", "0",
                    "0",
                ]
            ) + "\n"

            harness = f"""
set -Eeuo pipefail
export PATH="{bin_posix}:$PATH"
export PROJECT_ROOT="{repo_posix}"
source "$PROJECT_ROOT/scripts/lib/common.sh"
source "$PROJECT_ROOT/scripts/lib/state.sh"
source "$PROJECT_ROOT/scripts/lib/firewall.sh"
for mf in "$PROJECT_ROOT/scripts/modules/"*.sh; do
    source "$mf"
done
STATE_DIR="{state_posix}"
STATE_FILE="{state_posix}/state.env"
BACKUP_DIR="{bkp_posix}"
CUSTOM_DOMAINS_FILE="{state_posix}/custom_geo_domains.list"
EXCLUDED_DOMAINS_FILE="{state_posix}/excluded_geo_domains.list"

# Source interactive_loop & submenus from combain.sh without running require_root / main
eval "$(sed -n '/^print_banner()/,/^interactive_loop()/p' "$PROJECT_ROOT/combain.sh" | head -n -1)"
eval "$(sed -n '/^interactive_loop()/,/^main()/p' "$PROJECT_ROOT/combain.sh" | head -n -1)"

interactive_loop
"""
            proc = subprocess.run(
                [bash_bin, "-c", harness],
                input=menu_inputs.encode("utf-8"),
                capture_output=True,
                timeout=30,
            )
            out_txt = proc.stdout.decode("utf-8", errors="replace")
            err_txt = proc.stderr.decode("utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, f"STDERR:\n{err_txt}\nSTDOUT:\n{out_txt}")
            self.assertIn("ВЕБ-АДМИНКА ПОЛЬЗОВАТЕЛЕЙ И WINDOWS-ПРИЛОЖЕНИЕ", out_txt)
            self.assertIn("Управление пользователями Combain", out_txt)
            self.assertIn("Статус всех служб Server-Combain", out_txt)
            self.assertNotIn("Некорректный пункт меню", out_txt)


if __name__ == "__main__":
    unittest.main()
