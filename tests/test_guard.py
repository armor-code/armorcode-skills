"""Decision tests for the ArmorCode PreToolUse guard. Offline; run: python3 tests/test_guard.py"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "plugins" / "armorcode" / "hooks" / "guard.py"
V = "ARMORCODE" + "_TOKEN"          # split so this file doesn't trip secret scanners
PID = "p-20261023-120000-abcd"


def main():
    with tempfile.TemporaryDirectory() as home:
        (Path(home) / "plans").mkdir()
        (Path(home) / "profiles.json").write_text(json.dumps({"profiles": {"prod": {
            "base_url": "https://app.armorcode.com", "token_env": V, "mode": "read-only"}}, "default": "prod"}))
        (Path(home) / "plans" / f"{PID}.json").write_text(json.dumps({
            "id": PID, "title": "Update group 'payments' (1)", "base_url": "https://app.armorcode.com",
            "label": "PRODUCTION", "risk": "MEDIUM", "steps": [{"summary": "Update group 'payments' (1)"}]}))
        cases = [
            ("Bash", f"python3 /x/scripts/ac.py apply {PID} --confirm abc123", "ask"),
            ("Bash", f"python3 /x/scripts/ac.py --profile prod apply {PID} --confirm abc123", "ask"),
            ("Bash", f"python3 /x/scripts/ac.py ap''ply {PID} --confirm abc123", "ask"),
            ("Bash", f"python3 -c \"import ac; ac.main(['apply','{PID}','--confirm','x'])\"", "ask"),
            ("Bash", "python3 /x/ac.py findings count --aql \"summary LIKE '%apply%'\"", "allow"),
            ("Bash", "python3 /x/ac.py plan group-update 1 --add-tag x", "allow"),
            ("Bash", f'test -n "${V}" && echo set', "allow"),
            ("Bash", "echo ${#" + V + "}", "allow"),
            ("Bash", "echo $" + V, "deny"),
            ("Bash", 'echo "token=${' + V + '}"', "deny"),
            ("Bash", "printenv", "deny"),
            ("Bash", "env | grep -i token", "deny"),
            ("Bash", "printenv " + V, "deny"),
            ("Bash", 'python3 -c "import os; print(os.environ[\'' + V + '\'])"', "deny"),
            ("Bash", 'curl -v -H "Authorization: Bearer $' + V + '" https://app.armorcode.com/x', "deny"),
            ("Bash", "security find-generic-password -s armorcode-prod -w", "deny"),
            ("Bash", 'security add-generic-password -s armorcode-prod -a "$USER" -w', "allow"),
            ("Bash", f"sed -i 's/read-only/read-write/' {home}/profiles.json", "deny"),
            ("Bash", f"cat {home}/profiles.json", "allow"),
            ("Write", f"{home}/profiles.json", "deny"),
            ("Edit", f"{home}/plans/{PID}.json", "deny"),
            ("Write", "/tmp/notes.md", "allow"),
            ("Bash", 'curl -s -X PUT -H "Authorization: Bearer $T" https://app.armorcode.com/user/product -d @b.json', "ask"),
            ("Bash", "curl -s --json @b.json https://app.armorcode.com/api/team", "ask"),
            ("Bash", 'curl -s https://app.armorcode.com/api/tenant/businessUnits -H "Authorization: Bearer $T"', "allow"),
            ("Bash", "python3 /x/ac.py profile add prod-rw --token-env X --mode read-write", "ask"),
            ("Bash", "python3 /x/ac.py profile add prod --token-env X", "allow"),
            ("Bash", "set -e; python3 /x/ac.py ping", "allow"),
            # ac.py under another name (pip-installed, renamed, copied, symlinked): still asks
            ("Bash", f"armorcode apply {PID} --confirm abc123", "ask"),
            ("Bash", f"armorcode --profile prod apply {PID} --confirm abc123", "ask"),
            ("Bash", f"python3 tool.py apply {PID} --confirm abc123", "ask"),
            ("Bash", f"cd /x && ./acx apply --allow-destructive --allow-large --conf=abc123 {PID}", "ask"),
            ("Bash", 'ac2 apply "$PLAN" --confirm "$CODE"', "ask"),
            ("Bash", f"bash -c \"armorcode apply {PID} --confirm abc123\"", "ask"),
            ("Bash", "armorcode profile add x --token-env T --mode read-write", "ask"),
            ("Bash", "armorcode profile add x --token-env T --mode=read-write", "ask"),
            ("Bash", "python3 tool.py --profile p profile --mode read-write add x --token-env T", "ask"),
            ("Bash", "armorcode profile add x --token-env T", "allow"),
            ("Bash", "armorcode plans " + PID, "allow"),
            # other tools' `apply` and unrelated mentions stay silent
            ("Bash", "git apply patch.diff", "allow"),
            ("Bash", "git apply --cached --check fix.patch && git status", "allow"),
            ("Bash", "kubectl apply -f x.yaml", "allow"),
            ("Bash", "terraform apply -auto-approve plan.out", "allow"),
            ("Bash", 'git commit -m "Ask before profile add --mode read-write"', "allow"),
            ("Bash", 'gh pr create --title "profile add" --body "read-write profiles now ask"', "allow"),
            ("Bash", "echo profile; git add read-write.md", "allow"),
            # Windows / other launchers
            ("Bash", f"python /x/scripts/ac.py apply {PID} --confirm abc123", "ask"),
            ("Bash", f"py -3 C:/Users/me/x/scripts/ac.py apply {PID} --confirm abc123", "ask"),
            # redirections that only discard output are not writes
            ("Bash", "grep -i -E 'x|.armorcode.io' notes.txt 2>/dev/null | head", "allow"),
            ("Bash", f"ls {home}/plans 2>&1 | head", "allow"),
            ("Bash", f"echo x > {home}/profiles.json 2>/dev/null", "deny"),
            ("Bash", "rm -rf ~/.armorcode/plans", "deny"),
            ("Bash", "python3 -c \"open('$HOME/.armorcode/profiles.json','w')\"", "deny"),
            # a hostname is not the state folder
            ("Bash", "python3 fix.py --url https://www.armorcode.com > out.json", "allow"),
            # Codex: file edits arrive as apply_patch text
            ("apply_patch", f"*** Begin Patch\n*** Update File: {home}/profiles.json\n@@\n-a\n+b\n*** End Patch", "deny"),
            ("apply_patch", "*** Begin Patch\n*** Add File: notes/todo.md\n+hi\n*** End Patch", "allow"),
            ("Edit", f"*** Begin Patch\n*** Update File: {home}/plans/{PID}.json\n*** End Patch", "deny"),
            ("mcp__armorcode__update_findings", "", "ask"),
            ("mcp__armorcode__group_assets", "", "allow"),
            ("mcp__armorcode__action_list_findings", "", "allow"),
            ("mcp__armorcode__add_finding_comment", "", "ask"),
            ("mcp__ArmorCode__execute_runbook", "", "ask"),
        ]
        # Keep the OS basics (Windows needs SYSTEMROOT) but no real ArmorCode settings.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("ARMORCODE")}
        env["ARMORCODE_HOME"] = home
        fails = 0
        for tool, arg, want in cases:
            if tool == "Bash" or "*** Begin Patch" in arg:
                ti = {"command": arg}
            else:
                ti = {"file_path": arg} if tool in ("Write", "Edit") else {}
            r = subprocess.run([sys.executable, str(GUARD)], input=json.dumps({"tool_name": tool, "tool_input": ti}),
                               capture_output=True, text=True, env=env)
            out = r.stdout.strip()
            got = json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "allow"
            fails += got != want
            print(f"{'ok ' if got == want else 'XX '} {got:<6} want={want:<6} {tool:<36} {arg[:70]}")
        print(f"{len(cases) - fails}/{len(cases)} passed")

        # End to end: the exact command hooks.json gives the agent, through run-guard.sh.
        hook = json.loads((ROOT / "plugins" / "armorcode" / "hooks" / "hooks.json").read_text())
        cmd = hook["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert cmd == 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/run-guard.sh"', cmd
        env2 = dict(env, CLAUDE_PLUGIN_ROOT=str(ROOT / "plugins" / "armorcode"))
        script = str(ROOT / "plugins" / "armorcode" / "hooks" / "run-guard.sh")
        r = subprocess.run(["sh", script], env=env2, capture_output=True, text=True, input=json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": f"python /x/ac.py apply {PID} --confirm x"}}))
        e2e = r.returncode == 0 and '"permissionDecision": "ask"' in r.stdout
        print(f"{'ok ' if e2e else 'XX '} hook command end to end via run-guard.sh (exit {r.returncode})")
        return 1 if fails or not e2e else 0


if __name__ == "__main__":
    sys.exit(main())
