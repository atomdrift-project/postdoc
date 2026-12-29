#!/usr/bin/env python3
"""Run the real Unix deployment scripts against a disposable mock host."""
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
UNIX = ("Linux", "FreeBSD", "Darwin")
SCRIPT = {"Linux": "deploy.sh", "FreeBSD": "deploy-freebsd.sh", "Darwin": "deploy-macos.sh"}
MOCK = r'''#!/usr/bin/python3
import filecmp, json, os, pathlib, shutil, subprocess, sys
root = pathlib.Path(os.environ['MOCK_ROOT'])
state_path = root / 'state.json'
s = json.loads(state_path.read_text())
cmd, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
if cmd in ('doas', 'sudo'):
    cmd, *args = args
if cmd == 'env':
    while args and '=' in args[0]: args.pop(0)
    cmd, *args = args
s['calls'].append([cmd, args])
def done(code=0):
    state_path.write_text(json.dumps(s)); sys.exit(code)
if cmd == 'id': print('1000'); done()
if cmd == 'uname': print(os.environ['MOCK_PLATFORM']); done()
if cmd == 'getent':
    if args[-1] == 'scan':
        if s.get('legacy_home'): print('scan:x:998:998:scan:' + s['legacy_home'] + ':/usr/sbin/nologin'); done()
        done(2)
    if s['user']: print('postdoc:x:999:999:postdoc:' + s['home'] + ':/usr/sbin/nologin'); done()
    done(2)
if cmd == 'pw':
    if args[0] == 'usershow': done(0 if s['user'] else 1)
    s['user'] = True; done()
if cmd == 'useradd': s['user'] = True; done()
if cmd == 'readlink': print(os.path.realpath(args[-1])); done()
if cmd == 'mkdir': pathlib.Path(args[-1]).mkdir(parents=True, exist_ok=True); done()
if cmd == 'chmod':
    if args[0] != 'a+x': done()
    path = pathlib.Path(args[-1]); path.chmod(path.stat().st_mode | 0o111); done()
if cmd == 'dscl':
    verb, record = args[1], args[2]
    kind = 'user' if record.startswith('/Users/') else 'group'
    if verb == '-list': done()
    if verb == '-create': s[kind] = True; done()
    if not s.get(kind): done(56)
    if record.startswith('/Users/') and args[3:] == ['NFSHomeDirectory']: print('NFSHomeDirectory: ' + s['home'])
    if record.startswith('/Groups/') and args[3:] == ['PrimaryGroupID']: print('PrimaryGroupID: 400')
    done()
if cmd == 'launchctl':
    verb = args[0]
    if verb == 'print':
        if not s.get('loaded'): done(113)
        print('\tstate = ' + ('running' if s['running'] else 'not running') + '\n\truns = ' + str(s['starts'])); done()
    if verb == 'bootout': s['loaded'] = False; s['running'] = False; done()
    if verb in ('bootstrap', 'kickstart'): s['loaded'] = True; s['running'] = True; s['starts'] += 1; done()
    if verb == 'enable': done()
    raise AssertionError(args)
if cmd == 'brew':
    assert args == ['--prefix'], args
    print(root / 'brew'); done()
if cmd == 'grep': done(subprocess.run(['/usr/bin/grep', *args]).returncode)
if cmd == 'test':
    path = pathlib.Path(args[-1])
    check = {'-f': path.is_file, '-L': path.is_symlink}.get(args[0], path.exists)
    done(0 if check() else 1)
if cmd == 'cat': print(pathlib.Path(args[-1]).read_text(), end=''); done()
if cmd == 'sleep':
    if os.environ.get('MOCK_WORKER_CRASH'): s['running'] = False
    done()
if cmd == 'pacman':
    package=args[-1]
    names={'base-devel':['cc','c++'],'pkgconf':['pkg-config']}.get(package,[package])
    for name in names:
        binary=root/'bin'/name; binary.write_text('#!/bin/sh\nexit 0\n'); binary.chmod(0o755)
    done()
if cmd == 'rustup':
    if 'rust' in s:
        rust = s['rust']
        if args == ['toolchain', 'uninstall', 'stable']:
            rust['removed'] = True
            rust['stable'] = None
            done()
        assert args == ['toolchain', 'install', 'stable', '--profile', 'minimal'], args
        if rust.get('removed'):
            if rust.get('repair_fails'): done(1)
            if not rust.get('repair_noop'): rust['stable'] = '1.99.1'; rust['cargo_broken'] = False
        elif not rust.get('install_noop'):
            rust['stable'] = rust.get('installed_version', '1.99.1')
        done(rust.get('install_status', 0) if not rust.get('removed') else 0)
    binary=root/'bin/rustc'; binary.write_text("#!/bin/sh\necho 'rustc 1.99.1 (updated)'\n"); binary.chmod(0o755)
    done()
if cmd in ('rustc', 'cargo'):
    rust = s['rust']
    selected = os.environ.get('RUSTUP_TOOLCHAIN', 'default')
    version = rust.get(selected)
    if not version or (cmd == 'cargo' and rust.get('cargo_broken')):
        print('error: missing or incomplete toolchain', file=sys.stderr); done(1)
    print(cmd + ' ' + version + ' (test)'); done()
if cmd == 'cmp': done(0 if pathlib.Path(args[-1]).exists() and filecmp.cmp(args[-2], args[-1], shallow=False) else 1)
if cmd == 'install':
    paths=[]; mode=0o755; i=0
    while i<len(args):
        if args[i] in ('-o','-g'): i+=2; continue
        if args[i] == '-m': mode=int(args[i+1],8); i+=2; continue
        if args[i].startswith('-m'): mode=int(args[i][2:],8)
        elif not args[i].startswith('-'): paths.append(args[i])
        i+=1
    if '-d' in args:
        for p in paths: pathlib.Path(p).mkdir(parents=True,exist_ok=True); pathlib.Path(p).chmod(mode)
    else:
        shutil.copyfile(paths[0],paths[1]); pathlib.Path(paths[1]).chmod(mode)
    done()
if cmd == 'mktemp':
    import tempfile
    fd,name=tempfile.mkstemp(dir=pathlib.Path(args[0]).parent); os.close(fd); print(name); done()
if cmd == 'mv': os.replace(args[-2],args[-1]); done()
if cmd == 'rm':
    for p in args:
        if not p.startswith('-'): pathlib.Path(p).unlink(missing_ok=True)
    done()
if cmd == 'python3':
    assert 'health' in args
    done(1 if os.environ.get('MOCK_HEALTH_FAIL') else 0)
if cmd == 'systemctl':
    action=args[0]
    if action == '--version': print('systemd 256'); done()
    if action == 'show': print('not-found'); done()
    if action in ('daemon-reload','enable','disable'): done()
    if action == 'is-enabled': print('disabled'); done(1)
    if action in ('restart','start'):
        # Model traversal by postdoc through a legacy scan-owned parent.
        parent = pathlib.Path(s['home']).parent
        if s.get('legacy_parent') and not parent.stat().st_mode & 0o001:
            print('Changing to the requested working directory failed: Permission denied', file=sys.stderr)
            done(1)
        if action == 'restart' or not s['running']: s['starts']+=1
        s['running']=True; done()
    if action == 'is-active': done(0 if args[-1].startswith('postdoc') and s['running'] else 3)
    if action == 'stop': done()
    raise AssertionError(args)
if cmd == 'sysrc':
    if args[0] == '-n':
        if args[1] in s['rcconf']: print(s['rcconf'][args[1]]); done()
        done(1)
    k,v=args[0].split('=',1); s['rcconf'][k]=v; done()
if cmd == 'service':
    if args[-1] in ('restart','start'): s['starts']+=1; s['running']=True; done()
    if args[-1] in ('onestatus','status'): done(0 if args[0].startswith('postdoc') and s['running'] else 1)
    done()
if cmd in ('chown','touch','journalctl','plutil','tail'): done()
raise AssertionError((cmd,args))
'''


def changes_service(calls):
    """Whether a deploy touched the host's accounts or services; dscl -read is a lookup."""
    return any(command in ("install", "useradd", "pw", "service", "systemctl", "launchctl") or
               (command == "dscl" and "-create" in args) for command, args in calls)


class Host:
    def __init__(self, platform="Linux", existing=False):
        self.temp = tempfile.TemporaryDirectory(prefix="postdoc-host-test-")
        # Resolved, as deploy resolves the service home: macOS's /var is a symlink.
        self.root = Path(self.temp.name).resolve()
        self.platform = platform
        self.scripts = self.root / "scripts"
        shutil.copytree(SCRIPTS, self.scripts)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.home = self.root / "state-parent" / "postdoc"
        self.operator = self.root / "operator"
        (self.operator / ".tok").mkdir(parents=True)
        for name in ("hopper", "scan", "llm", "openrouter", "rules"):
            (self.operator / ".tok" / name).write_text(name + " token\n")
        self.config = self.root / "config"
        self.units = self.root / "units"
        self.units.mkdir()
        self.build = self.root / "postdoc-build"
        self.build.write_text("#!/bin/sh\nexit 0\n")
        self.build.chmod(0o755)
        state = dict(calls=[], user=existing, home=str(self.home), running=False, starts=0, rcconf={})
        (self.root / "state.json").write_text(json.dumps(state))
        for command in ("doas", "sudo", "id", "uname", "getent", "pw", "useradd", "readlink", "cmp", "install",
                        "systemctl", "sysrc", "service", "mv", "chown", "touch", "journalctl", "mkdir", "chmod", "sleep",
                        "dscl", "launchctl", "brew", "plutil", "tail"):
            executable = self.bin / command
            executable.write_text(MOCK)
            executable.chmod(0o755)
        for command in ("dirname", "cut", "grep", "tr", "mktemp", "rm", "sed", "head", "awk", "cat", "find", "python3"):
            (self.bin / command).symlink_to(shutil.which(command))
        for command in ("7zz", "upx", "innoextract"):
            executable = self.bin / command
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
        # Every filesystem mutation and command stays inside this fixture.
        for script in SCRIPT.values():
            path = self.scripts / script
            source = path.read_text()
            for old, new in (("/var/lib/atomdrift", self.home.parent), ("/var/db/atomdrift/postdoc", self.home),
                             ("/usr/local/etc/postdoc", self.config), ("/etc/postdoc", self.config),
                             ("/etc/systemd/system", self.units), ("/usr/local/etc/rc.d", self.units),
                             ("/Library/LaunchDaemons", self.units), ("/var/log", self.root)):
                source = source.replace(old, str(new))
            source = source.replace('PATH="/usr/local/sbin:/usr/sbin:/sbin:$PATH"', 'PATH="$PATH"')
            source = source.replace('PATH="/usr/sbin:/sbin:$PATH:/opt/homebrew/bin:/usr/local/bin"', 'PATH="$PATH"')
            path.write_text(source)
        helper = self.scripts / "deploy-deps.sh"
        helper.write_text(helper.read_text().replace("SERVICE_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "SERVICE_PATH=" + str(self.bin)))
        self.env = {k: v for k, v in os.environ.items() if k not in ("HOPPER_TOKEN_FILE", "SCAN_TOKEN_FILE", "LLM_TOKEN_FILE", "TOKEN_FILE", "SCAN_LLM_KEY", "OPENROUTER_TOKEN_FILE", "RULES_TOKEN_FILE", "FEED", "TRAITS_DIR", "HOPPER_REPLICA", "DEPLOY_NAMED", "WORKERS", "IDLE", "BIND", "ALLOW_CIDR", "DATA_DIR", "MAX_RSS_GB")}
        self.env.update(PATH=str(self.bin), HOME=str(self.operator), MOCK_ROOT=str(self.root),
                        MOCK_PLATFORM=platform, LLM="https://llm.example/v1", LLM_MODEL="", MEMORY_MAX="1G", HEALTH_WAIT="1",
                        # Installing scanners is exercised by test-deploy-scanners.py.
                        SCANNERS="none")

    def run(self, mode="serve", url="https://hopper.example", **env):
        return subprocess.run(["/bin/sh", str(self.scripts / SCRIPT[self.platform]), mode, url, str(self.build)],
                              env={**self.env, **env}, capture_output=True, text=True)

    def state(self):
        return json.loads((self.root / "state.json").read_text())

    def unit_name(self, mode):
        if self.platform == "Linux":
            return "postdoc.service" if mode == "serve" else "postdoc-worker.service"
        if self.platform == "Darwin":
            return "dev.atomdrift.postdoc.plist" if mode == "serve" else "dev.atomdrift.postdoc-worker.plist"
        return "postdoc" if mode == "serve" else "postdoc_worker"

    def rules_dir(self):
        """Where cleave's dirs::config_dir() puts the rules token in the service home."""
        return self.home / ("Library/Application Support" if self.platform == "Darwin" else ".config") / "atomdrift"

    def job(self, mode):
        """The launchd job a macOS deploy installed."""
        return plistlib.loads((self.units / self.unit_name(mode)).read_bytes())

    def command(self, mode):
        """The service's command line, environment included, as words."""
        if self.platform == "Darwin":
            return self.job(mode)["ProgramArguments"]
        text = (self.units / self.unit_name(mode)).read_text()
        if self.platform == "Linux":
            return shlex.split(next(line.split("=", 1)[1] for line in text.splitlines() if line.startswith("ExecStart=")))
        stub = self.root / "rc.subr"
        stub.write_text('load_rc_config() { :; }\nrun_rc_command() { printf "%s" "$command_args"; }\n')
        fixture = self.root / "generated.rc"
        fixture.write_text(text.replace("/etc/rc.subr", str(stub)))
        return shlex.split(subprocess.run(["/bin/sh", str(fixture), "start"], capture_output=True, text=True, check=True).stdout)

    def argv(self, mode):
        words = self.command(mode)
        return words[words.index(mode, 1 if self.platform != "FreeBSD" else words.index("/usr/bin/env")):]

    def pairs(self, mode):
        words = self.argv(mode)
        return [words[i:i + 2] for i in range(len(words) - 1)]

    def environment(self, mode):
        if self.platform == "Darwin":
            return [k + "=" + v for k, v in self.job(mode)["EnvironmentVariables"].items()]
        if self.platform == "Linux":
            text = (self.units / self.unit_name(mode)).read_text()
            return [json.loads(line.split("=", 1)[1]) for line in text.splitlines() if line.startswith("Environment=")]
        words = self.command(mode)
        return words[words.index("/usr/bin/env") + 1:words.index(mode, words.index("/usr/bin/env"))]

    def close(self):
        self.temp.cleanup()


class DeployTests(unittest.TestCase):
    def host(self, **kwargs):
        host = Host(**kwargs)
        self.addCleanup(host.close)
        return host

    def test_linux_repairs_legacy_scan_parent_on_deploy_and_redeploy(self):
        for mode in ("worker", "serve"):
            with self.subTest(mode=mode):
                host = self.host(existing=True)
                host.home.parent.mkdir()
                state = host.state()
                state["legacy_parent"] = True
                (host.root / "state.json").write_text(json.dumps(state))
                for _ in range(2):
                    host.home.parent.chmod(0o750)
                    result = host.run(mode=mode)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(host.home.parent.stat().st_mode & 0o777, 0o751)
                    self.assertEqual(host.home.stat().st_mode & 0o777, 0o750)
                    # fletch trusts postdoc's cache only under directories no
                    # other user owns: the scan-owned parent is handed to root.
                    calls = host.state()["calls"]
                    parent = str(host.home.parent)
                    self.assertIn(["chown", ["root:root", parent]], calls)
                    self.assertIn(["chmod", ["go-w", parent]], calls)
                self.assertEqual(host.state()["starts"], 1)
                unit = host.units / ("postdoc-worker.service" if mode == "worker" else "postdoc.service")
                self.assertIn("Type=exec\n", unit.read_text())

    def test_redeploy_does_not_restart_and_rotation_does(self):
        for platform in UNIX:
            with self.subTest(platform=platform):
                host = self.host(platform=platform)
                first = host.run()
                self.assertEqual(first.returncode, 0, first.stderr)
                second = host.run()
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertEqual(host.state()["starts"], 1)
                (host.operator / ".tok/scan").write_text("rotated API token\n")
                self.assertEqual(host.run().returncode, 0)
                self.assertEqual(host.state()["starts"], 2)

    def test_a_symlink_in_the_service_home_stops_the_deploy(self):
        for platform in UNIX:
            for name in (".tok", "bin"):
                with self.subTest(platform=platform, name=name):
                    host = self.host(platform=platform, existing=True)
                    victim = host.root / "victim"
                    victim.mkdir()
                    victim.chmod(0o755)
                    host.home.mkdir(parents=True)
                    (host.home / name).symlink_to(victim)
                    result = host.run()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("is a symlink", result.stderr)
                    self.assertEqual(victim.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(list(victim.iterdir()), [])
                    self.assertEqual(host.state()["starts"], 0)

    def test_legacy_credentials_migrate_without_overwriting_current_credentials(self):
        for platform in UNIX:
            with self.subTest(platform=platform):
                host = self.host(platform=platform)
                legacy = host.root / "scan-home"
                (legacy / ".tok").mkdir(parents=True)
                state = host.state()
                state["legacy_home"] = str(legacy)
                (host.root / "state.json").write_text(json.dumps(state))
                for name in ("hopper", "scan", "llm", "openrouter"):
                    (legacy / ".tok" / name).write_text("legacy-" + name + "-secret\n")
                    (host.operator / ".tok" / name).unlink()
                overridden = host.run(LLM="openrouter", OPENROUTER_TOKEN_FILE=str(host.root / "missing-key"))
                self.assertNotEqual(overridden.returncode, 0, "explicit source overrides must not inherit a legacy key")
                result = host.run(LLM="openrouter")
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in ("hopper", "scan", "llm", "openrouter"):
                    installed = host.home / ".tok" / name
                    self.assertEqual(installed.read_text(), "legacy-" + name + "-secret\n")
                    self.assertEqual(installed.stat().st_mode & 0o777, 0o600)
                    (legacy / ".tok" / name).write_text("stale-secret\n")
                result = host.run(LLM="openrouter")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(host.state()["starts"], 1)
                (host.operator / ".tok/llm").write_text("operator-secret\n")
                result = host.run(LLM="openrouter")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((host.home / ".tok/llm").read_text(), "operator-secret\n")
                self.assertNotIn("-secret", json.dumps(host.state()))

    def test_worker_crash_during_startup_fails_deploy(self):
        for platform in ("Linux", "Darwin"):
            with self.subTest(platform=platform):
                host = self.host(platform=platform)
                result = host.run(mode="worker", MOCK_WORKER_CRASH="1")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("exited during startup", result.stderr)

    def test_macos_daemon_runs_as_a_hidden_service_account(self):
        host = self.host(platform="Darwin")
        result = host.run(mode="worker", NICE="-5")
        self.assertEqual(result.returncode, 0, result.stderr)
        creates = [args for command, args in host.state()["calls"] if command == "dscl" and args[1] == "-create"]
        self.assertIn([".", "-create", "/Users/_postdoc", "IsHidden", "1"], creates)
        self.assertIn([".", "-create", "/Users/_postdoc", "NFSHomeDirectory", str(host.home)], creates)
        job = host.job("worker")
        self.assertEqual((job["Label"], job["UserName"], job["GroupName"]),
                         ("dev.atomdrift.postdoc-worker", "_postdoc", "_postdoc"))
        self.assertEqual(job["ProgramArguments"][0], str(host.home / "bin/postdoc"))
        self.assertEqual(job["WorkingDirectory"], str(host.home))
        self.assertEqual(job["Nice"], -5)
        self.assertTrue(job["KeepAlive"])
        self.assertTrue(job["EnvironmentVariables"]["PATH"].startswith(str(host.root / "brew/bin") + ":"))
        self.assertTrue((host.home / "tmp").is_dir())
        # A redeploy finds the account and changes nothing.
        again = host.run(mode="worker", NICE="-5")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(host.state()["starts"], 1)
        self.assertEqual(len([1 for command, args in host.state()["calls"]
                              if command == "dscl" and args[1] == "-create"]), len(creates))

    def test_missing_llm_credentials_fail_before_service_changes(self):
        for platform in UNIX:
            for chain in ("https://llm.example/v1", "https://llm.example/v1,openrouter", "openrouter"):
                with self.subTest(platform=platform, chain=chain):
                    host = self.host(platform=platform)
                    for name in ("llm", "openrouter"):
                        (host.operator / ".tok" / name).unlink()
                    result = host.run(mode="worker", LLM=chain)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("credential", result.stderr)
                    self.assertFalse(changes_service(host.state()["calls"]))

    def test_llm_key_must_match_an_endpoint_and_disabled_llm_needs_no_key(self):
        host = self.host()
        (host.operator / ".tok/llm").unlink()
        result = host.run(mode="worker", LLM="https://llm.example/v1")
        self.assertNotEqual(result.returncode, 0, "an unrelated OpenRouter key must not satisfy a direct endpoint")
        (host.operator / ".tok/openrouter").unlink()
        result = host.run(mode="worker", LLM="")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_mixed_llm_chain_accepts_either_applicable_key(self):
        for name in ("llm", "openrouter"):
            with self.subTest(missing=name):
                host = self.host()
                (host.operator / ".tok" / name).unlink()
                result = host.run(mode="worker", LLM="https://llm.example/v1,openrouter")
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_blank_tokens_fail_before_any_service_changes(self):
        for name in ("scan", "hopper", "llm", "openrouter", "rules"):
            host = self.host()
            (host.operator / ".tok" / name).write_text(" \t\n")
            result = host.run()
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(any(command in ("install", "useradd", "service", "systemctl") for command, _ in host.state()["calls"]))

    def test_dropin_overriding_the_command_or_memory_fails_before_any_service_changes(self):
        for line in ("ExecStart=\nExecStart=/bin/postdoc serve", "MemoryMax=192G", "  MemoryLow = 64G"):
            with self.subTest(line=line):
                host = self.host()
                dropins = host.units / "postdoc.service.d"
                dropins.mkdir()
                (dropins / "capacity.conf").write_text("[Service]\n" + line + "\n")
                result = host.run()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("capacity.conf", result.stderr)
                self.assertFalse(changes_service(host.state()["calls"]))

    def test_additive_dropin_is_left_alone_and_stop_failure_never_dumps_core(self):
        host = self.host()
        dropins = host.units / "postdoc.service.d"
        dropins.mkdir()
        (dropins / "limits.conf").write_text("[Service]\nLimitCORE=0\n")
        result = host.run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TimeoutStopFailureMode=kill\n", (host.units / "postdoc.service").read_text())

    def test_installed_credentials_survive_missing_sources(self):
        host = self.host()
        self.assertEqual(host.run().returncode, 0)
        for name in ("scan", "hopper", "llm", "rules"):
            (host.operator / ".tok" / name).unlink()
        result = host.run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(host.state()["starts"], 1)

    def test_explicit_settings_reach_unit_and_manifest(self):
        host = self.host()
        result = host.run(WORKERS="8", IDLE="0", BIND="0.0.0.0:50123", ALLOW_CIDR="10.0.0.0/8", MAX_RSS_GB="-1",
                          DEPLOY_NAMED="SCANNERS")
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = (host.units / "postdoc.service").read_text()
        args = shlex.split(next(line.split("=", 1)[1] for line in unit.splitlines() if line.startswith("ExecStart=")))
        self.assertEqual(args[args.index("--workers") + 1], "8")
        self.assertEqual(args[args.index("--idle-worker-slots") + 1], "0")
        self.assertEqual(args[args.index("--scanners") + 1], "none")
        saved = json.loads((host.config / "serve.json").read_text())
        self.assertEqual(saved["BIND"], "0.0.0.0:50123")
        self.assertEqual(saved["SCANNERS"], "none", "kept for the next rollout")
        self.assertNotIn("SCAN_LLM_KEY", saved)
        self.assertIn("WorkingDirectory=" + str(host.home) + "\n", unit)

    def test_make_default_llm_chain_reaches_services_and_keeps_keys_separate(self):
        env = {key: value for key, value in os.environ.items()
               if key not in ("LLM", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
        result = subprocess.run(
            ["make", "--no-print-directory", "-s", "-f", "Makefile", "-f", "-", "postdoc-test-llm-default"],
            input="postdoc-test-llm-default:\n\t@printf '%s' '$(LLM)'\n",
            cwd=SCRIPTS.parent, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        chain = result.stdout
        self.assertEqual(chain, "http://10.9.8.149:9000/v1,http://10.9.8.14:9000/v1,https://router.atomdrift.net/v1,https://router2.atomdrift.net/v1")
        for platform in UNIX:
            for mode in ("serve", "worker"):
                with self.subTest(platform=platform, mode=mode):
                    host = self.host(platform=platform)
                    deployed = host.run(mode=mode, LLM=chain)
                    self.assertEqual(deployed.returncode, 0, deployed.stderr)
                    saved = json.loads((host.config / (mode + ".json")).read_text())
                    self.assertNotIn("LLM", saved, "a default is not pinned on the host")
                    if platform == "Linux":
                        unit = host.units / ("postdoc.service" if mode == "serve" else "postdoc-worker.service")
                        unit_text = unit.read_text()
                        self.assertIn("SCAN_LLM=" + chain, unit_text)
                        self.assertIn(f"SCAN_SPOOL_ROOT={host.home}/spool", unit_text)
                    elif platform == "Darwin":
                        self.assertIn("SCAN_LLM=" + chain, host.environment(mode))
                    else:
                        name = "postdoc" if mode == "serve" else "postdoc_worker"
                        self.assertEqual(host.state()["rcconf"][name + "_llm"], chain)
                    for name in ("llm", "openrouter"):
                        self.assertEqual((host.home / ".tok" / name).read_text(), name + " token\n")

    def test_worker_paths_with_spaces_and_freebsd_llm_clear(self):
        host = self.host(platform="FreeBSD", existing=True)
        result = host.run("worker", DATA_DIR="/samples/data dir", WORKERS="2", LLM="", LLM_MODEL="a model with spaces")
        self.assertEqual(result.returncode, 0, result.stderr)
        script = (host.units / "postdoc_worker").read_text()
        # Execute the generated rc.d shell with a stub rc.subr to inspect argv.
        stub = host.root / "rc.subr"
        stub.write_text('load_rc_config() { :; }\nrun_rc_command() { printf "%s" "$command_args"; }\n')
        fixture = host.root / "generated.rc"
        fixture.write_text(script.replace("/etc/rc.subr", str(stub)))
        parsed = subprocess.run(["/bin/sh", str(fixture), "start"], capture_output=True, text=True)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        self.assertIn("/samples/data dir", shlex.split(parsed.stdout))
        self.assertIn("SCAN_LLM_MODEL=a model with spaces", shlex.split(parsed.stdout))
        self.assertEqual(host.state()["rcconf"]["postdoc_worker_llm"], "")

    def test_zero_day_feed_is_the_default_and_gets_a_private_token(self):
        for platform in UNIX:
            for mode in ("serve", "worker"):
                with self.subTest(platform=platform, mode=mode):
                    host = self.host(platform=platform)
                    source = host.operator / ".tok/rules"
                    first = host.run(mode=mode)
                    self.assertEqual(first.returncode, 0, first.stderr)
                    self.assertNotIn("FEED", json.loads((host.config / (mode + ".json")).read_text()))
                    self.assertIn(["--feed", "zero-day"], host.pairs(mode))
                    installed = host.rules_dir() / "isotope13-api.json"
                    self.assertEqual(json.loads(installed.read_text()), {"token": "rules token"})
                    self.assertEqual(installed.stat().st_mode & 0o777, 0o600)
                    source.write_text("rotated rules secret\n")
                    rotated = host.run(mode=mode)
                    self.assertEqual(rotated.returncode, 0, rotated.stderr)
                    self.assertEqual(host.state()["starts"], 2)
                    self.assertEqual(json.loads(installed.read_text()), {"token": "rotated rules secret"})
                    source.unlink()
                    again = host.run(mode=mode)
                    self.assertEqual(again.returncode, 0, again.stderr)
                    self.assertEqual(host.state()["starts"], 2)
                    self.assertNotIn("rules secret", json.dumps(host.state()))

    def test_rules_token_file_overrides_the_source(self):
        host = self.host()
        (host.operator / ".tok/rules").unlink()
        token = host.operator / "subscription"
        token.write_text("custom rules secret\n")
        result = host.run(RULES_TOKEN_FILE=str(token))
        self.assertEqual(result.returncode, 0, result.stderr)
        installed = host.rules_dir() / "isotope13-api.json"
        self.assertEqual(json.loads(installed.read_text()), {"token": "custom rules secret"})

    def test_rules_settings_fail_before_any_service_changes(self):
        traits = self.host().root
        for platform in UNIX:
            for env, message in (({}, "FEED=oss"), ({"FEED": "supporter"}, "FEED must be"),
                                 ({"TRAITS_DIR": "relative/traits"}, "absolute"),
                                 ({"TRAITS_DIR": "/nonexistent/traits"}, "not a directory"),
                                 ({"TRAITS_DIR": str(traits), "FEED": "oss"}, "not both")):
                with self.subTest(platform=platform, env=env):
                    host = self.host(platform=platform)
                    (host.operator / ".tok/rules").unlink()
                    result = host.run(mode="worker", **env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertFalse(changes_service(host.state()["calls"]))

    def test_oss_feed_needs_no_token_and_survives_rollout(self):
        for platform in UNIX:
            with self.subTest(platform=platform):
                host = self.host(platform=platform)
                (host.operator / ".tok/rules").unlink()
                result = host.run(FEED="oss")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(["--feed", "oss"], host.pairs("serve"))
                self.assertFalse(host.rules_dir().exists())
                saved = json.loads((host.config / "serve.json").read_text())
                self.assertEqual(saved["FEED"], "oss")
                again = host.run(FEED=saved["FEED"])
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual(host.state()["starts"], 1)

    def test_traits_dir_replaces_the_feed(self):
        for platform in UNIX:
            for mode in ("serve", "worker"):
                with self.subTest(platform=platform, mode=mode):
                    host = self.host(platform=platform)
                    (host.operator / ".tok/rules").unlink()
                    traits = host.root / "local traits"
                    traits.mkdir()
                    result = host.run(mode=mode, TRAITS_DIR=str(traits))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn("--feed", host.argv(mode))
                    self.assertIn("CLEAVE_TRAITS_DIR=" + str(traits), host.environment(mode))
                    if platform == "Linux":
                        unit = (host.units / host.unit_name(mode)).read_text()
                        self.assertIn("BindReadOnlyPaths=" + json.dumps(str(traits)) + "\n", unit)
                    self.assertFalse(host.rules_dir().exists())
                    saved = json.loads((host.config / (mode + ".json")).read_text())
                    self.assertEqual(saved["TRAITS_DIR"], str(traits))

    def test_replica_reaches_only_a_server_with_a_primary(self):
        replica = "http://ro.lan:8081,https://ro.example"
        for platform in UNIX:
            with self.subTest(platform=platform):
                host = self.host(platform=platform)
                result = host.run(HOPPER_REPLICA=replica)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(["--hopper-replica", replica], host.pairs("serve"))
                result = host.run(mode="worker", HOPPER_REPLICA=replica)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("--hopper-replica", host.argv("worker"))
        host = self.host()
        result = host.run(url="", HOPPER_REPLICA=replica)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--hopper-replica", host.argv("serve"), "a replica is no corpus without a primary")

    def test_only_named_addresses_are_saved(self):
        replica = "https://ro.example"
        for mode, key in (("serve", "HOPPER"), ("worker", "URL")):
            with self.subTest(mode=mode):
                host = self.host()
                result = host.run(mode=mode, HOPPER_REPLICA=replica)
                self.assertEqual(result.returncode, 0, result.stderr)
                saved = json.loads((host.config / (mode + ".json")).read_text())
                self.assertNotIn(key, saved)
                self.assertNotIn("HOPPER_REPLICA", saved)
                result = host.run(mode=mode, HOPPER_REPLICA=replica, DEPLOY_NAMED="HOPPER HOPPER_REPLICA")
                self.assertEqual(result.returncode, 0, result.stderr)
                saved = json.loads((host.config / (mode + ".json")).read_text())
                self.assertEqual(saved[key], "https://hopper.example")
                self.assertEqual(saved.get("HOPPER_REPLICA"), replica if mode == "serve" else None)

    def test_only_named_defaulted_settings_are_saved(self):
        # The Makefile always hands the deploy its LLM, LLM_MODEL and
        # SCANNERS. Saved when only defaulted, they outlived every later
        # default: mci kept the Oct 23 LLM chain through every rollout.
        for mode in ("serve", "worker"):
            with self.subTest(mode=mode):
                host = self.host()
                result = host.run(mode=mode, LLM="https://llm.example/v1", LLM_MODEL="m", SCANNERS="none")
                self.assertEqual(result.returncode, 0, result.stderr)
                saved = json.loads((host.config / (mode + ".json")).read_text())
                for key in ("LLM", "LLM_MODEL", "SCANNERS"):
                    self.assertNotIn(key, saved)
                result = host.run(mode=mode, LLM="https://llm.example/v1", LLM_MODEL="m", SCANNERS="none",
                                  DEPLOY_NAMED="LLM LLM_MODEL SCANNERS")
                self.assertEqual(result.returncode, 0, result.stderr)
                saved = json.loads((host.config / (mode + ".json")).read_text())
                self.assertEqual((saved["LLM"], saved["LLM_MODEL"], saved["SCANNERS"]),
                                 ("https://llm.example/v1", "m", "none"))

    def test_make_names_only_settings_the_operator_gave(self):
        probe = "postdoc-test-named:\n\t@printf '%s' '$(DEPLOY_NAMED)'\n"
        base = {key: value for key, value in os.environ.items()
                if key not in ("LLM", "LLM_MODEL", "SCANNERS", "HOPPER", "HOPPER_REPLICA", "URL",
                               "MAKEFLAGS", "MFLAGS", "MAKELEVEL")}

        def named(*args, **env):
            result = subprocess.run(
                ["make", "--no-print-directory", "-s", "-f", "Makefile", "-f", "-", "postdoc-test-named", *args],
                input=probe, cwd=SCRIPTS.parent, env={**base, **env}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.split()

        self.assertEqual(named(), [])
        self.assertEqual(named("LLM=https://llm.example/v1", "SCANNERS=clamav"), ["LLM", "SCANNERS"])
        self.assertEqual(named(LLM_MODEL="m", HOPPER_REPLICA="https://ro.example"), ["HOPPER_REPLICA", "LLM_MODEL"])

    def test_make_defaults_scanners_to_clamav(self):
        env = {key: value for key, value in os.environ.items()
               if key not in ("SCANNERS", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
        result = subprocess.run(
            ["make", "--no-print-directory", "-s", "-f", "Makefile", "-f", "-", "postdoc-test-scanners-default"],
            input="postdoc-test-scanners-default:\n\t@printf '%s' '$(SCANNERS)'\n",
            cwd=SCRIPTS.parent, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "clamav")

    def test_rollout_follows_the_default_past_a_saved_former_default(self):
        host = self.host()
        manifest = host.root / "serve.json"
        export = ["python3", str(SCRIPTS / "deploy-config.py"), "export", str(manifest), "unused"]
        for former in ("http://10.9.8.149:8000/v1", "https://llm.isotope13.ai/v1,http://10.9.8.14:8000/v1,openrouter"):
            with self.subTest(former=former):
                manifest.write_text(json.dumps({"LLM": former, "SCANNERS": "none"}))
                exported = subprocess.run(export, capture_output=True, text=True, check=True).stdout
                self.assertEqual(exported, "export SCANNERS=none\n")
        manifest.write_text(json.dumps({"LLM": "https://llm.example/v1"}))
        exported = subprocess.run(export, capture_output=True, text=True, check=True).stdout
        self.assertEqual(exported, "export LLM=https://llm.example/v1\n", "a chain the operator chose is kept")

    def test_rollout_drops_the_retired_enriched_setting(self):
        host = self.host()
        manifest = host.root / "worker.json"
        manifest.write_text(json.dumps({"ENRICHED": "0", "URL": "https://hopper.example"}))
        exported = subprocess.run(["python3", str(SCRIPTS / "deploy-config.py"), "export", str(manifest), "unused"],
                                  capture_output=True, text=True, check=True).stdout
        self.assertEqual(exported, "export URL=https://hopper.example\n")

    def test_openrouter_key_is_installed_without_argv_disclosure(self):
        host = self.host()
        for name in ("llm", "openrouter"):
            (host.operator / ".tok" / name).unlink()
        result = host.run(LLM="openrouter", SCAN_LLM_KEY="secret-test-key")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((host.home / ".tok/openrouter").read_text(), "secret-test-key\n")
        self.assertNotIn("secret-test-key", json.dumps(host.state()))

    def test_freebsd_endpoint_chain_is_one_literal_argument(self):
        host = self.host(platform="FreeBSD")
        endpoint = "https://llm.example/o'neil/v1, openrouter"
        result = host.run(LLM=endpoint)
        self.assertEqual(result.returncode, 0, result.stderr)
        stub = host.root / "rc.subr"
        stub.write_text('load_rc_config() { :; }\nrun_rc_command() { printf "%s" "$command_args"; }\n')
        fixture = host.root / "generated.rc"
        fixture.write_text((host.units / "postdoc").read_text().replace("/etc/rc.subr", str(stub)))
        parsed = subprocess.run(["/bin/sh", str(fixture), "start"], capture_output=True, text=True)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        self.assertIn("SCAN_LLM=" + endpoint, shlex.split(parsed.stdout))

    def test_readiness_failure_fails_deploy(self):
        host = self.host()
        result = host.run(MOCK_HEALTH_FAIL="1")
        self.assertNotEqual(result.returncode, 0)

    def test_bootstrap_installs_missing_build_tools(self):
        host = self.host()
        (host.root / "Cargo.toml").write_text('rust-version = "1.97"\n')
        for name, body in (("cargo", "exit 0"), ("rustc", "echo 'rustc 1.99.1 (test)'")):
            path = host.bin / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o755)
        (host.bin / "pacman").write_text(MOCK)
        (host.bin / "pacman").chmod(0o755)
        script = host.scripts / "deploy-bootstrap.sh"
        script.write_text(script.read_text().replace('PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"', 'PATH="$PATH"'))
        result = subprocess.run(["/bin/sh", "-c", '. ./scripts/deploy-bootstrap.sh; command -v cc; command -v pkg-config'],
                                cwd=host.root, env=host.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((host.bin / "cc").exists())
        self.assertTrue((host.bin / "c++").exists())
        self.assertTrue((host.bin / "pkg-config").exists())

    def test_existing_home_with_spaces_is_used(self):
        host = self.host(existing=True)
        custom = host.root / "custom home"
        parent_mode = host.root.stat().st_mode
        state = host.state()
        state["home"] = str(custom)
        (host.root / "state.json").write_text(json.dumps(state))
        result = host.run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((custom / "bin/postdoc").exists())
        self.assertIn("WorkingDirectory=" + str(custom) + "\n", (host.units / "postdoc.service").read_text())
        self.assertEqual(host.root.stat().st_mode, parent_mode)

    def test_bootstrap_updates_an_old_toolchain_for_this_build(self):
        host = self.host()
        (host.root / "Cargo.toml").write_text('rust-version = "1.97"\n')
        for name in ("cargo", "cc", "c++", "pkg-config", "git", "curl"):
            path = host.bin / name
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        (host.bin / "rustc").write_text("#!/bin/sh\necho 'rustc 1.20.0 (old)'\n")
        (host.bin / "rustc").chmod(0o755)
        (host.bin / "rustup").write_text(MOCK)
        (host.bin / "rustup").chmod(0o755)
        script = host.scripts / "deploy-bootstrap.sh"
        script.write_text(script.read_text().replace('PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"', 'PATH="$PATH"'))
        result = subprocess.run(["/bin/sh", "-c", '. ./scripts/deploy-bootstrap.sh; printf "%s" "$RUSTUP_TOOLCHAIN"'],
                                cwd=host.root, env=host.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.endswith("stable"))
        self.assertIn(["rustup", ["toolchain", "install", "stable", "--profile", "minimal"]], host.state()["calls"])


class BootstrapRustTests(unittest.TestCase):
    def exercise(self, **rust):
        host = Host()
        self.addCleanup(host.close)
        (host.root / "Cargo.toml").write_text('rust-version = "1.97"\n')
        host.env.pop("RUSTUP_TOOLCHAIN", None)
        state = host.state()
        state["rust"] = rust
        (host.root / "state.json").write_text(json.dumps(state))
        for name in ("cargo", "rustc", "rustup", "cc", "c++", "pkg-config", "git", "curl"):
            path = host.bin / name
            path.write_text(MOCK if name in ("cargo", "rustc", "rustup") else "#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        script = host.scripts / "deploy-bootstrap.sh"
        script.write_text(script.read_text().replace('PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"', 'PATH="$PATH"'))
        result = subprocess.run(
            ["/bin/sh", "-c", '. ./scripts/deploy-bootstrap.sh; printf "selected=%s\\n" "${RUSTUP_TOOLCHAIN:-default}"; cargo build --locked --release'],
            cwd=host.root, env=host.env, capture_output=True, text=True,
        )
        self.assertNotIn("Traceback", result.stderr)
        calls = host.state()["calls"]
        # No build is allowed after an unsuccessful bootstrap.
        self.assertEqual(["cargo", ["build", "--locked", "--release"]] in calls, result.returncode == 0)
        return result, [args for cmd, args in calls if cmd == "rustup"]

    def test_healthy_default_is_preserved(self):
        result, calls = self.exercise(default="1.97.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("selected=default", result.stdout)
        self.assertEqual(calls, [])

    def test_no_default_selects_existing_stable_without_installing(self):
        result, calls = self.exercise(stable="1.99.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("selected=stable", result.stdout)
        self.assertEqual(calls, [])

    def test_missing_toolchain_is_installed(self):
        result, calls = self.exercise()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [["toolchain", "install", "stable", "--profile", "minimal"]])

    def test_incomplete_stable_is_reinstalled_after_unchanged_or_failed_install(self):
        for status in (0, 1):
            with self.subTest(status=status):
                result, calls = self.exercise(install_noop=True, install_status=status)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("selected=stable", result.stdout)
                self.assertEqual(calls, [
                    ["toolchain", "install", "stable", "--profile", "minimal"],
                    ["toolchain", "uninstall", "stable"],
                    ["toolchain", "install", "stable", "--profile", "minimal"],
                ])

    def test_broken_cargo_also_requires_repair(self):
        result, calls = self.exercise(stable="1.99.1", cargo_broken=True, install_noop=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["toolchain", "uninstall", "stable"], calls)

    def test_failed_update_preserves_working_old_stable(self):
        result, calls = self.exercise(stable="1.20.0", install_noop=True, install_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not update stable Rust", result.stderr)
        self.assertEqual(calls, [["toolchain", "install", "stable", "--profile", "minimal"]])

    def test_failed_or_ineffective_repair_stops_before_build(self):
        for failure in ("repair_fails", "repair_noop"):
            with self.subTest(failure=failure):
                result, calls = self.exercise(install_noop=True, **{failure: True})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error:", result.stderr)
                self.assertEqual(len(calls), 3)

    def test_stable_below_required_version_stops_before_build(self):
        result, calls = self.exercise(installed_version="1.96.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Rust 1.97 or newer", result.stderr)
        self.assertEqual(calls, [["toolchain", "install", "stable", "--profile", "minimal"]])


if __name__ == "__main__":
    unittest.main()
