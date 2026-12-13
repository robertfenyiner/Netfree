#!/usr/bin/env python3
"""Exercise new-account exit selection with stub users and private fixture records."""
from pathlib import Path
import importlib.util
import io
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('netfree_frp_egress',ROOT/'install/frp.py')
frp=importlib.util.module_from_spec(spec);spec.loader.exec_module(frp)


def function(text,name):
    start=text.index(name+'() {')
    for match in re.finditer(r'^[ \t]*}[ \t]*$',text[start:],re.M):
        candidate=text[start:start+match.end()]
        if subprocess.run(['bash','-n'],input=candidate,text=True,capture_output=True).returncode==0:
            return candidate
    raise AssertionError('Missing complete function '+name)


def shell(text,stdin=''):
    return subprocess.run(['bash','-c',text],input=stdin,capture_output=True,text=True)


class UserEgressTest(unittest.TestCase):
    def test_both_frontends_share_the_same_helpers_and_offer_explicit_choice(self):
        sources=[(ROOT/name).read_text() for name in ['install/menu','usercodes']]
        for name in ['nf_choose_user_egress','nf_prepare_user_egress','nf_attach_new_user_egress']:
            self.assertEqual(function(sources[0],name),function(sources[1],name))
        for source in sources:
            self.assertIn('nf_choose_user_egress || return 0',source)
            self.assertIn('"${limiteuser}" "$NF_NEW_EGRESS"',source)
            body=function(source,'add_user')
            self.assertLess(body.index('getent passwd'),body.index('nf_prepare_user_egress'))
            self.assertLess(body.index('nf_prepare_user_egress'),body.index('if useradd'))
            self.assertIn('local nf_egress="${5:-vps}"',body)

    def test_prompt_defaults_to_vps_supports_home_and_cancel(self):
        code=function((ROOT/'install/menu').read_text(),'nf_choose_user_egress')
        for answer,status,route in [('\n',0,'vps'),('1\n',0,'vps'),('2\n',0,'home'),('0\n',1,'vps'),('bad\n2\n',0,'home')]:
            result=shell(code+'\nnf_choose_user_egress; r=$?; printf "RESULT|%s|%s" "$r" "$NF_NEW_EGRESS"',answer)
            self.assertIn(f'RESULT|{status}|{route}',result.stdout)

    def test_failed_home_preflight_never_creates_user_or_private_records(self):
        for name in ['install/menu','usercodes']:
            body=function((ROOT/name).read_text(),'add_user')
            prefix=body[:body.index('\n',body.index('nf_prepare_user_egress'))]+'\nprintf UNEXPECTED_CREATE\n}'
            code='getent() { return 1; }; pid_pro() { :; }; nf_prepare_user_egress() { return 1; };\n'+prefix+'\nadd_user qa-fixture fixture-password 30 2 home'
            result=shell(code)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('UNEXPECTED',result.stdout)

    def test_existing_protected_users_return_before_any_action(self):
        for name in ['install/menu','usercodes']:
            body=function((ROOT/name).read_text(),'add_user')
            prefix=body[:body.index('\n',body.index('nf_prepare_user_egress'))]+'\nprintf UNEXPECTED\n}'
            stubs='getent() { return 0; }; pid_pro() { :; }; nf_prepare_user_egress() { printf UNEXPECTED; };\n'
            for user in ['robert','robert-casa']:
                result=shell(stubs+prefix+'\nadd_user '+user+' fixture-password 30 2 home')
                self.assertEqual(result.returncode,1)
                self.assertNotIn('UNEXPECTED',result.stdout)

    def test_full_creation_registers_private_records_and_reports_selected_exit(self):
        for name in ['install/menu','usercodes']:
            for route,summary in [(None,'Salida: VPS.'),('vps','Salida: VPS.'),('home','Salida: Casa')]:
                with self.subTest(source=name,route=route),tempfile.TemporaryDirectory() as folder:
                    root=Path(folder);(root/'passw').mkdir()
                    body=function((ROOT/name).read_text(),'add_user').replace('/etc/VPS-MX/',folder+'/').replace('/etc/userssh',folder+'/private-registry').replace('/root/UDPMOD/config.json',folder+'/absent-config')
                    stubs='''
getent() { return 1; }; pid_pro() { :; }; date() { printf 2099-01-01; }
perl() { printf fixture-hash; }; useradd() { return 0; }; id() { printf 12345; }
nf_prepare_user_egress() { return 0; }
nf_attach_new_user_egress() { printf 'ATTACH|%s|%s|%s|%s\\n' "$1" "$2" "$3" "$NF_ACCOUNT_CREATED"; }
msg() { :; }; fun_trans() { printf '%s' "$*"; }; dpkg() { return 1; }; ps() { :; }; cat() { :; }
'''
                    result=shell(stubs+body+'\nadd_user qa-fixture fixture-password 30 2'+(' '+route if route else ''))
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertIn('ATTACH|qa-fixture|'+(route or 'vps')+'|12345|qa-fixture:12345',result.stdout)
                    self.assertIn(summary,result.stdout)
                    self.assertEqual((root/'passw/qa-fixture').stat().st_mode&0o777,0o600)
                    self.assertEqual((root/'private-registry').stat().st_mode&0o777,0o600)

    def test_attach_failure_locks_only_new_verified_identity(self):
        code=function((ROOT/'install/menu').read_text(),'nf_attach_new_user_egress')
        stubs='id() { printf 12345; }; python3() { return 1; }; usermod() { printf "LOCK|%s\\n" "$*"; };\n'
        result=shell(stubs+code+'\nNF_ACCOUNT_CREATED=qa-fixture:12345; nf_attach_new_user_egress qa-fixture home 12345')
        self.assertEqual(result.returncode,1)
        self.assertIn('LOCK|--lock --expiredate 1970-01-02 qa-fixture',result.stdout)
        self.assertIn('BLOQUEADA',result.stdout)
        for context in ['', 'other:12345']:
            result=shell(stubs+code+'\nNF_ACCOUNT_CREATED="'+context+'"; nf_attach_new_user_egress robert-casa home 12345')
            self.assertEqual(result.returncode,1)
            self.assertNotIn('LOCK|',result.stdout)

    def test_private_record_failure_blocks_new_user_before_routing(self):
        for source in ['install/menu','usercodes']:
          for failure in ['password-file','registry-file']:
            with self.subTest(source=source,failure=failure),tempfile.TemporaryDirectory() as folder:
                if failure=='registry-file':
                    (Path(folder)/'passw').mkdir()
                    (Path(folder)/'private-registry').mkdir()
                body=function((ROOT/source).read_text(),'add_user').replace('/etc/VPS-MX/',folder+'/').replace('/etc/userssh',folder+'/private-registry')
                # The intentionally missing passw directory makes credential writing fail.
                stubs='''
getent() { return 1; }; pid_pro() { :; }; date() { printf 2099-01-01; }
perl() { printf fixture-hash; }; useradd() { return 0; }; id() { printf 12345; }
nf_prepare_user_egress() { return 0; }
nf_attach_new_user_egress() { printf UNEXPECTED_ATTACH; }
usermod() { printf 'BLOCKED|%s\\n' "$*"; }
'''
                result=shell(stubs+body+'\nadd_user qa-fixture fixture-password 30 2 home')
                self.assertEqual(result.returncode,1)
                self.assertIn('BLOCKED|--lock --expiredate 1970-01-02 qa-fixture',result.stdout)
                self.assertNotIn('UNEXPECTED_ATTACH',result.stdout)

    def test_vps_check_rejects_reused_home_uid_without_changing_rules(self):
        identity=SimpleNamespace(pw_uid=1003)
        with patch.object(frp.pwd,'getpwnam',return_value=identity),patch.object(frp,'command',return_value=b'-A OUTPUT -m owner --uid-owner 1003 -j NF443TEST\n') as command:
            with self.assertRaises(frp.WizardError):frp.ensure_vps_user('new-fixture')
            self.assertTrue(all('-S' in call.args[0] for call in command.call_args_list))
        with patch.object(frp.pwd,'getpwnam',return_value=identity),patch.object(frp,'command',return_value=b'') as command,redirect_stdout(io.StringIO()):
            frp.ensure_vps_user('new-fixture')
            self.assertEqual(command.call_count,3)

    def test_invalid_home_candidate_rejected_before_state_network_or_creation(self):
        with patch.object(frp,'load_state') as state,patch.object(frp,'command') as command:
            for candidate in ['bad;command','root','robert']:
                with self.assertRaises(ValueError):frp.home_ready(candidate)
            state.assert_not_called();command.assert_not_called()


if __name__=='__main__':unittest.main()
