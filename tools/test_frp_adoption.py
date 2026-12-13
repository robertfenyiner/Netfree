#!/usr/bin/env python3
"""Adopt the previous FRP installation with fixtures: no host mutations."""
from contextlib import ExitStack, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('netfree_frp_adopt',ROOT/'install/frp.py')
frp=importlib.util.module_from_spec(spec);spec.loader.exec_module(frp)
ACCOUNTS=[{'name':'frp-casa','uid':996},{'name':'robert-casa','uid':1003}]


class FRPAdoptionTest(unittest.TestCase):
    def test_adoption_only_writes_private_metadata_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as folder,ExitStack() as stack:
            root=Path(folder)
            for name in ['bridge','config','units']:(root/name).mkdir()
            for name in frp.BRIDGE_UNITS:(root/'units'/name).touch()
            stack.enter_context(patch.object(frp,'STATE',root/'state'))
            stack.enter_context(patch.object(frp,'BRIDGE',root/'bridge'))
            stack.enter_context(patch.object(frp,'CONFIG',root/'config'))
            stack.enter_context(patch.object(frp,'SYSTEMD',root/'units'))
            stack.enter_context(patch.object(frp.os,'geteuid',return_value=0))
            stack.enter_context(patch.object(frp,'route_accounts',return_value=ACCOUNTS))
            stack.enter_context(patch.object(frp,'adoption_fingerprint',return_value='fixture-hash'))
            stack.enter_context(patch.object(frp,'user_service',side_effect=lambda args:['systemctl','--user',*args,'frp-test-frps.service']))
            call=stack.enter_context(patch.object(frp,'command',return_value=b'active\n'))
            save=stack.enter_context(patch.object(frp,'save_state',wraps=frp.save_state))
            with redirect_stdout(io.StringIO()):
                frp.adopt_existing();frp.adopt_existing()
            self.assertEqual(save.call_count,1)
            self.assertEqual(frp.load_state()['accounts'],ACCOUNTS)
            self.assertEqual((root/'state/state.json').stat().st_mode&0o777,0o600)
            for args in [c.args[0] for c in call.call_args_list]:
                self.assertIn('is-active',args)
                self.assertFalse(any(x in args for x in ('start','stop','restart','reload','enable','disable')))
            self.assertEqual(set((root/'bridge').iterdir()),set())

    def test_symmetric_owner_rules_are_required_and_robert_cannot_be_adopted(self):
        def identity(uid):return SimpleNamespace(pw_name={996:'frp-casa',1003:'robert-casa',1001:'robert'}[uid],pw_shell='/bin/false')
        hooks=b'-A OUTPUT -m owner --uid-owner 996 -j NF443TEST\n-A OUTPUT -m owner --uid-owner 1003 -j NF443TEST\n'
        with patch.object(frp,'command',return_value=hooks),patch.object(frp.pwd,'getpwuid',side_effect=identity):
            self.assertEqual(frp.route_accounts(),ACCOUNTS)
        with patch.object(frp,'command',side_effect=[hooks,b'',hooks]):
            with self.assertRaises(frp.WizardError):frp.route_accounts()
        protected=b'-A OUTPUT -m owner --uid-owner 1001 -j NF443TEST\n'
        with patch.object(frp,'command',return_value=protected),patch.object(frp.pwd,'getpwuid',side_effect=identity):
            with self.assertRaises(frp.WizardError):frp.route_accounts()

    def test_unrecognized_owner_rule_cannot_be_silently_ignored(self):
        with patch.object(frp,'command',return_value=b'-A OUTPUT -j NF443TEST\n'):
            with self.assertRaises(frp.WizardError):frp.route_accounts()

    def test_external_routing_change_blocks_management(self):
        state={'mode':'adopted','role':'vps','accounts':ACCOUNTS,'route_hash':'old'}
        with patch.object(frp,'adoption_fingerprint',return_value='new'):
            with self.assertRaises(frp.WizardError):frp.verify_adopted(state)

    def test_stop_is_blocked_before_service_commands_when_sessions_exist(self):
        state={'mode':'adopted','role':'vps','accounts':ACCOUNTS,'units':frp.BRIDGE_UNITS}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_adopted'),patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=996)),patch.object(frp.subprocess,'run',return_value=SimpleNamespace(returncode=0)),patch.object(frp,'command') as command:
            with self.assertRaises(frp.WizardError):frp.stop_managed()
            command.assert_not_called()

    def test_start_never_restarts_active_units_or_reapplies_routes(self):
        state={'mode':'adopted','role':'vps','units':frp.BRIDGE_UNITS}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_adopted'),patch.object(frp,'user_service',return_value=['systemctl','--user','is-active','frp-test-frps.service']),patch.object(frp.subprocess,'run',return_value=SimpleNamespace(returncode=0)),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.start_managed();command.assert_not_called()

    def test_read_only_diagnostic_preserves_separation(self):
        state={'mode':'adopted','role':'vps','phase':'ready','accounts':ACCOUNTS}
        def identity(name):return SimpleNamespace(pw_uid={'frp-casa':996,'robert-casa':1003,'robert':1001}[name])
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_adopted'),patch.object(frp.pwd,'getpwnam',side_effect=identity),patch.object(frp,'command',side_effect=[b'8.8.8.8',b'1.1.1.1',b'8.8.8.8',b'8.8.8.8',b'1.1.1.1']) as command,redirect_stdout(io.StringIO()):
            frp.check_egress()
            self.assertTrue(all('curl' in c.args[0] for c in command.call_args_list))

    def test_add_existing_home_account_is_noop_and_protected_robert_is_rejected(self):
        state={'mode':'adopted','role':'vps','accounts':ACCOUNTS}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_adopted'),patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1003,pw_shell='/bin/false',pw_gecos='sshm,300')),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.add_adopted_account('robert-casa');command.assert_not_called()
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_adopted'),patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1001)):
            with self.assertRaises(frp.WizardError):frp.add_adopted_account('robert')

    def test_new_uid_rollback_removes_only_new_hooks_and_restores_script(self):
        with tempfile.TemporaryDirectory() as folder,ExitStack() as stack:
            root=Path(folder);bridge=root/'bridge';bridge.mkdir()
            original='#!/bin/sh\nset -eu\nif [ "$1" = stop ]; then\n exit 0\nfi\n[ "$1" = start ]\nprintf existing\n'
            (bridge/'route.sh').write_text(original)
            state={'mode':'adopted','role':'vps','accounts':ACCOUNTS}
            stack.enter_context(patch.object(frp,'BRIDGE',bridge))
            stack.enter_context(patch.object(frp,'STATE',root/'state'))
            stack.enter_context(patch.object(frp,'load_state',return_value=state))
            stack.enter_context(patch.object(frp,'verify_adopted'))
            stack.enter_context(patch.object(frp,'check_egress'))
            stack.enter_context(patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=12345,pw_shell='/bin/false',pw_gecos='sshm,300')))
            run=stack.enter_context(patch.object(frp.subprocess,'run',return_value=SimpleNamespace(returncode=1)))
            def fail_after_hooks(args,**kwargs):
                if args[0]=='curl':raise frp.WizardError('fixture unreachable')
                return b''
            stack.enter_context(patch.object(frp,'command',side_effect=fail_after_hooks))
            with self.assertRaises(frp.WizardError):frp.add_adopted_account('new-casa')
            self.assertEqual((bridge/'route.sh').read_text(),original)
            removals=[c.args[0] for c in run.call_args_list if '-D' in c.args[0]]
            self.assertEqual(len(removals),3)
            self.assertTrue(all('12345' in args and '-F' not in args for args in removals))


if __name__=='__main__':unittest.main()
