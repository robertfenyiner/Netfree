#!/usr/bin/env python3
"""Extra streaming ports: UID-scoped rules, listener-only reload and safe guards."""
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import re
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('netfree_frp_stream',ROOT/'install/frp.py')
frp=importlib.util.module_from_spec(spec);spec.loader.exec_module(frp)


class StreamingSafetyTest(unittest.TestCase):
    def test_extra_rules_are_only_selected_uid_and_three_tcp_ports(self):
        nat,accept=frp.stream_rules(1003)
        self.assertIn('--uid-owner',nat)
        self.assertEqual(nat[nat.index('--uid-owner')+1],'1003')
        self.assertEqual(nat[nat.index('--dports')+1],'8443,8548,32400')
        self.assertIn('REDIRECT',nat)
        self.assertIn('19445',accept)
        self.assertNotIn('OUTPUT',nat)
        self.assertNotIn('-F',nat)

    def test_persistent_script_only_appends_nat_and_removes_its_own_rules(self):
        script=frp.stream_script('robert-casa',1003)
        self.assertIn('id -u robert-casa',script)
        self.assertNotIn('-I NF443TEST 1 -m owner --uid-owner 1003 -p tcp',script)
        self.assertIn('-t nat -A NF443TEST',script)
        self.assertNotIn('-F ',script)
        self.assertNotIn('-X ',script)
        self.assertNotIn('1001',script)
        self.assertNotIn('996',script)
        self.assertEqual(subprocess.run(['sh','-n'],input=script,text=True,capture_output=True).returncode,0)

    def test_home_reload_keeps_existing_permissions_and_only_hups_dedicated_pid(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            original='Port 22222\nListenAddress 127.0.0.1\nAllowUsers frp-iphone\nPermitOpen *:80 *:443\n'
            (root/'sshd_config').write_text(original)
            def command(args,**kwargs):
                if args[:2]==['systemctl','show']:return b'12345\n'
                if args[:2]==['systemctl','is-active']:return b'active\n'
                return b''
            with patch.object(frp,'HOME',root),patch.object(frp.os,'geteuid',return_value=0),patch.object(frp,'command',side_effect=command) as commands,patch.object(frp,'wait_active'),patch.object(frp.os,'kill') as kill,redirect_stdout(io.StringIO()):
                frp.allow_home_streaming()
                kill.assert_called_once_with(12345,signal.SIGHUP)
                frp.allow_home_streaming()
                self.assertEqual(kill.call_count,1)
                self.assertTrue(all('restart' not in c.args[0] and 'reload' not in c.args[0] for c in commands.call_args_list))
            changed=(root/'sshd_config').read_text()
            self.assertIn('PermitOpen *:80 *:443 *:8443 *:8548 *:32400',changed)
            self.assertNotIn('PermitOpen any',changed)
            self.assertEqual(len(list((root/'streaming-backups').iterdir())),1)

    def test_invalid_home_config_does_not_send_signal(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'sshd_config').write_text('Port 22\nPermitOpen any\n')
            with patch.object(frp,'HOME',root),patch.object(frp.os,'geteuid',return_value=0),patch.object(frp.os,'kill') as kill:
                with self.assertRaises(frp.WizardError):frp.allow_home_streaming()
                kill.assert_not_called()

    def test_vps_rejects_robert_before_creating_units_or_network_operations(self):
        state={'accounts':[{'name':'robert-casa','uid':1003}]}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_routed'),patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1001)),patch.object(frp,'unit') as unit,patch.object(frp,'command') as command:
            with self.assertRaises(frp.WizardError):frp.enable_streaming('robert')
            unit.assert_not_called();command.assert_not_called()

    def test_existing_extra_profile_is_noop(self):
        state={'accounts':[{'name':'robert-casa','uid':1003}], 'streaming':{'user':'robert-casa','uid':1003}}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'verify_routed'),patch.object(frp.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1003)),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.enable_streaming('robert-casa');command.assert_not_called()

    def test_stop_retains_both_route_units(self):
        state={'units':[frp.SERVER,*frp.BRIDGE_UNITS,*frp.STREAM_UNITS]}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.stop_managed()
            args=command.call_args.args[0]
            self.assertNotIn('frp-443-route.service',args)
            self.assertNotIn('frp-443-extra-route.service',args)


if __name__=='__main__':unittest.main()
