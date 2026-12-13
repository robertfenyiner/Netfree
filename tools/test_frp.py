#!/usr/bin/env python3
"""FRP manager safety tests: fixtures only, no live units, users or credentials."""
import base64
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('netfree_frp', ROOT/'install/frp.py')
frp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frp)


class FRPSafetyTest(unittest.TestCase):
    def test_template_catalog_matches_documented_sources(self):
        catalog=frp.templates()
        expected={p.name:p.read_text() for p in (ROOT/'deploy/frp/templates').iterdir()}
        self.assertEqual(catalog,expected)

    def test_invalid_addresses_cannot_generate_config(self):
        for public,control in [('127.0.0.1','100.64.1.2'),('8.8.8.8','1.1.1.1'),('8.8.8.8\nExecStart=evil','100.64.1.2')]:
            with self.assertRaises(ValueError):frp.settings(public,control)

    def test_legacy_preflight_refuses_before_any_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            old=Path(folder)/'old';old.mkdir()
            with patch.object(frp,'STATE',old),patch.object(frp.os,'geteuid',return_value=0),patch.object(frp,'command') as command:
                with self.assertRaises(ValueError):frp.preflight('vps')
                command.assert_not_called()

    def test_back_does_not_inspect_or_modify_server(self):
        with patch('builtins.input',return_value='0'),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.menu()
            command.assert_not_called()

    def test_status_does_not_start_stop_or_read_private_config(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder)/'state';old=Path(folder)/'old';old.mkdir()
            with patch.object(frp,'STATE',state),patch.object(frp,'BRIDGE',old),patch.object(frp,'command') as command,patch.object(frp.subprocess,'run') as run,redirect_stdout(io.StringIO()):
                run.return_value.stdout='active\n'
                frp.status()
                command.assert_not_called()
                self.assertTrue(all(c.args[0][:2]==['systemctl','is-active'] for c in run.call_args_list))

    def test_route_includes_only_selected_uid_and_blocks_private_and_ipv6(self):
        text=frp.route_for('tunnel-casa',12345)
        self.assertNotIn('@',text)
        self.assertNotIn('996',text)
        self.assertNotIn('1003',text)
        self.assertIn('id -u tunnel-casa',text)
        for line in text.splitlines():
            if 'OUTPUT' in line:self.assertIn('--uid-owner 12345',line)
        self.assertIn('100.64.0.0/10',text)
        self.assertIn('ip6tables -w -A NF443TEST -j REJECT',text)
        self.assertIn('--dports 80,443 -j REDIRECT',text)
        self.assertEqual(subprocess.run(['sh','-n'],input=text,text=True,capture_output=True).returncode,0)

    def test_route_rejects_root_and_shell_injection(self):
        for name,uid in [('root',0),('qa;reboot',12345),('qa\nroot',12345)]:
            with self.assertRaises(ValueError):frp.route_for(name,uid)

    def bundle(self,path,extra=None):
        values={'version':frp.VERSION,'public_ip':'8.8.8.8','control_ip':'100.64.1.2'}
        entries={n:b'isolated-fixture' for n in frp.BUNDLE_FILES}
        entries.update({'metadata.json':json.dumps(values).encode(),'token':b'a'*64+b'\n','password.txt':b'b'*32+b'\n'})
        if extra:entries.update(extra)
        with tarfile.open(path,'w:gz') as out:
            for name,data in entries.items():
                info=tarfile.TarInfo(name);info.size=len(data);out.addfile(info,io.BytesIO(data))

    def test_bundle_import_is_bounded_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as folder:
            archive=Path(folder)/'fixture.tar.gz'
            self.bundle(archive)
            values,entries=frp.read_bundle(archive)
            self.assertEqual(values['version'],frp.VERSION)
            self.assertEqual(set(entries),frp.BUNDLE_FILES)
            self.bundle(archive,{'../../escape':b'no'})
            with self.assertRaises(ValueError):frp.read_bundle(archive)
            self.bundle(archive,{'unexpected.key':b'no'})
            with self.assertRaises(ValueError):frp.read_bundle(archive)
            self.bundle(archive,{'token':b'z'*2100000})
            with self.assertRaises(ValueError):frp.read_bundle(archive)

    def test_ca_private_keys_are_never_in_home_export(self):
        self.assertFalse(any(n.endswith('-ca.key') for n in frp.BUNDLE_FILES))
        self.assertNotIn('control-server.key',frp.BUNDLE_FILES)

    def test_known_host_rejects_extra_keys_and_bad_encoding(self):
        with tempfile.TemporaryDirectory() as folder:
            file=Path(folder)/'known_hosts'
            file.write_text('[8.8.8.8]:2443 ssh-ed25519 '+base64.b64encode(b'\0\0\0\x0bssh-ed25519'+b'\0\0\0\x20'+b'x'*32).decode()+'\n')
            self.assertIn('ssh-ed25519',frp.known_host(file,'8.8.8.8'))
            file.write_text('bad\nextra\n')
            with self.assertRaises(ValueError):frp.known_host(file,'8.8.8.8')

    def test_stop_keeps_uid_guard_and_never_stops_global_ssh(self):
        state={'role':'vps','phase':'ready','units':[frp.SERVER,*frp.BRIDGE_UNITS]}
        with patch.object(frp,'load_state',return_value=state),patch.object(frp,'command') as command,redirect_stdout(io.StringIO()):
            frp.stop_managed()
            args=command.call_args.args[0]
            self.assertNotIn('frp-443-route.service',args)
            self.assertNotIn('ssh',args)
            self.assertNotIn('stunnel4',args)

    def test_failed_digest_never_writes_or_executes_binary(self):
        metadata={'assets':[{'name':'frp_'+frp.VERSION+'_linux_amd64.tar.gz','digest':'sha256:'+'0'*64,'browser_download_url':'https://example.invalid/archive'}]}
        from unittest.mock import MagicMock
        replies=[]
        for data in [json.dumps(metadata).encode(),b'invalid-archive']:
            response=MagicMock();response.__enter__.return_value.read.return_value=data;replies.append(response)
        with patch.object(frp.platform,'machine',return_value='x86_64'),patch.object(frp.urllib.request,'urlopen',side_effect=replies),patch.object(frp,'write') as write,patch.object(frp,'command') as command:
            with self.assertRaises(ValueError):frp.download_binary('frps',Path('/fixture/frps'))
            write.assert_not_called();command.assert_not_called()


if __name__=='__main__':unittest.main()
