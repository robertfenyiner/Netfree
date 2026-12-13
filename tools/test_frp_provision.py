#!/usr/bin/env python3
"""Exercise pairing with real fresh PKI; mock all host/service/package changes."""
from contextlib import ExitStack, redirect_stdout
import importlib.util
import io
from pathlib import Path
import shutil
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('netfree_frp_pair',ROOT/'install/frp.py')
frp=importlib.util.module_from_spec(spec);spec.loader.exec_module(frp)


@unittest.skipUnless(shutil.which('openssl') and shutil.which('ssh-keygen'),'OpenSSL and ssh-keygen required')
class FRPPairingTest(unittest.TestCase):
    def test_vps_export_and_home_import_use_fresh_valid_pki_without_touching_host(self):
        with tempfile.TemporaryDirectory() as folder,ExitStack() as stack:
            root=Path(folder);commands=[];units={};original=frp.command;phase=['vps']
            def execute(args,data=None,timeout=60):
                commands.append([str(x) for x in args])
                if str(args[0]) in ['openssl','ssh-keygen']:
                    return original(args,data,timeout)
                if str(args[0]).endswith('/sshd'):
                    self.assertIn(str(root),str(args[-1]))
                return b''
            def identity(name):
                if phase[0]=='vps' and name=='frp-deploy' and not (root/'vps/state').exists():
                    raise KeyError(name)
                if phase[0]=='home' and name in ('frp-test','frp-iphone') and not (root/'home/state').exists():
                    raise KeyError(name)
                return SimpleNamespace(pw_uid=12345,pw_gid=12345)
            def sandbox(role):
                paths={'STATE':root/role/'state','HOME':root/role/'etc-home','BRIDGE':root/role/'bridge',
                       'DEPLOY':root/role/'deploy','PRIVATE':root/role/'deploy/private',
                       'CONFIG':root/role/'deploy/config','BIN':root/role/'deploy/bin/frps'}
                for name,value in paths.items():
                    stack.enter_context(patch.object(frp,name,value))
            stack.enter_context(patch.object(frp,'command',side_effect=execute))
            stack.enter_context(patch.object(frp,'preflight'))
            stack.enter_context(patch.object(frp,'available'))
            stack.enter_context(patch.object(frp,'check_isolation'))
            stack.enter_context(patch.object(frp,'account'))
            stack.enter_context(patch.object(frp.pwd,'getpwnam',side_effect=identity))
            stack.enter_context(patch.object(frp.os,'chown'))
            stack.enter_context(patch.object(frp,'download_binary'))
            stack.enter_context(patch.object(frp,'verify_units'))
            stack.enter_context(patch.object(frp,'wait_active'))
            stack.enter_context(patch.object(frp,'unit',side_effect=lambda name,text:units.update({name:text})))
            sandbox('vps')
            # Service-account collision check precedes state creation.
            with redirect_stdout(io.StringIO()):frp.setup_vps({'public_ip':'8.8.8.8','control_ip':'100.64.1.2'})
            bundle=frp.STATE/'home-setup.tar.gz'
            values,entries=frp.read_bundle(bundle)
            self.assertEqual(values['version'],frp.VERSION)
            self.assertEqual(bundle.stat().st_mode&0o777,0o600)
            self.assertEqual((frp.STATE/'state.json').stat().st_mode&0o777,0o600)
            ca=frp.STATE/'pki/transport-ca.crt'
            leaf=frp.STATE/'pki/transport-server.crt'
            original(['openssl','verify','-x509_strict','-verify_hostname','frp-test.local','-CAfile',ca,leaf])
            original(['openssl','verify','-x509_strict','-purpose','sslclient','-CAfile',frp.STATE/'pki/control-ca.crt',frp.STATE/'pki/control-client.crt'])
            self.assertNotIn('control-server.key',entries)
            phase[0]='home';sandbox('home')
            # Only this hard-coded runtime directory is outside the temporary sandbox.
            actual_mkdir=Path.mkdir
            def safe_mkdir(path,*args,**kwargs):
                if str(path)=='/run/sshd':return None
                return actual_mkdir(path,*args,**kwargs)
            # The generated frpc destination is observed but never written by our download stub.
            with patch.object(Path,'mkdir',safe_mkdir),redirect_stdout(io.StringIO()):frp.setup_home(bundle)
            self.assertEqual(frp.load_state()['phase'],'ready')
            self.assertTrue((frp.STATE/'home-known-hosts').is_file())
            self.assertEqual(frp.known_host(frp.STATE/'home-known-hosts','8.8.8.8').split()[0],'[8.8.8.8]:2443')
            self.assertTrue(any(c[0]=='chpasswd' for c in commands))
            self.assertFalse(any('restart' in c or 'reboot' in c for c in commands))
            for c in commands:
                if c[0]=='systemctl':
                    self.assertNotIn('ssh',c);self.assertNotIn('stunnel4',c);self.assertNotIn('badvpn',c)
            self.assertEqual(set(units),{frp.SERVER,*frp.HOME_UNITS})


if __name__=='__main__':unittest.main()
