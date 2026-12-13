#!/usr/bin/env python3
"""All-port profile: isolated routing, DNS/UDP frame parsing, no live user changes."""
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'install'))
spec=importlib.util.spec_from_file_location('netfree_full_test',ROOT/'install/frp_full.py')
full=importlib.util.module_from_spec(spec);spec.loader.exec_module(full)


class FullProfileTest(unittest.TestCase):
    def test_public_tcp_has_no_port_allowlist_and_only_selected_uid_hooks(self):
        text=full.route_script('robert-casa',1003)
        self.assertIn('-p tcp -j REDIRECT --to-ports 19446',text)
        self.assertNotIn('--dports 80,443',text)
        for line in text.splitlines():
            if 'OUTPUT ' in line:self.assertIn('--uid-owner 1003',line)
        self.assertNotIn('1001',text)
        self.assertIn('NFFULL -d 192.168.0.0/16 -j RETURN',text)
        self.assertIn('NFFULL -j REJECT',text)
        self.assertLess(text.index('192.168.0.0/16'),text.index('-p tcp -j REDIRECT --to-ports 19446'))
        self.assertEqual(subprocess.run(['sh','-n'],input=text,text=True,capture_output=True).returncode,0)

    def test_default_badudp_and_dns_are_rerouted_without_changing_phone_ports(self):
        text=full.route_script('robert-casa',1003)
        self.assertIn('--dport 7300 -j REDIRECT --to-ports 17301',text)
        self.assertIn('-p udp --dport 53 -j REDIRECT --to-ports 15353',text)
        self.assertIn('-p tcp --dport 53 -j REDIRECT --to-ports 15354',text)
        self.assertNotIn('-F OUTPUT',text)
        self.assertNotIn('-X NF443TEST',text)

    def test_home_guard_protects_private_admin_addresses_and_keeps_live_connections(self):
        text=full.home_guard(990,989)
        self.assertIn('--ctstate ESTABLISHED,RELATED -j ACCEPT',text)
        self.assertIn('127.0.0.1/32 -p tcp --dport 7301 -j ACCEPT',text)
        self.assertIn('127.0.0.0/8 -j REJECT',text)
        self.assertIn('100.64.0.0/10 -j REJECT',text)
        self.assertIn('fc00::/7 -j REJECT',text)
        self.assertNotIn('--uid-owner 0 ',text)
        self.assertNotIn('--uid-owner 1000 ',text)
        self.assertEqual(subprocess.run(['sh','-n'],input=text,text=True,capture_output=True).returncode,0)

    def test_profiles_cannot_select_robert_or_root(self):
        for user,uid in [('robert',1001),('root',0)]:
            with self.assertRaises(ValueError):full.route_script(user,uid)
        with patch.object(full.base,'load_state',return_value={'accounts':[]}),patch.object(full.base,'verify_routed'),patch.object(full.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1001)),patch.object(full.base,'command') as command:
            with self.assertRaises(full.base.WizardError):full.enable('robert')
            command.assert_not_called()

    def test_units_use_new_listeners_and_no_credential_literals(self):
        socks,tcp,dns=full.profile_units('8.8.8.8')
        self.assertIn('127.0.0.1:19086',socks)
        self.assertIn('127.0.0.1:17301:127.0.0.1:7301',socks)
        self.assertIn('127.0.0.1:15354:1.1.1.1:53',socks)
        self.assertIn('full/tcp.conf',tcp)
        self.assertIn('full/dns_proxy.py',dns)
        self.assertIn('IPAddressDeny=any',tcp)
        self.assertIn('IPAddressAllow=8.8.8.8/32',dns)
        self.assertNotIn('restart frp-443',socks+tcp+dns)

    def test_dns_validation_and_stun_mapping_use_real_protocol_fields(self):
        query=full.dns_query()
        self.assertEqual(query[:2],b'NF')
        self.assertFalse(full.valid_dns(query))
        response=query[:2]+b'\x81\x80'+query[4:]
        self.assertTrue(full.valid_dns(response))
        def stun(payload,*args,**kwargs):
            import ipaddress
            mapped=(int(ipaddress.IPv4Address('8.8.4.4'))^0x2112a442).to_bytes(4,'big')
            value=b'\0\1'+b'\0\0'+mapped
            return struct.pack('!HHI',0x101,12,0x2112a442)+payload[8:20]+struct.pack('!HH',0x20,8)+value
        with patch.object(full.socket,'getaddrinfo',return_value=[(0,0,0,'',('1.1.1.1',3478))]),patch.object(full,'gateway_request',side_effect=stun):
            self.assertEqual(full.udp_egress(),'8.8.4.4')

    def test_rollback_stops_only_full_units_and_restores_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'state-before.json').write_text('{"phase":"ready","units":["frp-443-route.service"]}')
            with patch.object(full,'ROOT',root),patch.object(full.base,'load_state',return_value={'full_profile':{'user':'robert-casa'},'units':['frp-443-route.service',*full.UNITS],'accounts':[{'name':'created-later','uid':1004}]}),patch.object(full.base,'command') as command,patch.object(full.base,'save_state') as save,redirect_stdout(io.StringIO()):
                full.rollback()
                self.assertTrue(all(all('frp-443-' not in str(x) for x in call.args[0]) for call in command.call_args_list))
                self.assertNotIn('full_profile',save.call_args.args[0])
                self.assertEqual(save.call_args.args[0]['accounts'],[{'name':'created-later','uid':1004}])


if __name__=='__main__':unittest.main()
