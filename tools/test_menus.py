#!/usr/bin/env python3
"""Render presentation only and exercise Back without running protocol actions."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


def get_function(name,text):
    start=text.index(name+'() {')
    return text[start:text.index('\n}',start)+2]


class MenuTest(unittest.TestCase):
    def test_protocol_keys_are_unique_at_both_widths(self):
        text=(ROOT/'install/menu').read_text()
        helpers=text[text.index('nf_section() {'):text.index('\nmsg() {')]
        start=text.index('if [[ ${COLUMNS:-80} -ge 80 ]]')
        end=text.index('\nread select',start)
        block=text[start:end]
        for width in [60,120]:
            script=helpers+'\ndeclare -A inst\nCOLUMNS='+str(width)+'\n'+block
            rendered=subprocess.check_output(['bash','-c',script],text=True)
            rendered=re.sub(r'\x1b\[[0-9;]*m','',rendered)
            keys=re.findall(r'(?:^|[ \t])(\d{1,2}|E|L|F)[ \t]{2,}\S',rendered,re.MULTILINE)
            expected={str(i) for i in range(1,25)}|{'26','27','28','29','0','E','L','F'}
            self.assertEqual(set(keys),expected)
            self.assertTrue(all(v==1 for v in Counter(keys).values()),(width,keys))
            self.assertEqual(rendered.count('Volver'),1)

    def test_file_menu_zero_returns_without_file_actions(self):
        text=(ROOT/'install/menu').read_text()
        code=get_function('ftpup',text)
        stub='''
msg() { printf '%s\\n' "$2"; }
fun_trans() { printf '%s\\n' "$*"; }
clear() { :; }
tput() { :; }
read() { printf 'READ_MARK\n' >&2; builtin read "$@"; }
rm() { echo UNEXPECTED_DELETE; return 99; }
cp() { echo UNEXPECTED_COPY; return 99; }
'''
        result=subprocess.run(['bash','-c',stub+code+'\nftpup\nftpup\necho BACK_OK'],input='0\n0\n',text=True,capture_output=True,check=True)
        self.assertIn('[0]',result.stdout)
        self.assertIn('BACK_OK',result.stdout)
        self.assertNotIn('UNEXPECTED',result.stdout)
        self.assertEqual(result.stderr.count('READ_MARK'),2)

    def test_firewall_zero_has_explicit_back(self):
        text=get_function('menufirewall',(ROOT/'install/menu').read_text())
        start=text.rindex('case "$num" in')
        code=text[start:text.index('esac',start)+4]
        result=subprocess.check_output(['bash','-c','back_test() { num=0\n'+code+'\necho FALLTHROUGH; }\nback_test'],text=True)
        self.assertNotIn('correcto',result)
        self.assertNotIn('FALLTHROUGH',result)

    def test_fail2ban_zero_does_not_uninstall_or_read_logs(self):
        text=(ROOT/'install/fai2ban.sh').read_text()
        start=text.index('if [[ ! -z "$pid_fail" ]]')
        end=text.index('\nfi',start)+3
        stubs='''
pid_fail=fixture
msg() { :; }
fun_trans() { printf '%s\\n' "$*"; }
tput() { :; }
apt-get() { echo UNEXPECTED_UNINSTALL; return 99; }
cat() { echo UNEXPECTED_LOG_READ; return 99; }
'''
        result=subprocess.run(['bash','-c',stubs+text[start:end]],input='0\n',text=True,capture_output=True,check=True)
        self.assertIn('[0]',result.stdout)
        self.assertNotIn('UNEXPECTED',result.stdout)

    def test_optional_labels_and_status_use_correct_modules(self):
        text=(ROOT/'install/menu').read_text()
        self.assertIn('Instalar UDPcustom")  $udpc',text)
        self.assertNotIn('${inst[ss - server]}',text)
        self.assertIn('paysnd.sh" ]]; then',text)
        text=(ROOT/'usercodes').read_text()
        self.assertIn('Crear-Demo.sh" ]]; then',text)

    def test_slowdns_state_is_queried_without_starting_service(self):
        text=(ROOT/'install/slowdns.sh').read_text()
        code=get_function('portdns',text)
        for active,expected in [(0,'[ON]'),(3,'[OFF]')]:
            script='systemctl() { [[ "$*" == "--quiet is-active slowserver" ]] || exit 99; return '+str(active)+'; }\n'+code+'\nportdns\nprintf "%s" "$SLOWDNS_STATUS"'
            self.assertEqual(subprocess.check_output(['bash','-c',script],text=True),expected)

    def test_no_duplicate_numeric_dispatch_keys(self):
        names=subprocess.check_output(['git','-C',str(ROOT),'ls-files'],text=True).splitlines()
        for name in names:
            data=(ROOT/name).read_bytes()
            if not data.startswith((b'#!/bin/bash',b'#!/usr/bin/env bash')): continue
            stack=[]
            for line_no,line in enumerate(data.decode('utf8',errors='replace').splitlines(),1):
                if re.match(r'^\s*case\s+.+\s+in\s*(?:#.*)?$',line): stack.append({})
                elif re.match(r'^\s*esac\b',line):
                    if stack: stack.pop()
                elif stack:
                    match=re.match(r'^\s*([\w*?]+(?:\s*\|\s*[\w*?]+)*)\)',line)
                    if not match: continue
                    for key in re.split(r'\s*\|\s*',match.group(1)):
                        if not key.isdigit(): continue
                        self.assertNotIn(key,stack[-1],(name,line_no,key))
                        stack[-1][key]=line_no


if __name__=='__main__': unittest.main()
