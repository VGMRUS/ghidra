import subprocess, sys, pathlib, os
sys.path.insert(0, '/home/user/ghidra/mini_ghidra_py')
from minighidra.image import BinaryImage
from minighidra.analysis import Analyzer

GHIDRA = '/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC'
JAVA_HOME = '/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime'
env = dict(os.environ, JAVA_HOME=JAVA_HOME, PATH=JAVA_HOME + '/bin:' + os.environ['PATH'])

FIXTURES = [
    ('x86-32 frame tras ret;nop', 'x86', 'x86:LE:32:default',
     bytes.fromhex('c3 90 55 8b ec 83 ec 20 5d c3') + bytes.fromhex('90') * 12),
    ('x86-64 nop*3;sub rsp (mark)', 'x86_64', 'x86:LE:64:default',
     bytes.fromhex('c3 90 90 90 48 83 ec 20 48 89 5c 24 08 c3') + bytes.fromhex('90') * 12),
    ('x86-64 push r13/r12', 'x86_64', 'x86:LE:64:default',
     bytes.fromhex('c3 90 41 55 41 54 53 48 83 ec 20 c3') + bytes.fromhex('90') * 12),
    ('thumb push;sub tras bx lr', 'arm_thumb', 'ARM:LE:32:v8',
     bytes.fromhex('70 47 10 b5 82 b0 02 b0 10 bd') + bytes.fromhex('00 bf') * 12),
    ('arm32 stmdb tras mov', 'arm', 'ARM:LE:32:v8',
     bytes.fromhex('00 00 a0 e1 00 40 2d e9 1e ff 2f e1') + bytes.fromhex('00 00 a0 e1') * 12),
    ('aarch64 stp;mov', 'aarch64', 'AARCH64:LE:64:v8A',
     bytes.fromhex('1f 20 03 d5 fd 7b bf a9 fd 03 00 91 c0 03 5f d6') + bytes.fromhex('1f 20 03 d5') * 8),
    ('x86-64 endbr64+frame tras ret;nop', 'x86_64', 'x86:LE:64:default',
     bytes.fromhex('c3 90 f3 0f 1e fa 55 48 89 e5 5d c3') + bytes.fromhex('90') * 12),
    ('thumb push;sub tras pop{pc}', 'arm_thumb', 'ARM:LE:32:v8',
     bytes.fromhex('02 bd 10 b5 82 b0 02 b0 10 bd') + bytes.fromhex('00 bf') * 12),
    ('arm32 stmdb en inicio de bloque', 'arm', 'ARM:LE:32:v8',
     bytes.fromhex('00 40 2d e9 1e ff 2f e1') + bytes.fromhex('00 00 a0 e1') * 12),
    ('a64 pacibsp;sub sp tras ret', 'aarch64', 'AARCH64:LE:64:v8A',
     bytes.fromhex('c0 03 5f d6 7f 23 03 d5 ff 03 00 d1 c0 03 5f d6') + bytes.fromhex('1f 20 03 d5') * 8),
]

def run_ghidra(name, proc, blob):
    p = pathlib.Path('/home/user/ghidra_diff/fx.bin'); p.write_bytes(blob)
    cmd = [GHIDRA + '/support/pyghidraRun', '-H', '/home/user/ghidra_diff/proj', 'Diff',
           '-import', str(p), '-processor', proc, '-loader', 'BinaryLoader',
           '-loader-baseAddr', '0x1000',
           '-postScript', '/home/user/ghidra_diff/dump_functions.py', '-deleteProject']
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=240, env=env, cwd=GHIDRA)
    out = r.stdout + r.stderr
    addrs = []
    for line in out.splitlines():
        if line.startswith('FUNC 0x'):
            addrs.append(int(line.split()[1], 16))
    return addrs

def run_mini(arch, blob):
    p = pathlib.Path('/home/user/ghidra_diff/mx.bin'); p.write_bytes(blob)
    a = Analyzer(BinaryImage.load(p, raw_arch=arch, base=0x1000))
    cands = sorted(c.address for c in a.function_start_candidates)
    funcs = sorted(a.functions)
    return cands, funcs

print(f'{"fixture":36} {"ghidra":22} {"mini candidatos":22} verdicto')
for name, arch, proc, blob in FIXTURES:
    g = run_ghidra(name, proc, blob)
    cands, funcs = run_mini(arch, blob)
    entry = {0x1000}
    print(f'{name:36} {str([hex(x) for x in sorted(g)]):22} {str([hex(x) for x in cands]):22} {"IGUAL" if set(g)==set(funcs) else ("IGUAL+entry-mini" if set(g)|entry==set(funcs) else ("ghidra<=mini" if set(g)<=set(funcs) else "DIFIERE"))}')
