#!/usr/bin/env python3
"""Build userdata-root.img on Linux from Apple's official macOS 27.3 IPSW.

Run with CWD = UniXNU core directory, passing --device ../device.
Patches ipsw.py for Linux AEA decryption, extracts OS/SystemOS/App windows,
computes VerifiedRoot SHA-256 block hash tables, and invokes `./unixnu build userdata`.
"""
import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

OLD_AEA = """    if platform.system() != 'Darwin':
        raise Error(f'{path.name} is AEA encrypted; decrypting it needs macOS /usr/bin/aea')
    tool('aea', 'macOS /usr/bin/aea decrypts AEA disk images')
    ipsw = tool('ipsw', 'the ipsw tool fetches the AEA key (brew install blacktop/tap/ipsw)')
    log(f'ipsw: fetching the AEA key of {path.name}')
    result = subprocess.run([ipsw, 'fw', 'aea', '--key', str(path)], capture_output=True, text=True)
    keys = [line.strip() for line in result.stdout.splitlines() if line.strip().startswith('base64:')]
    if result.returncode or len(keys) != 1:
        raise Error(f'could not fetch the AEA key of {path.name}: {result.stderr.strip()[-300:]}')
    partial = out.with_suffix(out.suffix + '.partial')
    log(f'ipsw: decrypting {path.name}')
    result = subprocess.run(['/usr/bin/aea', 'decrypt', '-i', str(path), '-o', str(partial), '-key-value', keys[0]],
                            capture_output=True, text=True)
    if result.returncode:
        partial.unlink(missing_ok=True)
        raise Error(f'aea decrypt of {path.name} failed: {result.stderr.strip()[-300:]}')
    partial.rename(out)"""

NEW_AEA = """    ipsw = tool('ipsw', 'blacktop/ipsw decrypts AEA on Linux')
    log(f'ipsw: decrypting {path.name} on Linux via ipsw fw aea')
    result = subprocess.run([ipsw, 'fw', 'aea', str(path), '--output', str(path.parent)], capture_output=True, text=True)
    if result.returncode or not out.is_file():
        raise Error(f'ipsw fw aea failed for {path.name}: {result.stderr.strip()[-300:]}')"""


def patch_aea(core: Path):
    p = core / 'scripts/unixnu/ipsw.py'
    s = p.read_text()
    if 'ipsw fw aea failed' in s:
        print('ipsw.py already patched')
        return
    if OLD_AEA not in s:
        raise SystemExit('FATAL: AEA block not found in ipsw.py - upstream format changed')
    p.write_text(s.replace(OLD_AEA, NEW_AEA, 1))
    print('patched ipsw.py for Linux AEA decryption')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--device', type=Path, default=Path('../device'))
    ap.add_argument('--os', default='macos-27')
    args = ap.parse_args()
    core = Path.cwd()
    device = args.device.resolve()

    patch_aea(core)
    subprocess.run(['./unixnu', 'defconfig', 'sheng_macos_defconfig',
                    '-D', str(device), '--os', args.os], check=True)

    sys.path.insert(0, str(core / 'scripts'))
    from unixnu.cli import parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw
    from unixnu.userdata import disk_blocks, image_size

    ctx = Context(parser().parse_args(['build', 'userdata', '-D', str(device), '--os', args.os]))
    source = Ipsw(ctx)
    runtime = ctx.work / 'runtime'
    runtime.mkdir(parents=True, exist_ok=True)
    objects = []
    for window in ctx.board['userdata']['windows']:
        name = window['name']
        dmg = source.disk_image(window['component'])
        raw = runtime / f'{name}.raw'
        size = image_size(dmg)
        h = hashlib.sha256()
        with raw.open('wb') as out:
            for blk in disk_blocks(dmg, size):
                h.update(blk)
                out.write(blk)
        # hashes.bin: SHA-256 of each 4096-byte block (VerifiedRoot/tools/manifest.py format)
        hashes = runtime / f'{name}.hashes.bin'
        with raw.open('rb') as inp, hashes.open('wb') as ht:
            while True:
                blk = inp.read(4096)
                if not blk:
                    break
                blk = blk + b'\0' * (4096 - len(blk))
                ht.write(hashlib.sha256(blk).digest())
        print(f'{name}: image_sha256={h.hexdigest()} size={size} blocks={size // 4096}', flush=True)
        objects += ['--object', f'{name}.vroot={hashes}']
    subprocess.run(['./unixnu', 'build', 'userdata', '--os', args.os, *objects], check=True)


if __name__ == '__main__':
    main()
