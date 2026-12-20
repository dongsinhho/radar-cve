#!/usr/bin/env python3
"""Archive notices from the toolchain used to build a release target."""
import pathlib
import os
import re
import subprocess
import sys
import tarfile
import tempfile


tag, target = sys.argv[1:]
sysroot = pathlib.Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
docs = sysroot / 'share' / 'doc' / 'rust'
rust_copyright = docs / 'COPYRIGHT-library.html'
rust_licenses = docs / 'licenses'
if not rust_copyright.is_file() or not rust_licenses.is_dir():
    raise SystemExit('Rust standard library notices are missing from the build toolchain')
with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    details = subprocess.check_output(['rustc', '-vV'], text=True)
    if 'commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf' not in details:
        raise SystemExit('The Rust toolchain does not match the reviewed libunwind license')
    if 'linux-musl' in target:
        musl = pathlib.Path('/usr/share/doc/musl/copyright')
        musl_dev = pathlib.Path('/usr/share/doc/musl-dev/copyright')
        if not musl.is_file() or not musl_dev.is_file():
            raise SystemExit('The musl package copyright file is missing')
        link_map = pathlib.Path(os.environ['RADAR_LINK_MAP']).read_text(encoding='utf-8')
        archives = set(re.findall(r'(?m)^(\S*libc\.a)\(', link_map))
        expected = pathlib.Path('/usr/lib') / f'{target.removesuffix("-unknown-linux-musl")}-linux-musl/libc.a'
        if archives != {str(expected)}:
            raise SystemExit('The linker map does not identify the expected system musl archive')
        owner = subprocess.check_output(['dpkg-query', '-S', str(expected)], text=True)
        if not owner.startswith('musl-dev:'):
            raise SystemExit('The linked musl archive is not owned by musl-dev')
        if not re.search(r'(?m)^\S*/radar-unwind/libunwind\.a\(', link_map):
            raise SystemExit('The linker map does not identify the reviewed Rust libunwind archive')
        details += '\nLinker map: system musl-dev libc.a; Rust toolchain libunwind.a\n'
        details += subprocess.check_output(['dpkg-query', '-W', 'musl', 'musl-dev'], text=True)
    (root / 'BUILD-INFO.txt').write_text(details, encoding='utf-8')
    output = pathlib.Path('dist') / f'radar-cve-{tag}-{target}-notices.tar.gz'
    with tarfile.open(output, 'w:gz') as archive:
        archive.add(root / 'BUILD-INFO.txt', arcname='BUILD-INFO.txt')
        archive.add(rust_copyright, arcname='rust/COPYRIGHT-library.html')
        archive.add(rust_licenses, arcname='rust/licenses')
        archive.add('licenses/LLVM-libunwind-LICENSE.txt', arcname='llvm/libunwind-LICENSE.txt')
        archive.add('licenses/README.md', arcname='llvm/README.md')
        if 'linux-musl' in target:
            archive.add(musl, arcname='musl/copyright')
            archive.add(musl_dev, arcname='musl-dev/copyright')
