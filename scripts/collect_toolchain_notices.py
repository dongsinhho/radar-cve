#!/usr/bin/env python3
"""Archive notices from the toolchain used to build a release target."""
import pathlib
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
    if 'linux-musl' in target:
        musl = pathlib.Path('/usr/share/doc/musl/copyright')
        if not musl.is_file():
            raise SystemExit('The musl package copyright file is missing')
        details += '\n' + subprocess.check_output(['dpkg-query', '-W', 'musl'], text=True)
    (root / 'BUILD-INFO.txt').write_text(details, encoding='utf-8')
    output = pathlib.Path('dist') / f'radar-cve-{tag}-{target}-notices.tar.gz'
    with tarfile.open(output, 'w:gz') as archive:
        archive.add(root / 'BUILD-INFO.txt', arcname='BUILD-INFO.txt')
        archive.add(rust_copyright, arcname='rust/COPYRIGHT-library.html')
        archive.add(rust_licenses, arcname='rust/licenses')
        if 'linux-musl' in target:
            archive.add(musl, arcname='musl/copyright')
