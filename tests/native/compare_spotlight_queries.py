"""Compare the system CLI and native/translated MDQuery on an indexed file.

Run: python3 compare_spotlight_queries.py /path/to/a2xhost-mac /path/to/Sample.txt
Use an existing file with a simple name in a small, stable indexed directory.
No importer, service restart, index change or query substitution is requested.
Exit status tests agreement and positive/negative controls. Single-star
coverage is reported separately, including when all three clients return zero.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unicodedata


def output(*args, env=None):
    return subprocess.check_output(args, env=env, timeout=90)


def identity():
    text = output('/bin/launchctl', 'print', 'system/com.apple.metadata.mds').decode()
    return tuple(int(re.search(r'^\s*' + k + r' = (\d+)$', text, re.M)[1])
                 for k in ('pid', 'runs'))


def build(folder, arch):
    sdk = os.environ.get('HOST_SDK') or output('xcrun', '--show-sdk-path').decode().strip()
    exe = folder / arch
    cmd = [os.environ.get('CC', 'clang'), '-isysroot', sdk, '-arch', arch, '-O1']
    if os.environ.get('HOST_LD_DIR'):
        cmd.append('-fuse-ld=' + os.environ['HOST_LD_DIR'] + '/ld')
    src = Path(__file__).with_name('spotlight_query_client.c')
    subprocess.run([*cmd, src, '-framework', 'CoreServices', '-o', exe],
                   check=True, timeout=90)
    return exe


def normalized(value):
    # Filesystem paths and Spotlight attributes can use different normalizations.
    return unicodedata.normalize('NFC', value)


def check_index(sample):
    stored = output('/usr/bin/mdls', '-raw', '-name', 'kMDItemFSName', sample).decode()
    if normalized(stored) != normalized(sample.name):
        raise SystemExit('Index not ready or stale: kMDItemFSName differs from the file on disk')


def compare(host, sample):
    check_index(sample)
    start = identity()
    stat = sample.stat()
    # mdfind interprets unqualified words before creating an MDQuery. On
    # 26B123 the native parser escapes the first star and appends a wildcard.
    # Keep the raw invocations as separate measurements of that transformation.
    cases = [
        ('word-star', r'(** = "\**"cdw)', None),
        ('word-name-star', r'(kMDItemDisplayName = "\**"cdw)', None),
        ('exact', f'kMDItemFSName == "{sample.name}"', True),
        ('prefix', f'kMDItemFSName == "{sample.name[:3]}*"', True),
        ('suffix', f'kMDItemFSName == "*{sample.suffix}"', True),
        ('absent', f'kMDItemFSName == "{sample.name}.missing"', False),
        ('name-star', 'kMDItemFSName == "*"', None),
        ('name-double-star', 'kMDItemFSName == "**"', True),
        ('display-star', 'kMDItemDisplayName == "*"', True),
        ('id-star', 'kMDItemFSFileId == "*"', None),
        ('size-star', 'kMDItemFSSize == "*"', True),
        ('numeric-size', f'kMDItemFSSize == {stat.st_size}', True),
        ('numeric-id', f'kMDItemFSFileId == {stat.st_ino}', None),
    ]
    expressions = [case[1] for case in cases]
    env = {k: v for k, v in os.environ.items()
           if k not in ('A2X_GUEST', 'DYLD_INSERT_LIBRARIES') and not k.startswith('ARM2X86_')}

    def query(exe, **overrides):
        data = output(exe, sample.parent, sample, *expressions, env=dict(env, **overrides))
        return [tuple(map(int, line.split())) for line in data.splitlines()]

    def mdfind(*args):
        data = output('/usr/bin/mdfind', '-0', '-onlyin', sample.parent, *args, env=env)
        return sorted(normalized(os.fsdecode(p)) for p in data.split(b'\0') if p)

    cli = []
    for name, expr, _ in cases:
        paths = mdfind(expr)
        if name in ('word-star', 'word-name-star'):
            raw = mdfind('*') if name == 'word-star' else mdfind('-name', '*')
            if raw != paths:
                raise SystemExit(f'{name}: CLI and explicit parser expression differ')
        cli.append((len(paths), int(normalized(str(sample)) in paths)))
    with tempfile.TemporaryDirectory() as temp:
        native = query(build(Path(temp), 'x86_64'))
        guest = query(host, A2X_GUEST=str(build(Path(temp), 'arm64')))
    check_index(sample)
    if start != identity() or not os.path.samestat(stat, sample.stat()):
        raise SystemExit('Service or sample changed during comparison')
    if len(native) != len(cases) or len(guest) != len(cases):
        raise SystemExit('Incomplete MDQuery results')
    failures = []
    print('case: (count, sample present) for mdfind / native / A2X, '
          'then native / A2X single-item matches')
    for (name, _, required), a, b, c in zip(cases, cli, native, guest):
        if len(b) != 3 or len(c) != 3:
            raise SystemExit('Invalid client output for ' + name)
        print(name, a, b[:2], c[:2], b[2], c[2])
        if a != b[:2] or b != c:
            failures.append(name + ' (client mismatch)')
        elif required is not None and (a[1] != required or b[2] != required):
            failures.append(name + ' (control)')
    if failures:
        raise SystemExit('Client mismatch or failed control: ' + ', '.join(failures))
    results = dict(zip((case[0] for case in cases), cli))
    print('Clients agree. kMDItemFSName single-star sample:',
          'FOUND' if results['name-star'][1] else 'MISSING')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', type=Path)
    parser.add_argument('sample', type=Path)
    args = parser.parse_args()
    path = args.sample.resolve(strict=True)
    if not path.is_file() or not re.fullmatch(r'[\w.-]{4,}', path.name) or not path.suffix:
        parser.error('Choose a regular file with a simple name, at least four characters and an extension')
    compare(args.host.resolve(strict=True), path)
