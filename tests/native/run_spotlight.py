"""Build isolated x86_64 and ARM64 callback probes on an Intel macOS host.

Run with python3 tests/native/run_spotlight.py /path/to/a2xhost-mac
Set CC, HOST_SDK and HOST_LD_DIR to use an alternate macOS toolchain.
"""
import concurrent.futures
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CASES = {
    'block-boundary': 'NATIVE_PROBE',
    'literal-boundary': None,
    'cf-callback-records': None,
    'cf-bag-heap': None,
    'cf-runtime-class': None,
    'mds-private-blocks': 'NATIVE_MDS_MOCK',
    'mds-block-boundary': 'NATIVE_MDS_PROBE',
    'mdstore-array-block': 'NATIVE_MDS_OID',
    'token-blocks': 'NATIVE_TOKEN_MOCK',
    'md-deallocator-blocks': 'NATIVE_MD_DEALLOC_MOCK',
    'mdstore-deallocator': 'NATIVE_MDSTORE_PROBE',
    'general-mapping-blocks': 'NATIVE_GENERAL_MOCK',
    'mig-dispatch': 'NATIVE_MIG_PROBE',
    'spotlight_path_filter': 'NATIVE_CALLEE',
    'spotlight_file_callbacks': 'NATIVE_INDEX_PROVIDER',
    'spotlight_bulk': 'NATIVE_BULK_PROVIDER',
    'spotlight_retained_blocks': 'NATIVE_RETAINED_BLOCKS',
    'node-query-context': 'NATIVE_CALLEE',
    'objc_destructor_lifetime': None,
}


def check(host, tmp, sdk, name):
    compiler = [os.getenv('CC', 'clang'), '-isysroot', sdk, '-O1', '-fblocks']
    if os.environ.get('HOST_LD_DIR'):
        compiler.append('-fuse-ld=' + os.environ['HOST_LD_DIR'] + '/ld')

    def compile_for(arch, source, output, *flags):
        subprocess.run([*compiler, '-arch', arch, HERE / source, *flags,
                        '-o', tmp / output], check=True, timeout=90)

    def run(binary, **settings):
        env = {k: v for k, v in os.environ.items()
               if k not in ('A2X_GUEST', 'DYLD_INSERT_LIBRARIES') and not k.startswith('ARM2X86_')}
        result = subprocess.run([binary], env=dict(env, OBJC_DEBUG_WEAK_ERRORS='FATAL', **settings),
                                capture_output=True, text=True, timeout=60)
        if result.returncode or 'PASS:' not in result.stdout:
            raise RuntimeError(f'{name}: {result.returncode}\n{result.stdout}{result.stderr}')
        print(name, result.stdout.strip().replace('\n', ' | '), flush=True)

    if name in ('literal-pages', 'exception_front_lifetime'):
        compile_for('x86_64', name + '.c', name, '-I', HERE.parents[1] / 'source/interp')
        run(tmp / name)
        return 1
    src = name + '.c'
    opts = ['-Wl,-undefined,dynamic_lookup']
    env = {}
    if name == 'objc_destructor_lifetime':
        src = name + '.mm'
        opts = ['-std=c++17', '-fobjc-arc', '-isystem', Path(sdk) / 'usr/include/c++/v1',
                '-framework', 'Foundation', '-lc++']
    else:
        if name.startswith('cf-') or name == 'mdstore-deallocator':
            opts.extend(['-framework', 'CoreFoundation'])
        define = CASES[name]
        lib = name + '.dylib'
        if define:
            compile_for('x86_64', src, lib, '-dynamiclib', '-D' + define)
        else:
            lib = 'block-boundary.dylib'
        env['DYLD_INSERT_LIBRARIES'] = str(tmp / lib)
    compile_for('x86_64', src, name + '-native', *opts)
    compile_for('arm64', src, name + '-guest', *opts)
    run(tmp / (name + '-native'), **env)
    env['A2X_GUEST'] = str(tmp / (name + '-guest'))
    run(host, **env)
    if name != 'literal-boundary':
        return 2
    for mode in ({'ARM2X86_SLOTS': '0'}, {'ARM2X86_SLOTS': '1', 'ARM2X86_SLOTS_OPT': '0'},
                 {'ARM2X86_SLOTS': '1', 'ARM2X86_SLOTS_HOT': '2'}):
        run(host, **env, **mode)
    return 5


if __name__ == '__main__':
    host = Path(sys.argv[1]).resolve(strict=True)
    sdk = os.environ.get('HOST_SDK') or subprocess.check_output(
        ['xcrun', '--show-sdk-path'], text=True).strip()
    with tempfile.TemporaryDirectory() as temp:
        args = host, Path(temp), sdk
        # This case builds the shared fault counter before other cases use it.
        total = check(*args, 'block-boundary')
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(check, *args, name) for name in [*CASES, 'literal-pages', 'exception_front_lifetime']
                    if name != 'block-boundary']
            total += sum(job.result() for job in jobs)
        print(f'{total} checks passed')
