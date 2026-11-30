#!/usr/bin/env python3
"""Exercise backups over 16 GiB on a disk-backed filesystem over loopback."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import select
import socket
import subprocess
from tempfile import TemporaryDirectory
import time


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / 'target/x86_64-unknown-linux-musl/release/ssync'
SIZE_LIMIT = 16 * 1024**3
SIZE = SIZE_LIMIT + 1_048_603
PASSWORD = '1234-5678-9ABC-DEFG-HJKL-MNPQ'
TIMEOUT = 600


def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return str(sock.getsockname()[1])


@contextmanager
def listener(binary, *args, env=None):
    with subprocess.Popen([binary, *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env) as process:
        try:
            assert select.select([process.stdout], [], [], 20)[0], 'listener startup timed out'
            ready = process.stdout.readline()
            assert b'now accepting' in ready, ready
            yield process
        finally:
            if process.poll() is None:
                process.kill()


def transfer_stats(output):
    rows = [json.loads(line.split(b' ', 1)[1]) for line in output.splitlines()
            if line.startswith(b'SSYNC_STATS ')]
    assert len(rows) == 1, output.decode(errors='replace')
    return rows[0]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def wait_for_partial(client, partial_dir):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        for partial in partial_dir.iterdir():
            size = partial.stat().st_size
            if size:
                return size
        if client.poll() is not None:
            raise AssertionError(client.communicate())
        time.sleep(0.02)
    raise AssertionError('backup did not create a resumable partial')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=BINARY)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with TemporaryDirectory(prefix='ssync-large-backup-', dir=ROOT / 'target') as temp:
        work = Path(temp)
        source, bay = work / 'source', work / 'bay'
        source.mkdir(mode=0o700)
        bay.mkdir(mode=0o700)
        image = source / 'Ubuntu 22 Master.vdi'
        with image.open('wb') as stream:
            stream.write(b'VM image start')
            stream.seek(SIZE_LIMIT + 17)
            stream.write(b'data beyond 16 GiB')
            stream.truncate(SIZE)
        target = bay / image.name
        target.write_bytes(b'previous committed image')

        server_config = work / 'server.ssync'
        client_config = work / 'client.ssync'
        port = available_port()
        server_config.touch(mode=0o600)
        server_config.write_text(f'{PASSWORD}={bay}\n')
        client_config.touch(mode=0o600)
        client_config.write_text(f'@127.0.0.1:{port}\n{PASSWORD}={source}\n')
        backup = [binary, 'backup-client', client_config]
        partial_dir = bay / '.ssync-state'
        partial_dir.mkdir(mode=0o700)

        with listener(binary, 'backup-server', port, server_config):
            with subprocess.Popen(backup, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    staged = wait_for_partial(client, partial_dir)
                finally:
                    client.kill()
                client.communicate(timeout=10)
        assert target.read_bytes() == b'previous committed image'
        print(json.dumps({'test': 'interrupted backup preserves previous file',
                          'passed': True, 'staged_bytes': staged}), flush=True)

        with listener(binary, 'backup-server', port, server_config):
            result = subprocess.run(backup, capture_output=True, timeout=TIMEOUT)
            assert result.returncode == 0, result
        stats = transfer_stats(result.stdout)
        assert stats['files'] == 1 and 0 < stats['content_bytes'] < SIZE, stats
        assert stats['reused_bytes'] >= staged, stats
        assert stats['content_bytes'] + stats['reused_bytes'] == SIZE, stats
        assert target.stat().st_size == SIZE
        checksum = digest(image)
        assert digest(target) == checksum
        assert not list(partial_dir.iterdir())
        print(json.dumps({'test': 'backup over 16 GiB resumes and matches source SHA-256',
                          'passed': True, 'size': SIZE, 'sha256': checksum, 'stats': stats}), flush=True)

        # Ordinary transfer can also open and compare the large file on both sides.
        env = {'SSYNC_PASSWORD': PASSWORD}
        port = available_port()
        with listener(binary, 'get', port, bay, env=env) as receiver:
            result = subprocess.run([binary, 'force', 'put', f'127.0.0.1:{port}', image],
                                    env=env, capture_output=True, timeout=TIMEOUT)
            assert result.returncode == 0, result
            assert receiver.wait(timeout=20) == 0, receiver.stderr.read()
        stats = transfer_stats(result.stdout)
        assert stats['skipped'] == 1 and stats['content_bytes'] == 0, stats
        print(json.dumps({'test': 'ordinary transfer skips identical file over 16 GiB',
                          'passed': True, 'stats': stats}), flush=True)


if __name__ == '__main__':
    main()
