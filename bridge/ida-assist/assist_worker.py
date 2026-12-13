"""One owned automated IDA process, using REA's existing private workspace lease."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid


PROBE = "import json,os,ida_auto,ida_nalt\nprint(json.dumps({'pid':os.getpid(),'input':ida_nalt.get_input_file_path(),'sha256':ida_nalt.retrieve_input_file_sha256().hex(),'ready':bool(ida_auto.auto_is_ok())}))"


def find_ida(explicit):
    if explicit:
        executable = Path(explicit)
        if executable.name.casefold() in ('idat.exe', 'idat64.exe'):
            raise ValueError('IDA Assist requires the GUI executable. Set --ida or REA_IDA_EXECUTABLE to the absolute path of ida.exe instead of the batch executable.')
        if not executable.is_absolute() or not executable.is_file():
            raise ValueError('--ida must name an installed absolute IDA executable')
        return str(executable)
    on_path = shutil.which('ida.exe')
    if on_path:
        return on_path
    installs = list(Path(os.environ.get('ProgramFiles', r'C:\Program Files')).glob('IDA */ida.exe'))
    if len(installs) != 1:
        raise ValueError('Set --ida to the intended IDA executable; no unique installation was found')
    return str(installs[0])


def input_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def startup_failure(log_path, message):
    # IDA writes the plugin startup banner before the loader output. Keep the
    # read bounded and never include arbitrary database log contents in errors.
    try:
        with log_path.open('rb') as stream:
            if b'IDA Assist: Skipping initialization in batch mode' in stream.read(16384).splitlines():
                return f'IDA Assist skipped initialization in batch mode. Check the --ida path to ida.exe and remove batch flags from launch wrappers. Inspect {log_path}'
    except OSError:
        pass
    return f'{message}; inspect {log_path}'


class ManagedBridge:
    def __init__(self, options, bridge_factory):
        self.options = options
        self.bridge_factory = bridge_factory
        self.process = None
        self.bridge = None
        self.session = None
        self.last_probe = None

    def inventory(self):
        if self.session is None:
            return {'sessions': []}
        return {'sessions': [{**self.session, 'owned': True, 'backend': 'worker',
            'is_active': self.process is not None and self.process.poll() is None}]}

    def open(self, arguments):
        if self.session is not None:
            return {'error': 'Close the existing private IDA worker before opening another input'}
        path = Path(arguments['input_path'])
        if not path.is_absolute() or not path.is_file():
            return {'error': 'input_path must be the existing absolute private input copy prepared by REA'}
        session_id = arguments.get('preferred_session_id')
        if not isinstance(session_id, str) or not session_id:
            return {'error': 'A preferred_session_id from the REA workspace is required'}
        if arguments.get('mode') != 'force_headless':
            return {'error': 'Only force_headless private-worker leases are supported'}
        try:
            executable = find_ida(self.options.ida)
            expected_sha = input_digest(path)
            token = uuid.uuid4().hex
            self.database_path = path.parent / f'assist-{token}.i64'
            log_path = path.parent / f'assist-{token}.log'
            startup = None
            if os.name == 'nt':
                startup = subprocess.STARTUPINFO()
                startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startup.wShowWindow = subprocess.SW_HIDE
            self.process = subprocess.Popen([executable, '-A', '-o'+str(self.database_path), '-L'+str(log_path), str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                startupinfo=startup, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self.session = {'session_id': session_id, 'input_path': str(path), 'pid': self.process.pid,
                'worker_implementation': 'private automated ida.exe -A with IDA Assist'}
            deadline = time.monotonic() + self.options.startup_timeout
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RuntimeError(startup_failure(log_path, 'IDA exited during startup'))
                if self.bridge is None:
                    try:
                        self.bridge = self.bridge_factory(self.options.assist, None,
                            min(self.options.timeout, max(0.01, deadline-time.monotonic())))
                    except (RuntimeError, TimeoutError) as exc:
                        if isinstance(exc, RuntimeError) and not any(marker in str(exc).lower()
                            for marker in ('not reachable', 'no initialized endpoint', '-32001')):
                            raise
                        time.sleep(0.25)
                        continue
                if self._select_owned_database(path, expected_sha):
                    self.bridge.timeout = self.options.timeout
                    return {'success': True, 'session': dict(self.session)}
                time.sleep(0.25)
            raise TimeoutError(startup_failure(log_path, 'IDA Assist did not finish startup and analysis'))
        except Exception as exc:
            # A completed rejection promises no worker: release ours before returning it.
            self.close()
            return {'error': str(exc)}

    def _select_owned_database(self, expected_path, expected_sha):
        try:
            listed = self.bridge.rpc('tools/call', {'name': 'list_databases', 'arguments': {}})
            databases = json.loads(self.bridge.payload(listed))
        except (RuntimeError, ValueError):
            return False
        for database in databases:
            target = database.get('database_id') or database.get('hash')
            if not target:
                continue
            selected = self.bridge.rpc('tools/call', {'name': 'use_database', 'arguments': {'database': target}})
            if selected.get('isError'):
                continue
            self.bridge.target = target
            try:
                probe = json.loads(self.bridge.tool('idascript', {'code': PROBE}))
            except (RuntimeError, ValueError):
                self.bridge.target = None
                continue
            if probe.get('pid') != self.process.pid:
                self.bridge.target = None
                continue
            if os.path.normcase(os.path.abspath(probe['input'])) != os.path.normcase(str(expected_path)):
                raise RuntimeError('Owned IDA worker opened another input path')
            if probe.get('sha256') != expected_sha:
                raise RuntimeError('Owned IDA worker input hash differs from the private copy')
            self.last_probe = probe
            return probe.get('ready') is True
        return False

    def _require_session(self, arguments):
        if self.session is None or arguments.get('database') != self.session['session_id']:
            raise ValueError('The request does not name this adapter\'s owned IDA session')
        if self.process.poll() is not None:
            raise RuntimeError('The owned IDA process has exited')

    def metadata(self):
        if self.bridge is None or self.last_probe is None:
            raise RuntimeError('No private IDA input is ready')
        return self.bridge.metadata()

    def dispatch(self, name, arguments):
        if name == 'idb_open':
            return self.open(arguments)
        if name == 'idb_list':
            return self.inventory()
        if name == 'idb_close':
            session_id = arguments.get('database')
            if self.session is None:
                return {'error': f'Session not found: {session_id}'}
            if session_id != self.session['session_id']:
                raise ValueError('The request does not name this adapter\'s owned IDA session')
            if arguments.get('save') is not False:
                raise ValueError('Private IDA workers close with save: false')
            self.close()
            return {'success': True, 'session_id': session_id, 'owned': True, 'backend': 'worker', 'saved': False}
        self._require_session(arguments)
        if name == 'server_health':
            probe = json.loads(self.bridge.tool('idascript', {'code': PROBE}))
            if probe.get('pid') != self.process.pid:
                raise RuntimeError('IDA health no longer belongs to the owned process')
            if probe.get('ready') is not True:
                return {'status': 'busy', 'busy_tool': 'auto_analysis'}
            metadata = self.metadata()
            return {'status': 'ok', 'input_path': metadata['path'], 'input_sha256': metadata['sha256'],
                'idb_path': str(self.database_path), 'imagebase': metadata['base'],
                'module': metadata['module'], 'auto_analysis_ready': True,
                'worker_pid': self.process.pid, 'worker_implementation': self.session['worker_implementation']}
        value = self.bridge.dispatch(name, arguments)
        if name == 'decompile':
            return {'code': value.get('pseudocode'),
                **({'error': value['error']} if value.get('error') else {}),
                'cursor': {'done': True}, 'line_count': value.get('lines', 0)}
        if name == 'disasm' and value.get('asm'):
            asm = dict(value['asm'])
            asm['lines'] = [{'address': '0x'+line.split('  ', 1)[0], 'instruction': line.split('  ', 1)[1]}
                for line in asm['lines'].splitlines()[1:]]
            return {**value, 'asm': asm}
        if name in ('callees', 'xrefs_to'):
            return [{k: v for k, v in row.items() if not (k == 'error' and v is None)} for row in value]
        return value

    def close(self):
        errors = []
        if self.bridge is not None:
            try:
                self.bridge.close()
                self.bridge = None
            except Exception as exc:
                errors.append(exc)
        if self.process is not None:
            try:
                if self.process.poll() is None:
                    self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
                self.process = None
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise RuntimeError('Private IDA worker cleanup failed; retain this connection and retry') from errors[0]
        self.session = None
        self.last_probe = None
