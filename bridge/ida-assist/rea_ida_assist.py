"""Read-only REA native MCP facade for IDA Assist. Standard library only."""
import argparse
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time


def decode_payload(text):
    # Assist can render local results as TOON and selected peer results as JSON.
    if text.lstrip().startswith('{'):
        value = json.loads(text)
        rows = value.get('rows', [])
        if value.get('truncated') or value.get('_view', {}).get('page', {}).get('truncated') or len(rows) != 1:
            raise ValueError('Missing or truncated SQL payload')
        payload = rows[0].get('payload')
    else:
        match = re.search(r"(?m)^\s*payload:\s*'?([0-9A-Fa-f]+)\s*$", text)
        payload = match[1] if match else None
    if not isinstance(payload, str) or re.fullmatch(r'[0-9A-Fa-f]+', payload) is None:
        raise ValueError('Missing or truncated SQL payload')
    return json.loads(bytes.fromhex(payload).decode('utf-8'))


class Bridge:
    def __init__(self, assist=None, database=None, timeout=60):
        exe = assist or os.path.join(os.environ['APPDATA'], 'Hex-Rays', 'IDA Pro', 'plugins', 'assist', 'bin', 'assist.exe')
        self.process = subprocess.Popen([exe, '--mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=sys.stderr, text=True, encoding='utf-8',
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.seq = 0
        self.target = None
        self.timeout = timeout
        self.responses = queue.Queue()
        threading.Thread(target=self._read_responses, daemon=True).start()
        try:
            self.rpc('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {},
                                   'clientInfo': {'name': 'rea-assist-readonly', 'version': '1.0'}})
            self.process.stdin.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + '\n')
            self.process.stdin.flush()
            if database:
                result = self.rpc('tools/call', {'name': 'use_database', 'arguments': {'database': database}})
                if result.get('isError'):
                    raise RuntimeError('Cannot select the requested IDA Assist database: ' + str(result.get('content')))
                self.target = result.get('_meta', {}).get('assist/selected_database')
        except BaseException:
            self.close()
            raise

    def _read_responses(self):
        try:
            for line in self.process.stdout:
                self.responses.put(json.loads(line))
        except Exception as exc:
            self.responses.put(exc)
        finally:
            self.responses.put(None)

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)

    def rpc(self, method, params):
        self.seq += 1
        self.process.stdin.write(json.dumps({'jsonrpc': '2.0', 'id': self.seq, 'method': method, 'params': params}) + '\n')
        self.process.stdin.flush()
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                value = self.responses.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise TimeoutError('IDA Assist request timed out') from exc
            if value is None:
                raise RuntimeError('IDA Assist disconnected')
            if isinstance(value, Exception):
                raise RuntimeError('Invalid IDA Assist response') from value
            if value.get('id') == self.seq:
                if 'error' in value:
                    raise RuntimeError(str(value['error']))
                return value['result']

    def tool(self, name, args):
        if self.target:
            args = dict(args, target=self.target)
        result = self.rpc('tools/call', {'name': name, 'arguments': args})
        if result.get('isError'):
            raise RuntimeError(str(result.get('content')))
        selected = result.get('_meta', {}).get('assist/selected_database')
        if self.target and selected and selected != self.target:
            raise RuntimeError('IDA database identity changed')
        if selected:
            self.target = selected
        return self.payload(result)

    @staticmethod
    def payload(result):
        if result.get('isError'):
            raise RuntimeError(str(result.get('content')))
        text = '\n'.join(c.get('text', '') for c in result.get('content', []))
        match = re.search(r'\[assist:tool-output\]\s*([\s\S]*?)\s*\[/assist:tool-output\]', text)
        if not match:
            raise RuntimeError('Unrecognized Assist output envelope')
        return match[1]

    def query(self, sql, params=None):
        return decode_payload(self.tool('idb_query', {'sql': sql, 'params': params or {}, 'max_rows': 1}))

    def metadata(self):
        rows = self.query("SELECT hex(json_group_array(json_object('key',key,'value',value))) AS payload FROM facts")
        facts = {r['key']: r['value'] for r in rows}
        return {'path': facts['input_path'], 'module': facts['input_path'].replace('\\', '/').split('/')[-1],
                'sha256': facts['input_sha256'], 'base': facts['imagebase']}

    def functions(self, offset=0, count=100):
        return self.query("SELECT hex(json_group_array(json_object('addr',ea_hex(start),'name',name,'end',ea_hex(end)))) AS payload FROM (SELECT start,name,end FROM functions ORDER BY start LIMIT :count OFFSET :offset)", {'count': count, 'offset': offset})

    def lookup(self, query):
        rows = self.query("SELECT hex(json_group_array(json_object('addr',ea_hex(start),'name',name,'end',ea_hex(end)))) AS payload FROM functions WHERE start=function_at(:addr) OR name=:name", {'addr': query if re.fullmatch(r'0x[0-9a-fA-F]+', query) else '0x0', 'name': query})
        if len(rows) > 1:
            raise ValueError('Ambiguous function selector')
        return rows[0] if rows else None

    def dispatch(self, name, a):
        if name == 'list_funcs':
            q = a.get('queries', {})
            offset, count = page_arguments(q.get('offset', 0), q.get('count', 100))
            fs = self.functions(offset, count + 1)
            return [{'data': fs[:count], 'next_offset': offset+count if len(fs) > count else None}]
        if name == 'lookup_funcs':
            result = []
            for q in a['queries']:
                fn = self.lookup(q)
                result.append({'query': q, 'fn': fn, 'error': None if fn else 'Not found'})
            return result
        if name == 'find_regex':
            pattern = re.compile(a['pattern'])
            offset, limit = page_arguments(a.get('offset', 0), a.get('limit', 100))
            matches = []
            while True:
                rows = self.query("SELECT hex(json_group_array(json_object('addr',ea_hex(ea),'string',content))) AS payload FROM (SELECT ea,content FROM strings ORDER BY ea LIMIT 500 OFFSET :offset)", {'offset': offset})
                for index, row in enumerate(rows):
                    if pattern.search(row['string']):
                        matches.append(row)
                    if len(matches) == limit:
                        return {'matches': matches, 'cursor': {'next': offset + index + 1}}
                offset += len(rows)
                if len(rows) < 500:
                    return {'matches': matches, 'cursor': {'done': True}}
        if name == 'decompile':
            result = json.loads(self.tool('decompile', {'addresses': [a['addr']], 'include_xrefs': False}))['results'][0]
            if 'error' in result:
                return {'addr': a['addr'], 'ok': False, 'error': result['error']}
            return {'addr': result['address'], 'ok': True, 'pseudocode': result['pseudocode'], 'lines': len(result['pseudocode'].splitlines())}
        if name == 'disasm':
            fn = self.lookup(a['addr'])
            if not fn:
                return {'asm': None, 'error': 'Not a function', 'cursor': {'done': True}}
            chunks = self.query("SELECT hex(json_group_array(json_object('start',ea_hex(start),'end',ea_hex(end)))) AS payload FROM (SELECT * FROM chunks WHERE function=:addr ORDER BY start)", {'addr': fn['addr']})
            if not chunks:
                raise ValueError('Function chunk coverage unavailable')
            instructions = []
            # shortcut: bounded full-function retrieval; large functions fail explicitly instead of hiding missing instructions.
            for chunk in chunks:
                current, end = int(chunk['start'], 16), int(chunk['end'], 16)
                while current < end:
                    page = json.loads(self.tool('disassemble', {'items': [{'address': hex(current), 'count': 100}]}))['results'][0]['instructions']
                    valid = [r for r in page if current <= int(r['address'], 16) < end]
                    if not valid or any(r.get('off_head') for r in valid):
                        raise ValueError('Incomplete instruction boundaries')
                    if len(valid) == 100:
                        instructions.extend(valid[:-1])
                        following = int(valid[-1]['address'], 16)
                        if following <= current:
                            raise ValueError('Disassembly did not advance')
                        current = following
                    else:
                        instructions.extend(valid)
                        if len(page) < 100 and int(page[-1]['address'], 16) < end - 1:
                            raise ValueError('Disassembly ended before chunk boundary')
                        break
                    if len(instructions) > 20000:
                        raise ValueError('Function exceeds adapter instruction budget')
            offset, count = a.get('offset', 0), min(a.get('max_instructions', 100), 100)
            page = instructions[offset:offset+count]
            lines = f"{fn['name']} (IDA Assist @ {fn['addr']}):\n" + '\n'.join(f"{int(r['address'],16):x}  {r['disasm']}" for r in page)
            return {'asm': {'name': fn['name'], 'start_ea': fn['addr'], 'lines': lines}, 'cursor': {'next': offset+count} if offset+count < len(instructions) else {'done': True}}
        if name == 'callees':
            rows = self.query("WITH destinations AS (SELECT DISTINCT target FROM xrefs WHERE function_at(source)=:addr AND type IN (16,17)), callees AS (SELECT DISTINCT ea_hex(f.start) AS addr,f.name,'internal' AS type FROM destinations d JOIN functions f ON f.start=function_at(d.target) UNION SELECT ea_hex(i.ea),i.name,'external' FROM destinations d JOIN imports i ON i.ea=d.target) SELECT hex(json_group_array(json_object('addr',addr,'name',name,'type',type))) AS payload FROM callees", {'addr': a['addrs'][0]})
            limit = min(a.get('limit', 1000), 1000)
            return [{'callees': rows[:limit], 'more': len(rows)>limit, 'error': None}]
        if name == 'xrefs_to':
            rows = self.query("SELECT hex(json_group_array(json_object('addr',ea_hex(source),'type',cast(type as text),'fn',CASE WHEN f.start IS NULL THEN NULL ELSE json_object('addr',ea_hex(f.start),'name',f.name) END))) AS payload FROM xrefs x LEFT JOIN functions f ON f.start=function_at(x.source) WHERE x.target=:addr", {'addr': a['addrs'][0]})
            limit = min(a.get('limit', 1000), 1000)
            return [{'xrefs': rows[:limit], 'more': len(rows)>limit, 'error': None}]
        raise ValueError('Tool not permitted')


TOOLS = ['list_funcs', 'lookup_funcs', 'find_regex', 'decompile', 'disasm', 'callees', 'xrefs_to']


def page_arguments(offset, count):
    if type(offset) is not int or offset < 0 or type(count) is not int or not 1 <= count <= 1000:
        raise ValueError('offset must be nonnegative and count must be between 1 and 1000')
    return offset, count


def serve(options):
    if options.launch:
        from assist_worker import ManagedBridge
        bridge = ManagedBridge(options, Bridge)
        tools = TOOLS + ['idb_open', 'idb_list', 'idb_close', 'server_health']
    else:
        bridge = Bridge(options.assist, options.database, options.timeout)
        tools = TOOLS
    try:
        for line in sys.stdin:
            msg = json.loads(line)
            if 'id' not in msg:
                continue
            try:
                method, args = msg['method'], msg.get('params', {})
                if method == 'initialize':
                    result = {'protocolVersion': args['protocolVersion'], 'capabilities': {'tools': {}, 'resources': {}}, 'serverInfo': {'name': 'rea-ida-assist-readonly', 'version': '1.0'}}
                elif method == 'tools/list':
                    result = {'tools': [{'name': n, 'description': 'IDA Assist private-worker lifecycle' if n not in TOOLS else 'Read-only IDA Assist compatibility operation', 'inputSchema': {'type': 'object', 'additionalProperties': True}} for n in tools]}
                elif method == 'resources/list':
                    result = {'resources': [{'uri': 'ida://idb/metadata', 'name': 'Input identity', 'mimeType': 'application/json'}]}
                elif method == 'resources/read' and args['uri'] == 'ida://idb/metadata':
                    result = {'contents': [{'uri': args['uri'], 'mimeType': 'application/json', 'text': json.dumps(bridge.metadata())}]}
                elif method == 'tools/call':
                    if args['name'] not in tools:
                        raise ValueError('Tool not permitted')
                    value = bridge.dispatch(args['name'], args.get('arguments', {}))
                    result = {'content': [{'type': 'text', 'text': json.dumps(value)}]}
                elif method == 'ping':
                    result = {}
                else:
                    raise ValueError('Method not permitted')
                response = {'jsonrpc': '2.0', 'id': msg['id'], 'result': result}
            except Exception as exc:
                response = {'jsonrpc': '2.0', 'id': msg['id'], 'error': {'code': -32603, 'message': str(exc)}}
            print(json.dumps(response), flush=True)
    finally:
        bridge.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assist', help='Path to the installed IDA Assist bridge executable')
    parser.add_argument('--launch', action='store_true', help='Serve REA headless lifecycle and launch a private automated IDA process for each leased input')
    parser.add_argument('--ida', default=os.environ.get('REA_IDA_EXECUTABLE'), help='Absolute path to ida.exe for automatic launch')
    parser.add_argument('--startup-timeout', type=float, default=120, help='Seconds to wait for the owned IDA process and automatic analysis')
    parser.add_argument('--database', default=os.environ.get('REA_IDA_ASSIST_DATABASE'),
                        help='Unambiguous database name or hash from IDA Assist list_databases')
    parser.add_argument('--timeout', type=float, default=60, help='Seconds per upstream request')
    options = parser.parse_args()
    if not 0 < options.timeout <= 300:
        parser.error('--timeout must be greater than zero and at most 300 seconds')
    if not 0 < options.startup_timeout <= 600:
        parser.error('--startup-timeout must be greater than zero and at most 600 seconds')
    if options.launch and options.database:
        parser.error('--launch cannot attach to a caller-selected --database')
    serve(options)
