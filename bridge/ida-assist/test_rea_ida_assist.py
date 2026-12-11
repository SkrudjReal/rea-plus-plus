"""Read-only facade contract checks without starting IDA."""
import io
import importlib.util
import json
import queue
import unittest
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location('rea_ida_assist', Path(__file__).with_name('rea_ida_assist.py'))
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class QueryBridge(adapter.Bridge):
    def __init__(self):
        self.calls = []
        self.rows = [{'addr': hex(0x1000 + i), 'name': f'function_{i}', 'end': hex(0x1001 + i)} for i in range(5)]
        self.strings = [{'addr': hex(0x2000 + i), 'string': 'match' if i % 100 == 0 else 'other'} for i in range(510)]

    def query(self, sql, params=None):
        self.calls.append((sql, params))
        if 'FROM strings' in sql:
            return self.strings[params['offset']:params['offset'] + 500]
        return self.rows[params['offset']:params['offset'] + params['count']]


class FacadeTests(unittest.TestCase):
    def test_function_pages_are_bounded_and_do_not_overlap(self):
        bridge = QueryBridge()
        page = bridge.dispatch('list_funcs', {'queries': {'count': 2}})[0]
        following = bridge.dispatch('list_funcs', {'queries': {'count': 2, 'offset': page['next_offset']}})[0]
        last = bridge.dispatch('list_funcs', {'queries': {'count': 2, 'offset': following['next_offset']}})[0]
        self.assertEqual([len(page['data']), len(following['data']), len(last['data'])], [2, 2, 1])
        self.assertIsNone(last['next_offset'])
        addresses = [row['addr'] for part in (page, following, last) for row in part['data']]
        self.assertEqual(len(addresses), len(set(addresses)))
        self.assertTrue(all('LIMIT :count OFFSET :offset' in sql for sql, _ in bridge.calls))

    def test_regex_continuation_crosses_batches_without_losing_matches(self):
        bridge = QueryBridge()
        matches, offset = [], 0
        for _ in range(10):
            page = bridge.dispatch('find_regex', {'pattern': '^match$', 'limit': 2, 'offset': offset})
            matches.extend(row['addr'] for row in page['matches'])
            if page['cursor'].get('done'):
                break
            self.assertGreater(page['cursor']['next'], offset)
            offset = page['cursor']['next']
        else:
            self.fail('string paging did not terminate')
        self.assertEqual(matches, [hex(0x2000 + i) for i in range(0, 510, 100)])

    def test_only_read_operations_are_exposed(self):
        for name in ('idascript', 'patch_bytes', 'dbg_start', 'open_database', 'close_database'):
            self.assertNotIn(name, adapter.TOOLS)
            with self.assertRaisesRegex(ValueError, 'not permitted'):
                QueryBridge().dispatch(name, {})

    def test_changed_database_is_refused_before_payload_is_used(self):
        bridge = adapter.Bridge.__new__(adapter.Bridge)
        bridge.target = 'expected-database'
        bridge.rpc = lambda *_: {'_meta': {'assist/selected_database': 'another-database'}, 'content': []}
        with self.assertRaisesRegex(RuntimeError, 'identity changed'):
            bridge.tool('decompile', {'addresses': ['0x1000']})

    def test_request_deadline_is_enforced(self):
        bridge = adapter.Bridge.__new__(adapter.Bridge)
        bridge.seq, bridge.timeout = 0, 0.01
        bridge.responses = queue.Queue()
        bridge.process = SimpleNamespace(stdin=io.StringIO())
        with self.assertRaisesRegex(TimeoutError, 'timed out'):
            bridge.rpc('ping', {})

    def test_payload_and_page_admission(self):
        rows = [{'addr': '0x1000'}]
        encoded = json.dumps(rows).encode().hex()
        self.assertEqual(adapter.decode_payload('payload: ' + encoded), rows)
        self.assertEqual(adapter.decode_payload(json.dumps({'rows':[{'payload':encoded}],'truncated':False})),rows)
        with self.assertRaisesRegex(ValueError, 'Missing or truncated'):
            adapter.decode_payload(json.dumps({'rows':[{'payload':encoded}],'truncated':True}))
        with self.assertRaisesRegex(ValueError, 'Missing or truncated'):
            adapter.decode_payload('truncated: true')
        for offset, count in ((-1, 2), (0, 1001), (False, 2), (0, 0)):
            with self.assertRaises(ValueError):
                adapter.page_arguments(offset, count)


if __name__ == '__main__':
    unittest.main()
